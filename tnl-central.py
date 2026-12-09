#!/usr/bin/env python3

import base64
import contextlib
import errno
import getpass
import gzip
import hashlib
import hmac
import http.client
import importlib.util
import io
import ipaddress
import itertools
import ssl
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CENTRAL_DIR = "/opt/tnl-central"
WEB_CONF = os.path.join(CENTRAL_DIR, "web.conf")
UI_DIR = os.path.join(CENTRAL_DIR, "ui")
AGENT_FILE = os.path.join(CENTRAL_DIR, "agent.py")
AGENT_META = os.path.join(CENTRAL_DIR, "agent.meta.json")
CORE_BLOB = os.path.join(CENTRAL_DIR, "core.bin")
CORE_BLOB_META = os.path.join(CENTRAL_DIR, "core.meta.json")
SERVICE_FILE = "/etc/systemd/system/tnl-central.service"
SELF_PATH = os.path.realpath(__file__)
INSTALLED = os.path.join(CENTRAL_DIR, "tnl-central.py")

SESSION_TTL = 8 * 3600
PBKDF2_ITERS = 150_000
TYPES = ("vxlan", "gre", "sit", "ipip", "l2tpv3", "fou", "ipsec", "core")
IPIP_FAMILY = ("ipip", "fou")
CORE_CIPHERS = ("auto", "aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "xchacha20-poly1305", "none")
CORE_RAW_PROFILE_PROTOS = {"bare": 253, "ipip": 4, "gre": 47, "icmp": 1, "udp": 17, "tcp": 6, "esp": 50,
                           "ah": 51, "etherip": 97, "ipcomp": 108, "l2tpv3": 115, "sctp": 132}
CORE_RAW_PROFILES = tuple(sorted(CORE_RAW_PROFILE_PROTOS))
CORE_TRANSPORTS       = ("udp", "tcp", "raw", "ws")
SOCKBUF_TRANSPORTS    = ("udp", "raw")
TCPBUF_TRANSPORTS     = ("tcp", "ws")
MIN_ROTATE_SECS       = 10
DIRECT_TRANSPORTS     = ("udp", "tcp", "raw")
PORT_RUNG_TRANSPORTS  = ("udp", "tcp", "ws")
PORTED_RAW_PROFILES   = ("udp", "tcp", "sctp")
RAW_SUM_PROFILES      = ("udp", "tcp", "sctp", "icmp")
CTB_DEFAULT_PROFILES  = ("sctp",)
DATAGRAM_TRANSPORTS   = ("udp", "raw")
DESYNC_TRANSPORTS     = ("raw", "tcp", "ws")
DESYNC_INJECT_TTL_MAX = 8
SPLIT_TTL_MAX = DESYNC_INJECT_TTL_MAX
FAKE_COUNT_MAX = 64
SPLIT_POS_MAX = 1400
CORE_MAX_WORKERS = 8
_reg_lock = threading.Lock()
_pending_lock = threading.Lock()
_agent_lock = threading.Lock()
_core_blob_lock = threading.Lock()
_node_locks = {}
_node_locks_guard = threading.Lock()
_drift = {}
_drift_lock = threading.Lock()
_CENTRAL_PORT = 0
_CENTRAL_TLS = False
_BOOT_ID = secrets.token_hex(8)
_CENTRAL_HOST = {"ip": "", "ts": 0.0}
_central_host_lock = threading.Lock()
CENTRAL_HOST_TTL = 300


def central_host():
    with _central_host_lock:
        now = time.time()
        if _CENTRAL_HOST["ip"] and now - _CENTRAL_HOST["ts"] < CENTRAL_HOST_TTL:
            return _CENTRAL_HOST["ip"]
        ip = central_ip()
        _CENTRAL_HOST["ip"] = ip if is_ipv4(ip) else ""
        _CENTRAL_HOST["ts"] = now
        return _CENTRAL_HOST["ip"]


def _central_headers(node):
    if not _CENTRAL_PORT:
        return {}
    h = {"X-Central-Port": str(_CENTRAL_PORT), "X-Central-TLS": "1" if _CENTRAL_TLS else "0"}
    ip = _panel_host_for(node)
    if is_ipv4(ip):
        h["X-Central-Host"] = ip
    return h


class _PairLock:
    def __init__(self, *node_ids):
        self._ids = sorted({str(i) for i in node_ids if i})
        self._held = []

    def __enter__(self):
        for i in self._ids:
            while True:
                with _node_locks_guard:
                    lk = _node_locks.setdefault(i, threading.Lock())
                lk.acquire()
                with _node_locks_guard:
                    if _node_locks.get(i) is lk:
                        break
                lk.release()
            self._held.append(lk)
        return self

    def __exit__(self, *a):
        for lk in reversed(self._held):
            lk.release()
        self._held = []


class Tx(str):
    def __new__(cls, fa, en):
        s = str.__new__(cls, fa)
        s.en = en
        return s


def _fa_arg(v):
    return "، ".join(map(str, v)) if isinstance(v, (list, tuple)) else v


def _en(v):
    if isinstance(v, (list, tuple)):
        return ", ".join(str(_en(x)) for x in v)
    return v.en if isinstance(v, Tx) else v


def tx(fa, en, *a, **kw):
    if not (a or kw):
        return Tx(fa, en)
    return Tx(fa.format(*map(_fa_arg, a), **{k: _fa_arg(v) for k, v in kw.items()}),
              en.format(*map(_en, a), **{k: _en(v) for k, v in kw.items()}))


def tx_join(sep, parts, en_sep=None):
    parts = list(parts)
    return Tx(sep.join(map(str, parts)), (sep if en_sep is None else en_sep).join(str(_en(p)) for p in parts))


def tx_cut(t, n):
    return Tx(str(t)[:n], str(_en(t))[:n])


class Bad(ValueError):
    def __init__(self, code, fa, en=None, *a, **kw):
        self.code = code
        super().__init__(fa if en is None else tx(fa, en, *a, **kw))


def _no_node():
    return Bad("node_not_found", "نود پیدا نشد", "node not found")


def _no_tunnel():
    return Bad("tunnel_not_found", "تونل پیدا نشد", "tunnel not found")


def _no_proxy():
    return Bad("proxy_not_found", "پروکسی پیدا نشد", "proxy not found")


def _no_item():
    return Bad("item_not_found", "مورد پیدا نشد", "item not found")


def _no_job():
    return Bad("job_not_running", "این کار دیگر در جریان نیست", "this job is no longer running")


def _ends_gone():
    return Bad("node_not_found", "یکی از نودهای این تونل دیگر در پنل ثبت نیست", "one of this tunnel's nodes is no longer registered")


def _no_custom_core():
    return Bad("no_custom_core", "هیچ باینریِ سفارشی‌ای بارگذاری نشده", "no custom core binary is uploaded")


_FAILED = tx("ناموفق", "failed")


def _why(e):
    t = e.args[0] if len(e.args) == 1 else None
    return t if isinstance(t, Tx) else Tx(str(e), str(e))


def _code(e):
    if isinstance(e, (Bad, RegistryError)):
        return e.code
    return "invalid_request" if isinstance(e, ValueError) else "internal"


def _err_en(e, status):
    return {"code": status, "error": _code(e), "message": _why(e).en}


def _is_fail(v):
    return isinstance(v, dict) and isinstance(v.get("code"), str) and bool(v["code"]) and "error" in v


def _en_out(v):
    if isinstance(v, Tx):
        return v.en
    if _is_fail(v):
        return _en_fail(v)
    if isinstance(v, dict):
        return {k: _en_out(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_en_out(x) for x in v]
    return v


def _en_fail(v):
    out = {}
    for k, x in v.items():
        if k == "code":
            out["code"] = v.get("http", 400)
        elif k == "error":
            out["error"], out["message"] = v["code"], _en_out(x)
        elif k != "http":
            out[k] = _en_out(x)
    return out


def _en_reply(res):
    out = _en_out(res)
    if not isinstance(out, dict):
        return 200, out
    status = out["code"] if _is_fail(res) else 200
    return status, {"code": status, **{k: x for k, x in out.items() if k != "code"}}


def _copy(v):
    if isinstance(v, dict):
        return {k: _copy(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_copy(x) for x in v]
    return v


def _int_or(v, bad):
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    try:
        return int(str(v).strip())
    except ValueError:
        raise bad from None


def _num_or(v, bad):
    try:
        return float(str(v).strip())
    except ValueError:
        raise bad from None


def _int_in(v, lo, hi, bad):
    n = _int_or(v, bad)
    if not lo <= n <= hi:
        raise bad
    return n


def _bad_tunnel_port():
    return Bad("bad_port", "پورت باید عددی بینِ 1 تا 65535 باشد", "port must be a number from 1 to 65535")


def _sint(v):
    try:
        return int(v)
    except Exception:
        return 0


def _sflt(v):
    try:
        return float(v)
    except Exception:
        return 0.0


class RegistryError(Exception):
    code = "store_error"


def read_json(path):
    name = os.path.basename(path)
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        raise RegistryError(tx("فایلِ «{0}» روی دیسکِ پنل نیست", "file '{0}' is not on the panel's disk", name))
    except (OSError, ValueError) as e:
        raise RegistryError(tx("فایلِ «{0}» خوانده نشد — تا درست نشود پنل رویِ آن چیزی نمی‌نویسد: {1}",
                               "file '{0}' could not be read — the panel will not write over it until it is fixed: {1}",
                               name, str(e)[:120]))
    if not isinstance(data, dict):
        raise RegistryError(tx("فایلِ «{0}» شکلِ درستی ندارد", "file '{0}' has the wrong shape", name))
    return data


def load_conf():
    return read_json(WEB_CONF)


def save_bytes(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path) or CENTRAL_DIR, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def save_json(path, obj):
    save_bytes(path, json.dumps(obj, indent=2).encode(), 0o600)


REDIS_SOCK = "/run/tnl-redis/redis.sock"
REDIS_DIR = "/var/lib/tnl-redis"
REDIS_CONF = "/etc/tnl-redis.conf"
REDIS_SERVICE = "tnl-redis.service"
REDIS_UNIT_FILE = "/etc/systemd/system/" + REDIS_SERVICE
REDIS_TIMEOUT = 10
REDIS_MUST = {"appendonly": "yes", "appendfsync": "always", "maxmemory-policy": "noeviction", "save": ""}
STORE_FREE_MIN = 1 << 30
STORE_DOWN = tx("ذخیره‌سازِ پنل (ردیس) در دسترس نیست", "the panel's store (Redis) is unavailable")
STORE_RO = "رکوردِ ذخیره‌شده فقط‌خواندنی است — تغییر فقط از راهِ store_edit/store_tx"


class StoreError(RegistryError):
    code = "store_unavailable"


class StoreUnknown(StoreError):
    code = "store_unknown"


def _ro(*a, **k):
    raise TypeError(STORE_RO)


class _FrozenDict(dict):
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _ro

    def __copy__(self):
        return dict(self)

    def __deepcopy__(self, memo):
        return _thaw(self)


class _FrozenList(list):
    __setitem__ = __delitem__ = append = extend = insert = pop = remove = clear = sort = reverse = _ro
    __iadd__ = __imul__ = _ro

    def __copy__(self):
        return list(self)

    def __deepcopy__(self, memo):
        return _thaw(self)


def _freeze(v):
    if isinstance(v, dict):
        return _FrozenDict((k, _freeze(x)) for k, x in v.items())
    if isinstance(v, list):
        return _FrozenList(_freeze(x) for x in v)
    return v


def _thaw(v):
    return json.loads(json.dumps(v))


def _enc(v):
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


_R = None
_R_lock = threading.Lock()


def _redis_client(db=0, decode=True):
    try:
        import redis
        from redis.backoff import NoBackoff
        from redis.retry import Retry
    except ImportError:
        raise StoreError(tx("کتابخانهٔ پایتونِ ردیس (python3-redis) نصب نیست — نصب را دوباره اجرا کن: "
                            "sudo python3 tnl-central.py --install",
                            "the Redis Python library (python3-redis) is not installed — run the install again: "
                            "sudo python3 tnl-central.py --install")) from None
    return redis.Redis(unix_socket_path=REDIS_SOCK, db=db, decode_responses=decode, socket_timeout=REDIS_TIMEOUT,
                       socket_connect_timeout=3, retry=Retry(NoBackoff(), 0))


def _redis():
    global _R
    if _R is None:
        with _R_lock:
            if _R is None:
                _R = _redis_client()
    return _R


def _store_exc(e):
    rx = sys.modules.get("redis.exceptions")
    return isinstance(e, OSError) or (rx is not None and isinstance(e, rx.RedisError))


def _store_why(e):
    s = str(e)
    rx = sys.modules.get("redis.exceptions")
    if "maxmemory" in s or s.startswith("OOM"):
        return tx("حافظهٔ ردیس پر است", "Redis memory is full")
    if "MISCONF" in s:
        return tx("ردیس نمی‌تواند روی دیسک بنویسد", "Redis cannot write to disk")
    if isinstance(e, TimeoutError) or (rx is not None and isinstance(e, rx.TimeoutError)):
        return tx("ردیس دیر جواب داد", "Redis answered too late")
    if isinstance(e, OSError) or (rx is not None and isinstance(e, rx.ConnectionError)):
        return tx("اتصال به ردیس برقرار نشد", "could not connect to Redis")
    return tx("ردیس خطا داد", "Redis returned an error")


def _store_msg(e):
    if isinstance(e, RegistryError):
        return _why(e)
    if _store_exc(e):
        return tx("{0} ({1})", "{0} ({1})", STORE_DOWN, _store_why(e))
    raise e


class _Snap:
    __slots__ = ("rows", "by_id", "score")

    def __init__(self, rows=(), score=None):
        self.rows = tuple(rows)
        self.by_id = {r["id"]: r for r in self.rows}
        self.score = score or {}


class _Coll:
    def __init__(self, name, label):
        self.name, self.label = name, label
        self.hkey, self.okey = "tnl:" + name, "tnl:" + name + ":order"
        self.snap = _Snap()


_NODES = _Coll("nodes", tx("نودها", "nodes"))
_LINKS = _Coll("links", tx("تونل‌ها", "tunnels"))
_PROXIES = _Coll("proxies", tx("پروکسی‌ها", "proxies"))
_COLLS = {c.name: c for c in (_NODES, _LINKS, _PROXIES)}
_HASHES = ("cdn", "cdn_hosts", "directional", "sequences")
_GROUPS = ("nodes", "links", "proxies", "settings", "pending", "moved", "pforder", *_HASHES)
K_PFORDER = "tnl:portfw:order"


class _Mirror:
    def __init__(self):
        self.loaded = False
        self.settings = None
        self.pending = {}
        self.moved = {}
        self.pforder = ()
        self.cdn = {}
        self.cdn_hosts = {}
        self.directional = {}
        self.sequences = {}
        self.bad = frozenset()


_M = _Mirror()
_bad_lock = threading.Lock()


def _mark_bad(groups, bad):
    with _bad_lock:
        _M.bad = (_M.bad | set(groups)) if bad else (_M.bad - set(groups))


_BAD = object()


def _json_field(key, field, raw, kind):
    try:
        v = json.loads(raw)
    except (TypeError, ValueError):
        v = _BAD
    if v is _BAD or (kind is not None and not isinstance(v, kind)):
        raise RegistryError(tx("دادهٔ «{0}{1}» در ردیس خراب است", "data '{0}{1}' in Redis is corrupt",
                               key, " / " + field if field else ""))
    return v


def _coll_parse(c, order, raw):
    ids = [m for m, _s in order]
    if set(ids) != set(raw) or len(ids) != len(raw):
        odd = sorted(set(raw) ^ set(ids))[:4]
        raise RegistryError(tx("ترتیب و رکوردهای «{0}» ({1}) در ردیس با هم نمی‌خوانند: {2}",
                               "the order and the records of '{0}' ({1}) in Redis do not match: {2}",
                               c.label, c.hkey, odd))
    rows = []
    for rid in ids:
        rec = _json_field(c.hkey, rid, raw[rid], dict)
        if rec.get("id") != rid:
            raise RegistryError(tx("شناسهٔ رکوردِ «{0}» ({1} / {2}) در ردیس با کلیدش یکی نیست",
                                   "the record id of '{0}' ({1} / {2}) in Redis does not match its key",
                                   c.label, c.hkey, rid))
        rows.append(rec)
    return rows, {m: float(s) for m, s in order}


def _store_read(r, groups):
    p = r.pipeline(transaction=True)
    for g in groups:
        if g in _COLLS:
            p.zrange(_COLLS[g].okey, 0, -1, withscores=True)
            p.hgetall(_COLLS[g].hkey)
        elif g == "pforder":
            p.get(K_PFORDER)
        else:
            p.hgetall("tnl:" + g)
    res = iter(p.execute())
    out = {}
    for g in groups:
        if g in _COLLS:
            out[g] = _coll_parse(_COLLS[g], next(res), next(res))
        elif g == "pforder":
            out[g] = _json_field(K_PFORDER, "", next(res) or "[]", list)
        else:
            want = int if g == "sequences" else dict if g in _HASHES or g == "moved" else list if g == "pending" else None
            out[g] = {k: _json_field("tnl:" + g, k, v, want) for k, v in next(res).items()}
    return out


def _store_publish(data):
    for g, v in data.items():
        if g in _COLLS:
            rows, score = v
            _COLLS[g].snap = _Snap([_freeze(x) for x in rows], score)
        elif g == "settings":
            _M.settings = _freeze(settings_full(v))
        elif g == "pending":
            _M.pending = {k: tuple(str(x) for x in names) for k, names in v.items() if names}
        elif g == "moved":
            _M.moved = {k: _freeze(x) for k, x in v.items()}
        elif g == "pforder":
            _M.pforder = tuple(str(x) for x in v)
        elif g in _HASHES:
            setattr(_M, g, {k: _freeze(x) for k, x in v.items()})


def _store_guard(r):
    bad = []
    for k, want in REDIS_MUST.items():
        got = r.config_get(k).get(k)
        if got != want:
            bad.append(tx("{0}={1} (باید «{2}» باشد)", "{0}={1} (must be '{2}')", k, "?" if got is None else got, want))
    if bad:
        raise StoreError(tx("ردیس با تنظیمِ امن اجرا نمی‌شود: {0} — فایلِ {1} را درست کن یا نصب را دوباره اجرا کن",
                            "Redis is not running with the safe settings: {0} — fix {1} or run the install again",
                            bad, REDIS_CONF))


_store_boot_lock = threading.Lock()


def store_boot(wait=0):
    with _store_boot_lock:
        if _M.loaded:
            return
        r = _redis()
        until = time.time() + wait
        while True:
            try:
                r.ping()
                break
            except Exception as e:
                if not _store_exc(e):
                    raise
                if time.time() >= until:
                    raise StoreError(tx("{0} — systemctl status {1}", "{0} — systemctl status {1}",
                                        _store_msg(e), REDIS_SERVICE)) from None
                time.sleep(1)
        try:
            _store_guard(r)
            data = _store_read(r, _GROUPS)
        except RegistryError:
            raise
        except Exception as e:
            raise StoreError(_store_msg(e)) from None
        _store_publish(data)
        _M.loaded = True


def _store_ready():
    if not _M.loaded:
        store_boot()


def _store_resync(groups):
    try:
        data = _store_read(_redis(), sorted(groups))
    except RegistryError:
        raise
    except Exception as e:
        raise StoreError(_store_msg(e)) from None
    _store_publish(data)
    _mark_bad(groups, False)


def _group_lock(g):
    return {"pending": _pending_lock, "moved": _moved_lock}.get(g, _reg_lock)


class _Tx:
    def __init__(self):
        self.ops = []

    def put(self, c, rec):
        if c is _LINKS and _M.directional and rec.get("subnet") != c.snap.by_id.get(rec["id"], {}).get("subnet"):
            _guard_direction_subnet(ipaddress.ip_network(rec["subnet"], strict=False))
        self.ops.append(("put", c.name, rec["id"], _enc(rec)))

    def drop(self, c, rid):
        self.ops.append(("drop", c.name, rid))

    def order(self, c, ids):
        self.ops.append(("order", c.name, [str(x) for x in ids]))

    def settings(self, obj):
        self.ops.append(("settings", {k: _enc(v) for k, v in obj.items()}))

    def pending(self, nid, names):
        self.ops.append(("pending", nid, [str(x) for x in names]))

    def moved(self, nid, val):
        self.ops.append(("moved", nid, val))

    def pforder(self, keys):
        self.ops.append(("pforder", [str(x) for x in keys]))

    def cdn(self, prov, val):
        self.ops.append(("cdn", prov, val))

    def cdn_host(self, host, val):
        self.ops.append(("cdn_hosts", host, val))

    def directional(self, rid, val):
        self.ops.append(("directional", rid, val))

    def sequence(self, key, value):
        self.ops.append(("sequences", key, value))

    def raw(self, fn):
        self.ops.append(("raw", fn))


def _op_group(op):
    if op[0] in ("put", "drop", "order"):
        return op[1]
    return None if op[0] == "raw" else op[0]


class _TxWork:
    def __init__(self, groups):
        self.colls = {}
        for g in groups:
            if g in _COLLS:
                s = _COLLS[g].snap
                self.colls[g] = ([x["id"] for x in s.rows], dict(s.by_id), dict(s.score))
        self.settings = self.pforder = None
        self.pending = dict(_M.pending) if "pending" in groups else None
        self.moved = dict(_M.moved) if "moved" in groups else None
        self.hashes = {g: dict(getattr(_M, g)) for g in _HASHES if g in groups}

    def emit(self, p, op):
        kind = op[0]
        if kind in ("put", "drop", "order"):
            c = _COLLS[op[1]]
            ids, by, sc = self.colls[op[1]]
        if kind == "put":
            rid, payload = op[2], op[3]
            p.hset(c.hkey, rid, payload)
            if rid not in by:
                sc[rid] = max(sc.values(), default=-1.0) + 1
                ids.append(rid)
                p.zadd(c.okey, {rid: sc[rid]})
            by[rid] = _freeze(json.loads(payload))
        elif kind == "drop":
            rid = op[2]
            p.hdel(c.hkey, rid)
            p.zrem(c.okey, rid)
            if rid in by:
                ids.remove(rid)
                by.pop(rid)
                sc.pop(rid, None)
        elif kind == "order":
            new_ids = op[2]
            if sorted(new_ids) != sorted(ids):
                raise Bad("order_stale", "ترتیبِ تازه با فهرستِ فعلی نمی‌خواند — صفحه را تازه کن و دوباره بکش",
                          "the new order does not match the current list — reload and try again")
            slots = sorted(sc[i] for i in ids)
            moved = {rid: slots[k] for k, rid in enumerate(new_ids) if sc[rid] != slots[k]}
            if moved:
                p.zadd(c.okey, moved)
                sc.update(moved)
            ids[:] = new_ids
        elif kind == "settings":
            p.delete("tnl:settings")
            if op[1]:
                p.hset("tnl:settings", mapping=op[1])
            self.settings = {k: json.loads(v) for k, v in op[1].items()}
        elif kind == "pending":
            nid, names = op[1], op[2]
            if names:
                p.hset("tnl:pending", nid, _enc(names))
                self.pending[nid] = tuple(names)
            else:
                p.hdel("tnl:pending", nid)
                self.pending.pop(nid, None)
        elif kind == "moved":
            nid, val = op[1], op[2]
            if val is None:
                p.hdel("tnl:moved", nid)
                self.moved.pop(nid, None)
            else:
                p.hset("tnl:moved", nid, _enc(val))
                self.moved[nid] = _freeze(val)
        elif kind == "pforder":
            p.set(K_PFORDER, _enc(op[1]))
            self.pforder = tuple(op[1])
        elif kind in _HASHES:
            key, val, m = op[1], op[2], self.hashes[kind]
            if val is None:
                p.hdel("tnl:" + kind, key)
                m.pop(key, None)
            else:
                p.hset("tnl:" + kind, key, _enc(val))
                m[key] = _freeze(val)
        else:
            op[1](p)

    def publish(self):
        for g, (ids, by, sc) in self.colls.items():
            _COLLS[g].snap = _Snap([by[i] for i in ids], sc)
        if self.settings is not None:
            _M.settings = _freeze(settings_full(self.settings))
        if self.pending is not None:
            _M.pending = self.pending
        if self.moved is not None:
            _M.moved = self.moved
        if self.pforder is not None:
            _M.pforder = self.pforder
        for g, m in self.hashes.items():
            setattr(_M, g, m)


def _op_landed(op):
    kind = op[0]
    if kind == "put":
        return _COLLS[op[1]].snap.by_id.get(op[2]) == json.loads(op[3])
    if kind == "drop":
        return op[2] not in _COLLS[op[1]].snap.by_id
    if kind == "order":
        return [x["id"] for x in _COLLS[op[1]].snap.rows] == op[2]
    if kind == "settings":
        return all(_M.settings.get(k) == json.loads(v) for k, v in op[1].items())
    if kind == "pending":
        return _M.pending.get(op[1], ()) == tuple(op[2])
    if kind == "moved":
        return _M.moved.get(op[1]) == op[2]
    if kind == "pforder":
        return _M.pforder == tuple(op[1])
    if kind in _HASHES:
        return getattr(_M, kind).get(op[1]) == op[2]
    return True


def _tx_commit(ops):
    if not ops:
        return
    _store_ready()
    groups = {g for g in map(_op_group, ops) if g}
    if groups & _M.bad:
        _store_resync(groups & _M.bad)
    work = _TxWork(groups)
    p = _redis().pipeline(transaction=True)
    for op in ops:
        work.emit(p, op)
    try:
        p.execute()
    except Exception as e:
        if not _store_exc(e):
            raise
        log_warn("store", "write failed: %s" % str(e)[:300])
        unknown = StoreUnknown(tx("{0} — معلوم نیست این تغییر ذخیره شد یا نه؛ وقتی برگشت، فهرست را دوباره ببین",
                                  "{0} — it is unknown whether this change was saved; when it is back, check the list again",
                                  STORE_DOWN))
        if not groups:
            raise unknown from None
        try:
            _store_resync(groups)
        except StoreError:
            _mark_bad(groups, True)
            raise unknown from None
        if all(_op_landed(op) for op in ops):
            log_warn("store", "the write landed despite the error")
            return
        raise StoreError(tx("ذخیره نشد — {0}", "not saved — {0}", _store_why(e))) from None
    work.publish()


class store_tx:
    def __enter__(self):
        self.t = _Tx()
        return self.t

    def __exit__(self, et, ev, tb):
        if et is None:
            _tx_commit(self.t.ops)
        return False


def store_edit(c, rid, fn):
    cur = c.snap.by_id.get(rid)
    if cur is None:
        return None
    new = _thaw(cur)
    fn(new)
    if new != cur:
        with store_tx() as t:
            t.put(c, new)
    return c.snap.by_id.get(rid)


_store_issues = []


def _store_health():
    global _store_issues
    issues = []
    try:
        r = _redis()
        _store_guard(r)
        info = r.info("persistence")
        if info.get("aof_last_write_status", "ok") != "ok":
            issues.append(tx("ردیس نتوانست دادهٔ پنل را روی دیسک بنویسد (aof_last_write_status)",
                             "Redis could not write the panel's data to disk (aof_last_write_status)"))
        if info.get("aof_last_bgrewrite_status", "ok") != "ok":
            issues.append(tx("فشرده‌سازیِ فایلِ ردیس (AOF rewrite) شکست خورد",
                             "compacting the Redis file (AOF rewrite) failed"))
        for g in sorted(_M.bad):
            with _group_lock(g):
                if g in _M.bad:
                    _store_resync({g})
    except Exception as e:
        issues.append(_store_msg(e))
    try:
        st = os.statvfs(REDIS_DIR)
        free = st.f_bavail * st.f_frsize
        if free < STORE_FREE_MIN:
            issues.append(tx("روی دیسکِ ردیس فقط {0:.1f} گیگابایت جا مانده — اگر پر شود، پنل هیچ تغییری را ذخیره نمی‌کند",
                             "only {0:.1f} GB is left on the Redis disk — if it fills up, the panel saves no change",
                             free / 1e9))
    except OSError:
        pass
    if _M.bad:
        issues.append(tx("این بخش‌ها بعد از خطای ذخیره هنوز با ردیس هماهنگ نشده‌اند: {0}",
                         "these parts are still out of sync with Redis after a save error: {0}", sorted(_M.bad)))
    with _events_lock:
        backlog = len(_ev_out)
    if backlog and time.time() - _ev_saved[0] > 60:
        issues.append(tx("{0} رویدادِ لاگ هنوز در ردیس ذخیره نشده", "{0} log events are not saved in Redis yet", backlog))
    _store_issues = issues


_TUNING_DEFAULTS = {
    "suspect_backoff": [600, 1800, 3600],
    "dead_retest_secs": 21600,
    "probe_min_pct": 15,
    "ladder_revive": [45, 180, 600],
    "sock_buf_mb": 16,
    "tcp_buf_mb": 16,
}
REVIVE_STEP_MIN, REVIVE_STEP_MAX = 10, 3600
BACKOFF_STEP_MIN, BACKOFF_STEP_MAX = 1, 86400
_TUNING_LIST_RANGES = {"suspect_backoff": (BACKOFF_STEP_MIN, BACKOFF_STEP_MAX),
                       "ladder_revive": (REVIVE_STEP_MIN, REVIVE_STEP_MAX)}
_PROBE_SAMPLES = 20
_TUNING_LIST_LABELS = {"suspect_backoff": tx("زمان‌بندیِ تستِ مجددِ موقت‌سوخته", "retest schedule of a suspect IP"),
                       "ladder_revive": tx("صبر پیش از تلاشِ دوبارهٔ نردبان", "wait before the ladder tries again")}
_TUNING_NUM_LABELS = {"dead_retest_secs": tx("بازهٔ تستِ IP مرده", "retest of a dead IP"),
                      "probe_min_pct": tx("حداقلِ بسته‌های برگشتی", "minimum returned packets"),
                      "sock_buf_mb": tx("بافرِ سوکتِ udp/raw", "udp/raw socket buffer"),
                      "tcp_buf_mb": tx("بافرِ سوکتِ TCP", "TCP socket buffer")}
_TUNING_STEPS = {"probe_min_pct": 5}
_TUNING_RANGES = {
    "dead_retest_secs": (5, 86400),
    "probe_min_pct": (5, 100),
    "sock_buf_mb": (0, 64),
    "tcp_buf_mb": (0, 64),
}


def _raw_proto_owner(proto):
    for name, num in CORE_RAW_PROFILE_PROTOS.items():
        if num == int(proto) and name != "bare":
            return name
    return ""


def _check_raw_proto(proto):
    if not 1 <= int(proto) <= 255:
        raise Bad("bad_raw_proto", "شمارهٔ پروتکلِ IP باید بینِ 1 تا 255 باشد", "the IP protocol number must be from 1 to 255")
    owner = _raw_proto_owner(proto)
    if owner:
        raise Bad("raw_proto_taken",
                  "پروتکلِ {0} مالِ پروفایلِ «{1}» است. این حامل هیچ هدری نمی‌سازد، پس پاکت با "
                  "شمارهٔ {0} بیرون می‌رود ولی جای هدرِ {1} دادهٔ رمزشده دارد — دستگاه‌های میانِ راه "
                  "آن را بدشکل می‌بینند و می‌اندازند. پروفایلِ «{1}» را انتخاب کن که هدرش را هم می‌سازد.",
                  "protocol {0} belongs to the '{1}' profile. This carrier builds no header, so the packet leaves "
                  "with protocol {0} but has encrypted data where the {1} header should be — middleboxes see it "
                  "as malformed and drop it. Pick the '{1}' profile, which builds the header too.",
                  int(proto), owner)


def _validate_tuning(raw, base):
    out = dict(_TUNING_DEFAULTS)
    out.update({k: base[k] for k in _TUNING_DEFAULTS if k in base})
    if not isinstance(raw, dict):
        return out
    for k, (lo, hi) in _TUNING_RANGES.items():
        if k in raw and raw[k] in (None, ""):
            raise Bad("tuning_empty", "«{0}» را خالی نگذار — عددی بینِ {1} تا {2} بگذار",
                      "'{0}' must not be empty — enter a number from {1} to {2}", _TUNING_NUM_LABELS[k], lo, hi)
        if k in raw:
            try:
                v = int(raw[k])
            except (TypeError, ValueError):
                raise Bad("tuning_not_int", "«{0}» باید عددِ صحیح باشد", "'{0}' must be a whole number",
                          _TUNING_NUM_LABELS[k])
            step = _TUNING_STEPS.get(k, 0)
            if step and v % step:
                raise Bad("tuning_step", "«{0}» باید مضربی از {1} باشد — {2} پذیرفته نیست",
                          "'{0}' must be a multiple of {1} — {2} is not accepted", _TUNING_NUM_LABELS[k], step, v)
            if not lo <= v <= hi:
                raise Bad("tuning_range", "«{0}» باید بینِ {1} تا {2} باشد — {3} پذیرفته نیست",
                          "'{0}' must be from {1} to {2} — {3} is not accepted", _TUNING_NUM_LABELS[k], lo, hi, v)
            out[k] = v
    for k, (lo, hi) in _TUNING_LIST_RANGES.items():
        if k not in raw:
            continue
        try:
            steps = [int(x) for x in raw[k]] if isinstance(raw[k], (list, tuple)) else []
        except (TypeError, ValueError):
            steps = []
        if not steps:
            raise Bad("tuning_list", "«{0}» باید یک یا چند عددِ صحیح بینِ {1} تا {2} ثانیه باشد",
                      "'{0}' must be one or more whole numbers from {1} to {2} seconds", _TUNING_LIST_LABELS[k], lo, hi)
        for iv in steps:
            if not lo <= iv <= hi:
                raise Bad("tuning_range", "«{0}» باید بینِ {1} تا {2} ثانیه باشد — {3} پذیرفته نیست",
                          "'{0}' must be from {1} to {2} seconds — {3} is not accepted", _TUNING_LIST_LABELS[k], lo, hi, iv)
        out[k] = steps
    return out


def _settings_tuning():
    tn = get_settings()["tuning"]
    return {k: tn[k] for k, dv in _TUNING_DEFAULTS.items() if tn[k] != dv}


_SETTINGS_RESET = {
    "reconcile_mode": "alert",
    "reconcile_interval": 15,
    "poll_interval": 2,
    "ui_interval": 2,
    "uptime_window": 1,
    "ech_refresh_mins": 15,
    "agent_delivery": "push",
    "core_delivery": "push",
    "dl_proxy_on": False,
    "dl_proxy_id": "",
    "api_external": False,
}


def settings_defaults():
    return {**_SETTINGS_RESET, "log_hidden": [], "api_token_hash": "", "tuning": dict(_TUNING_DEFAULTS), "cdn_edges": []}


def settings_full(raw):
    d = settings_defaults()
    d.update(raw)
    return d


DELIVERY_MODES = ("push", "github", "panel")


def get_settings():
    _store_ready()
    return dict(_M.settings)


SETTINGS_RANGES = {"reconcile_interval": (5, 3600), "poll_interval": (0.3, 60),
                   "ui_interval": (0.3, 60), "ech_refresh_mins": (1, 1440)}
UPTIME_WINDOWS = (1, 3, 6, 8, 12, 24)


_SETTING_LABELS = {"reconcile_interval": tx("بازهٔ بررسیِ ترمیم", "repair check interval"),
                   "poll_interval": tx("بازهٔ پایشِ فلیت", "fleet poll interval"),
                   "ui_interval": tx("بازهٔ رفرشِ نمایش", "screen refresh interval"),
                   "ech_refresh_mins": tx("بازهٔ تازه‌سازیِ کلیدِ ECH", "ECH key refresh interval")}


def _setting_num(d, k, whole=False, off=False):
    label = _SETTING_LABELS[k]
    if whole:
        v = _int_or(d[k], Bad("bad_number", "«{0}» باید عددِ صحیح باشد", "'{0}' must be a whole number", label))
    else:
        v = round(_num_or(d[k], Bad("bad_number", "«{0}» باید عدد باشد", "'{0}' must be a number", label)), 2)
    if off and v == 0:
        return 0.0
    lo, hi = SETTINGS_RANGES[k]
    if off and not lo <= v <= hi:
        raise Bad("setting_range", "«{0}» باید 0 (خاموش) یا بینِ {1} تا {2} باشد — {3} پذیرفته نیست",
                  "'{0}' must be 0 (off) or from {1} to {2} — {3} is not accepted", label, lo, hi, str(d[k]).strip())
    if not lo <= v <= hi:
        raise Bad("setting_range", "«{0}» باید بینِ {1} تا {2} باشد — {3} پذیرفته نیست",
                  "'{0}' must be from {1} to {2} — {3} is not accepted", label, lo, hi, str(d[k]).strip())
    return v


def validate_settings(d):
    out = get_settings()
    if "reconcile_mode" in d:
        m = str(d["reconcile_mode"]).strip().lower()
        if m not in ("auto", "alert"):
            raise Bad("bad_reconcile_mode", "حالت باید auto یا alert باشد", "the mode must be auto or alert")
        out["reconcile_mode"] = m
    if "reconcile_interval" in d and d["reconcile_interval"] not in (None, ""):
        out["reconcile_interval"] = _setting_num(d, "reconcile_interval", whole=True)
    for k in ("poll_interval", "ui_interval"):
        if k in d and d[k] not in (None, ""):
            out[k] = _setting_num(d, k)
    if "uptime_window" in d and d["uptime_window"] not in (None, ""):
        w = _int_or(d["uptime_window"], Bad("bad_number", "پنجرهٔ نوارِ آپ‌تایم باید عددِ صحیح باشد",
                                            "the uptime chart window must be a whole number"))
        if w not in UPTIME_WINDOWS:
            raise Bad("bad_uptime_window", "پنجرهٔ نوارِ آپ‌تایم باید یکی از {0} ساعت باشد — {1} پذیرفته نیست",
                      "the uptime chart window must be one of {0} hours — {1} is not accepted",
                      tx_join("، ", [str(h) for h in UPTIME_WINDOWS], ", "), w)
        out["uptime_window"] = w
    if "ech_refresh_mins" in d and d["ech_refresh_mins"] not in (None, ""):
        out["ech_refresh_mins"] = _setting_num(d, "ech_refresh_mins", off=True)
    for k in ("agent_delivery", "core_delivery"):
        if k in d:
            m = str(d[k]).strip().lower()
            if m not in DELIVERY_MODES:
                raise Bad("bad_delivery", "حالتِ تحویل باید یکی از push / github / panel باشد",
                          "the delivery mode must be push, github or panel")
            out[k] = m
    if "api_external" in d:
        out["api_external"] = bool(d["api_external"])
    if "dl_proxy_on" in d or "dl_proxy_id" in d:
        on = bool(d.get("dl_proxy_on", out.get("dl_proxy_on")))
        pid = str(d.get("dl_proxy_id", out.get("dl_proxy_id")) or "").strip()
        if on:
            if not pid:
                raise Bad("proxy_missing", "یک پروکسی از فهرست انتخاب کن", "pick a proxy from the list")
            if not get_proxy(pid):
                raise Bad("proxy_not_found", "پروکسی پیدا نشد — شاید حذف شده باشد", "proxy not found — it may have been deleted")
        out["dl_proxy_on"], out["dl_proxy_id"] = on, pid if on else ""
    if "log_hidden" in d:
        raw = d["log_hidden"]
        if not isinstance(raw, list):
            raise Bad("bad_log_filter", "فهرستِ فیلترِ لاگ باید یک آرایه باشد", "the log filter must be an array")
        picked = {str(x) for x in raw}
        bad = sorted(picked - set(EV_TYPE_GROUP))
        if bad:
            raise Bad("unknown_event_type", "این نوعِ رویداد را نمی‌شناسم: {0}", "unknown event type: {0}", bad)
        out["log_hidden"] = [t for t, _g, _label in EV_TYPES if t in picked]
    if "tuning" in d:
        out["tuning"] = _validate_tuning(d["tuning"], out.get("tuning"))
    if "cdn_edges" in d:
        out["cdn_edges"] = _cdn_edges(d["cdn_edges"])
    return out


CDN_EDGES_MAX = 64


def _cdn_edges(raw):
    if not isinstance(raw, list):
        raise Bad("bad_cdn_edges", "فهرستِ آی‌پی‌های لبه باید یک آرایه باشد", "the edge IP list must be an array")
    out = []
    for x in raw:
        v = str(x or "").strip()
        if not v:
            continue
        h, sep, p = v.rpartition(":")
        if not sep:
            h, p = v, ""
        if not re.match(_IP4_RE, h) or (sep and not p.isdigit()):
            raise Bad("bad_cdn_edge", "آی‌پیِ لبهٔ نامعتبر: {0} — IPv4 یا IPv4:پورت بنویس",
                      "invalid edge IP: {0} — write IPv4 or IPv4:port", v)
        if sep and int(p) not in _EDGE_PLAIN_PORTS + _EDGE_TLS_PORTS:
            raise Bad("bad_cdn_edge_port", "پورتِ {0} در «{1}» پورتِ لبهٔ CDN نیست — یکی از این‌ها باشد: {2}",
                      "port {0} in '{1}' is not a CDN edge port — use one of: {2}", p, v,
                      list(_EDGE_TLS_PORTS + _EDGE_PLAIN_PORTS))
        v = h + (":%d" % int(p) if sep else "")
        if v not in out:
            out.append(v)
    if len(out) > CDN_EDGES_MAX:
        raise Bad("cdn_edges_too_many", "فهرستِ آی‌پی‌های لبه حداکثر {0} تا می‌گیرد", "the edge IP list takes at most {0}", CDN_EDGES_MAX)
    return out


_moved_lock = threading.Lock()


def _moved_note(nid, new, new_port):
    with _moved_lock:
        prev = _M.moved.get(nid)
        fresh = not prev or (prev.get("to"), prev.get("to_port")) != (new, new_port)
        if fresh:
            with store_tx() as t:
                t.moved(nid, {"to": new, "to_port": new_port})
        return fresh


def _moved_clear(nid):
    with _moved_lock:
        if nid in _M.moved:
            with store_tx() as t:
                t.moved(nid, None)


def _moved_gc(valid):
    stale = [k for k in _M.moved if k not in valid]
    if not stale:
        return
    try:
        with _moved_lock, store_tx() as t:
            for k in stale:
                t.moved(k, None)
    except StoreError as e:
        log_warn("moved", str(e))


def moved_to(nid):
    v = _M.moved.get(nid)
    return v["to"] if v else ""


def moved_port(nid):
    v = _M.moved.get(nid)
    return int(v.get("to_port") or 0) if v else 0


def moved_addr(nid):
    v = _M.moved.get(nid)
    return ("%s:%d" % (v["to"], int(v.get("to_port") or 0))) if v else ""


def _set_drift(lid, val):
    with _drift_lock:
        if val:
            _drift[lid] = True
        else:
            _drift.pop(lid, None)


def link_drift(lid):
    with _drift_lock:
        return lid in _drift


def secret_eq(a, b):
    return hmac.compare_digest(str(a).encode("utf-8", "surrogatepass"),
                               str(b).encode("utf-8", "surrogatepass"))


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITERS)
    return salt, dk.hex()


def verify_password(conf, password):
    try:
        _, got = hash_password(password, conf.get("salt", ""))
    except Exception:
        return False
    return secret_eq(got, conf.get("hash", ""))


_sess_lock = threading.Lock()


def sess_epoch(conf):
    try:
        return int(conf.get("sess_epoch") or 0)
    except (TypeError, ValueError):
        return 0


def bump_sess_epoch(conf):
    with _sess_lock:
        nxt = sess_epoch(conf) + 1
        try:
            stored = load_conf()
        except Exception:
            stored = dict(conf)
        stored["sess_epoch"] = nxt
        save_json(WEB_CONF, stored)
        conf["sess_epoch"] = nxt
        return nxt


def make_token(conf, user):
    body = f"{user}|{int(time.time()) + SESSION_TTL}|{sess_epoch(conf)}"
    sig = hmac.new(bytes.fromhex(conf["secret"]), body.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{body}|{sig}".encode()).decode()


def check_token(conf, token):
    try:
        user, exp, epoch, sig = base64.urlsafe_b64decode(token.encode()).decode().rsplit("|", 3)
    except Exception:
        return None
    body = f"{user}|{exp}|{epoch}"
    good = hmac.new(bytes.fromhex(conf["secret"]), body.encode(), hashlib.sha256).hexdigest()
    if not secret_eq(good, sig):
        return None
    try:
        if int(exp) < int(time.time()) or int(epoch) != sess_epoch(conf):
            return None
    except (TypeError, ValueError):
        return None
    return user if user == conf.get("user") else None


FAIL_WINDOW = 300
FAIL_LIMIT = 8
FAIL_MAX_KEYS = 4096
LOGIN_GATE = 4

_fails = {}
_fails_lock = threading.Lock()
_login_gate = threading.BoundedSemaphore(LOGIN_GATE)
_blk_logged = {}


def _fails_trim(now):
    while _fails:
        oldest = next(iter(_fails))
        if now - _fails[oldest][1] <= FAIL_WINDOW:
            break
        del _fails[oldest]
    while len(_fails) >= FAIL_MAX_KEYS:
        del _fails[next(iter(_fails))]


def rate_limited(ip):
    with _fails_lock:
        rec = _fails.get(ip)
        if not rec:
            return False
        if time.time() - rec[1] > FAIL_WINDOW:
            del _fails[ip]
            return False
        return rec[0] >= FAIL_LIMIT


def note_fail(ip):
    with _fails_lock:
        now = time.time()
        _fails_trim(now)
        rec = _fails.get(ip)
        if rec and now - rec[1] <= FAIL_WINDOW:
            rec[0] += 1
        else:
            _fails.pop(ip, None)
            _fails[ip] = [1, now]


def is_ipv4(s):
    try:
        return isinstance(ipaddress.ip_address(s), ipaddress.IPv4Address)
    except Exception:
        return False


def _global_v4(s):
    return is_ipv4(s) and ipaddress.ip_address(s).is_global


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


UA_MAX = 140
UA_BROWSERS = (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
               ("Chrome/", "Chrome"), ("Version/", "Safari"))
UA_SYSTEMS = (("Windows NT 10.0", "Windows 10/11"), ("Windows NT", "Windows"),
              ("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"),
              ("CrOS", "ChromeOS"), ("Mac OS X", "macOS"), ("X11", "Linux"), ("Linux", "Linux"))


def ua_clean(ua):
    out = "".join(c for c in str(ua) if c.isprintable())
    return out.replace("\u2190", "-").strip()


def ua_browser(ua):
    for tag, name in UA_BROWSERS:
        i = ua.find(tag)
        if i < 0:
            continue
        ver = ua[i + len(tag):].split(".")[0].split(" ")[0]
        return "%s %s" % (name, ver) if ver.isdigit() else name
    return ""


def ua_system(ua):
    for tag, name in UA_SYSTEMS:
        if tag in ua:
            return name
    return ""


def fail_count(ip):
    with _fails_lock:
        rec = _fails.get(ip)
        return rec[0] if rec else 0


def _gate(store, key, gap, cap):
    now = time.time()
    if now - store.get(key, 0.0) < gap:
        return False
    store.pop(key, None)
    store[key] = now
    while len(store) > cap:
        del store[next(iter(store))]
    return True


def note_blocked(ip):
    with _fails_lock:
        return _gate(_blk_logged, ip, FAIL_WINDOW, FAIL_MAX_KEYS)


def log_internal(where):
    sys.stderr.write("tnl-central: %s failed\n%s" % (where, traceback.format_exc()))
    sys.stderr.flush()


WARN_GAP = 60
WARN_MAX_KEYS = 512
_warn_last = {}
_warn_lock = threading.Lock()


def log_warn(key, msg):
    with _warn_lock:
        if not _gate(_warn_last, key, WARN_GAP, WARN_MAX_KEYS):
            return
    print("tnl-central: %s: %s" % (key, msg), file=sys.stderr, flush=True)


def load_nodes():
    _store_ready()
    return list(_NODES.snap.rows)


def load_links():
    _store_ready()
    return list(_LINKS.snap.rows)


def get_node(nid):
    _store_ready()
    return _NODES.snap.by_id.get(nid)


def get_link(lid):
    _store_ready()
    return _LINKS.snap.by_id.get(lid)


def load_proxies():
    _store_ready()
    return list(_PROXIES.snap.rows)


def get_proxy(pid):
    _store_ready()
    return _PROXIES.snap.by_id.get(pid)


def node_proxy(node):
    if not (node or {}).get("proxy_on"):
        return ""
    p = get_proxy(str(node.get("proxy_id") or ""))
    return proxy_url(p) if p else ""


def _pending_add(node_id, name):
    if not node_id or not name:
        return True
    with _pending_lock:
        cur = _M.pending.get(node_id, ())
        if name in cur:
            return True
        try:
            with store_tx() as t:
                t.pending(node_id, cur + (name,))
            return True
        except StoreError as e:
            log_warn("pending", str(e))
            return False


def _pending_remove(node_id, name):
    with _pending_lock:
        cur = _M.pending.get(node_id, ())
        if name not in cur:
            return
        try:
            with store_tx() as t:
                t.pending(node_id, [x for x in cur if x != name])
        except StoreError as e:
            log_warn("pending", str(e))


def _pending_names(node_id):
    _store_ready()
    return list(_M.pending.get(node_id, ()))


def _pending_counts():
    _store_ready()
    return {k: len(v) for k, v in _M.pending.items()}


def _pending_gc(valid):
    stale = [k for k in _M.pending if k not in valid]
    if not stale:
        return
    try:
        with _pending_lock, store_tx() as t:
            for k in stale:
                t.pending(k, ())
    except StoreError as e:
        log_warn("pending", str(e))


_hold_lock = threading.Lock()
_held_names = {}


def _name_hold(owner, nids, name):
    with _hold_lock:
        _held_names[owner] = ({x for x in nids if x}, name)


def _name_free(owner):
    with _hold_lock:
        _held_names.pop(owner, None)


def _name_busy(nid, name):
    with _hold_lock:
        return any(name == nm and nid in ids for ids, nm in _held_names.values())


_EV_END_MISSING = {"srv": tx("نودِ سرورِ این تونل پیدا نشد", "the server node of this tunnel was not found"),
                   "cli": tx("نودِ کلاینتِ این تونل پیدا نشد", "the client node of this tunnel was not found")}


def _srv_is_a(L):
    return L.get("server_side") != "b"


def _node_id_of(L, end):
    return L.get("a_node") if (end == "srv") == _srv_is_a(L) else L.get("b_node")


def _client_node(L):
    return get_node(_node_id_of(L, "cli"))


_PX_CLOSED = tx("پروکسی اتصال را بست", "the proxy closed the connection")
_PX_WANTS_AUTH = tx("پروکسی یوزر/پسورد می‌خواهد", "the proxy wants a username and password")
_PX_BAD_AUTH = tx("یوزر/پسوردِ پروکسی پذیرفته نشد", "the proxy rejected the username and password")
_PX_BAD_METHOD = tx("پروکسی روشِ احرازِ ما را نپذیرفت", "the proxy rejected our authentication method")
_PX_AUTH_CLOSED = tx("پروکسی هنگامِ احراز اتصال را بست", "the proxy closed the connection during authentication")


def _recvn(s, n, closed=_PX_CLOSED):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise OSError(closed)
        buf += c
    return buf


def _socks5_hello(s, pu, pw):
    s.sendall(b"\x05\x02\x00\x02" if pu else b"\x05\x01\x00")
    ver, method = _recvn(s, 2)
    if ver != 5:
        raise OSError(tx("پاسخِ پروکسی SOCKS5 نیست", "the proxy's answer is not SOCKS5"))
    if method == 2:
        if not pu:
            raise OSError(_PX_WANTS_AUTH)
        u, w = pu.encode(), (pw or "").encode()
        s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(w)]) + w)
        if _recvn(s, 2, _PX_AUTH_CLOSED)[1] != 0:
            raise OSError(_PX_BAD_AUTH)
    elif method != 0:
        raise OSError(_PX_BAD_METHOD)


def _socks5_socket(ph, pp, pu, pw, dh, dp, timeout):
    s = socket.create_connection((ph, pp), timeout)
    try:
        s.settimeout(timeout)
        _socks5_hello(s, pu, pw)
        try:
            addr = b"\x01" + socket.inet_aton(dh)
        except OSError:
            hb = dh.encode()
            addr = b"\x03" + bytes([len(hb)]) + hb
        s.sendall(b"\x05\x01\x00" + addr + int(dp).to_bytes(2, "big"))
        rep = _recvn(s, 4)
        if rep[1] != 0:
            raise OSError(tx("پروکسیِ SOCKS5 اتصال به مقصد را نساخت (کدِ {0})",
                             "the SOCKS5 proxy did not open the connection to the target (code {0})", rep[1]))
        atyp = rep[3]
        _recvn(s, 4 if atyp == 1 else 16 if atyp == 4 else _recvn(s, 1)[0])
        _recvn(s, 2)
        return s
    except Exception:
        s.close()
        raise


def _http_connect_line(s, pu, pw, dh, dp):
    req = f"CONNECT {dh}:{dp} HTTP/1.1\r\nHost: {dh}:{dp}\r\n"
    if pu:
        req += "Proxy-Authorization: Basic " + base64.b64encode(f"{pu}:{pw or ''}".encode()).decode() + "\r\n"
    s.sendall((req + "\r\n").encode())
    buf = b""
    while b"\r\n" not in buf:
        c = s.recv(4096)
        if not c:
            raise OSError(tx("پروکسی بدونِ پاسخ اتصال را بست", "the proxy closed the connection without an answer"))
        buf += c
        if len(buf) > 8192:
            break
    if not buf.startswith(b"HTTP/"):
        raise OSError(tx("پاسخِ پروکسی HTTP نیست", "the proxy's answer is not HTTP"))
    return buf


def _http_connect_socket(ph, pp, pu, pw, dh, dp, timeout):
    s = socket.create_connection((ph, pp), timeout)
    try:
        s.settimeout(timeout)
        buf = _http_connect_line(s, pu, pw, dh, dp)
        while b"\r\n\r\n" not in buf:
            c = s.recv(4096)
            if not c:
                raise OSError(_PX_CLOSED)
            buf += c
            if len(buf) > 65536:
                raise OSError(tx("پاسخِ پروکسی بیش از حد بزرگ است", "the proxy's answer is too large"))
        line = buf.split(b"\r\n", 1)[0].decode(errors="replace")
        if " 200" not in line:
            raise OSError(tx("پروکسی CONNECT را رد کرد: {0}", "the proxy refused CONNECT: {0}", line[:80]))
        return s
    except Exception:
        s.close()
        raise


NODE_WIRE = {
    "ping": "pg", "list": "ls", "check": "ck", "tunnel": "mk", "delete": "dl",
    "update": "up", "wipe": "wz", "portfw": "pf", "portfw-edit": "pe", "portfw-next": "pn",
    "portcheck": "pc", "speedtest": "sd", "edge-status": "es", "peer-status": "ps", "peer-select": "pl",
    "pool-select": "qs", "retest-now": "rt", "ech-update": "eu",
    "core-put": "cp", "core-apply": "ca", "set-update-key": "sk", "kernel-tune": "kt", "link-enable": "le",
    "core-restart": "cr", "front": "fr", "directional": "dr", "directional-check": "dc",
}


NODE_OP_TIMEOUT = 30
NODE_UPLOAD_TIMEOUT = 200


def wire(endpoint):
    try:
        return NODE_WIRE[endpoint]
    except KeyError:
        raise Bad("unknown_node_route", "مسیرِ ناشناخته روی نود: {0!r}", "unknown route on the node: {0!r}", endpoint)


def proxy_parts(proxy):
    pu = urllib.parse.urlparse(proxy)
    uq = lambda v: urllib.parse.unquote(v) if v else v
    return pu.scheme, pu.hostname, pu.port, uq(pu.username) or "", uq(pu.password) or ""


def _proxy_socket(proxy, dh, dp, timeout):
    scheme, host, port, user, pw = proxy_parts(proxy)
    fn = _socks5_socket if scheme == "socks5" else _http_connect_socket
    return fn(host, port, user, pw, dh, dp, timeout)


def _net_why(e):
    r = getattr(e, "reason", None)
    if isinstance(r, BaseException):
        e = r
    if len(e.args) == 1 and isinstance(e.args[0], Tx):
        return e.args[0]
    return str(getattr(e, "strerror", None) or e)


_NODE_CUT = tx("نود وسطِ ارسال اتصال را بست", "the node closed the connection during the upload")
_PIN_BAD = tx("گواهیِ TLSِ نود با جوابِ امضاشده‌اش جور نیست؛ چیزی سرِ راه است",
              "the node's TLS certificate does not match its signed answer; something on the path intercepts it")
_NODE_TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_NODE_TLS.check_hostname = False
_NODE_TLS.verify_mode = ssl.CERT_NONE
_NODE_TLS.minimum_version = ssl.TLSVersion.TLSv1_2
_node_pins = {}


def _node_http(status):
    return {"ok": False, "error": tx("پاسخِ HTTP {0} از نود", "HTTP {0} answer from the node", status)}


def _node_key(node):
    return node.get("id") or node.get("host") or ""


def _node_tls(node, timeout):
    dh, dp = node["host"], int(node["port"])
    proxy = node_proxy(node)
    raw = _proxy_socket(proxy, dh, dp, timeout) if proxy else socket.create_connection((dh, dp), timeout)
    try:
        s = _NODE_TLS.wrap_socket(raw)
    except ssl.SSLError as e:
        raw.close()
        raise OSError(tx("دستِ TLS با نود نشد ({0})", "the TLS handshake with the node failed ({0})",
                         e.reason or type(e).__name__)) from None
    except BaseException:
        raw.close()
        raise
    return s, hashlib.sha256(s.getpeercert(True)).hexdigest()


def _node_sock(node, timeout):
    key = _node_key(node)
    s, pin = _node_tls(node, timeout)
    if pin == _node_pins.get(key):
        return s
    path = f"/api/{wire('ping')}"
    out = _node_exchange(node, s, "GET", path, None)
    if _stale_ctr(node, out):
        s, pin = _node_tls(node, timeout)
        out = _node_exchange(node, s, "GET", path, None)
    if not out.get("ok"):
        raise OSError(out.get("error") or _PIN_BAD)
    if out.get("pin") != pin:
        raise OSError(_PIN_BAD)
    _node_pins[key] = pin
    s, got = _node_tls(node, timeout)
    if got != pin:
        s.close()
        raise OSError(_PIN_BAD)
    return s


def _node_exchange(node, sock, method, path, data):
    conn = http.client.HTTPConnection(node["host"], int(node["port"]))
    conn.sock = sock
    try:
        headers = _auth_headers(node, method, path, data)
        ctr = headers["X-Ctr"]
        if data is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        return _node_reply(node, ctr, r.status, r.read(), r.getheader("X-Resp-Sig", ""))
    finally:
        conn.close()


def _node_reply(node, ctr, status, raw, sig):
    if not _resp_verified(node, ctr, status, raw, sig):
        return _unsigned_reply()
    try:
        out = json.loads(raw.decode())
    except ValueError:
        out = None
    return out if isinstance(out, dict) else _node_http(status)


def _node_offline(node, e):
    why = _net_why(e)
    if node_proxy(node):
        why = tx("پروکسی: {0}", "proxy: {0}", why)
    return {"ok": False, "offline": True, "error": tx_cut(why, 90)}


_SIGN_KEY = None


def _genrsa(path):
    subprocess.run(["openssl", "genrsa", "-out", path, "2048"], check=True, capture_output=True)
    os.chmod(path, 0o600)


def _signing_keys():
    global _SIGN_KEY
    if _SIGN_KEY:
        return _SIGN_KEY
    priv = os.path.join(CENTRAL_DIR, "sign_key.pem")
    if not os.path.isfile(priv):
        _genrsa(priv)
    pub = subprocess.run(["openssl", "rsa", "-in", priv, "-pubout"], check=True, capture_output=True).stdout.decode()
    _SIGN_KEY = (priv, pub)
    return _SIGN_KEY


SIGN_PREV_DIR = os.path.join(CENTRAL_DIR, "sign_prev")
SIGN_PREV_RE = re.compile(r"^[0-9]{1,20}\.pem$")
_sign_lock = threading.Lock()
_issued_last = 0


def _sign(text, priv=None):
    try:
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", priv or _signing_keys()[0]],
                             input=text.encode(), check=True, capture_output=True).stdout
        return base64.b64encode(sig).decode()
    except Exception:
        return ""


def _issued_ms():
    global _issued_last
    with _sign_lock:
        _issued_last = max(int(time.time() * 1000), _issued_last + 1)
        return _issued_last


def _grant(kind, arch, version, sha):
    text = "tnl-manifest-v1\nkind=%s\narch=%s\nversion=%s\nsha256=%s\nissued_ms=%d" % (
        kind, arch, version, sha, _issued_ms())
    return {"manifest": text, "sig": _sign(text)}


def _panel_key_b64():
    return base64.b64encode(_signing_keys()[1].encode()).decode()


def _rotation(pub, prev):
    text = "tnl-rotate-v1\npubkey_sha256=%s" % hashlib.sha256(pub.strip().encode()).hexdigest()
    return {"rotate": text, "sig": _sign(text, prev)}


def _prev_keys():
    try:
        names = [n for n in os.listdir(SIGN_PREV_DIR) if SIGN_PREV_RE.match(n)]
    except OSError:
        return []
    return [os.path.join(SIGN_PREV_DIR, n) for n in sorted(names, key=lambda n: int(n[:-4]), reverse=True)]


def _keep_prev(name, data):
    os.makedirs(SIGN_PREV_DIR, mode=0o700, exist_ok=True)
    save_bytes(os.path.join(SIGN_PREV_DIR, name), data, 0o600)


def _retire_sign_key():
    with open(_signing_keys()[0], "rb") as f:
        _keep_prev("%d.pem" % time.time_ns(), f.read())


def _rotate_sign_key():
    global _SIGN_KEY
    priv, _ = _signing_keys()
    new = priv + ".new"
    _genrsa(new)
    _retire_sign_key()
    os.replace(new, priv)
    _SIGN_KEY = None


def api_sign_key_rotate(d):
    with _sign_lock:
        _rotate_sign_key()
    nodes = load_nodes()
    got = [(n.get("name") or n["id"], r) for n, r in zip(nodes, parallel_map(_ensure_update_key, nodes, workers=16))]
    no_key = [nm for nm, r in got if r.get("code") == "no_update_key"]
    other_key = [nm for nm, r in got if r.get("code") == "key_mismatch"]
    pending = [nm for nm, r in got if not r.get("ok") and r.get("code") not in ("no_update_key", "key_mismatch")]
    took = len(nodes) - len(pending) - len(no_key) - len(other_key)
    log_event("warn" if pending or no_key or other_key else "ok", "sign-key",
              tx("کلیدِ امضای آپدیت عوض شد", "the update signing key was rotated"),
              tx("کلیدِ تازه به {0} نود از {1} رسید{2}{3}{4}", "{0} of {1} nodes took the new key{2}{3}{4}", took, len(nodes),
                 tx("؛ بی‌پاسخ یا با خطا، با آپدیتِ بعدی‌شان: {0}", "; no answer or an error, with their next update: {0}",
                    pending) if pending else "",
                 tx("؛ بدونِ کلید، نصبِ دوباره لازم: {0}", "; without a key, reinstall needed: {0}", no_key) if no_key else "",
                 tx("؛ کلیدِ پنلِ دیگر، نصبِ دوباره لازم: {0}", "; another panel's key, reinstall needed: {0}",
                    other_key) if other_key else ""))
    return {"ok": True, "rotated": took, "pending": pending, "no_key": no_key, "other_key": other_key}


def _ensure_update_key(node):
    try:
        _, pub = _signing_keys()
    except Exception as e:
        return {"ok": False, "code": "panel", "error": tx("کلیدِ امضایِ پنل ساخته نشد (openssl?): {0}",
                                                          "the panel's signing key was not created (openssl?): {0}",
                                                          str(e)[:80])}
    r = node_call(node, "set-update-key", "POST", {"pubkey": pub}, timeout=15)
    for prev in _prev_keys() if r.get("code") == "key_mismatch" else ():
        r = node_call(node, "set-update-key", "POST", {"pubkey": pub, **_rotation(pub, prev)}, timeout=15)
        if r.get("code") != "key_mismatch":
            break
    if r.get("ok"):
        return r
    nm = node.get("name", "?")
    if r.get("offline"):
        return {"ok": False, "code": "offline", "error": tx("نودِ «{0}» جواب نداد", "node '{0}' did not answer", nm)}
    if r.get("code") == "no_update_key":
        return {"ok": False, "code": "no_update_key",
                "error": tx("نودِ «{0}» بدونِ کلیدِ امضای پنل نصب شده و آپدیتِ ایجنت و هسته را نمی‌پذیرد — "
                            "با دستورِ نصبِ پنجرهٔ «افزودنِ نود ← دستی» دوباره نصبش کن",
                            "node '{0}' was installed without the panel's signing key and refuses agent and core updates — "
                            "reinstall it with the install command from the manual add-node dialog", nm)}
    if r.get("code") == "key_mismatch":
        return {"ok": False, "code": "key_mismatch",
                "error": tx("نودِ «{0}» کلیدِ امضای پنلِ دیگری دارد و آپدیتِ این پنل را نمی‌پذیرد — "
                            "با دستورِ نصبِ همین پنل دوباره نصبش کن",
                            "node '{0}' holds another panel's signing key and refuses this panel's updates — "
                            "reinstall it with this panel's install command", nm)}
    return {"ok": False, "code": "update_key",
            "error": tx("نودِ «{0}» کلیدِ امضایِ پنل را نپذیرفت؛ بدونِ آن هر پوشی رد می‌شود: {1}",
                        "node '{0}' did not accept the panel's signing key; without it every push is refused: {1}",
                        nm, r.get("error") or "?")}


_ctr_lock = threading.Lock()
_ctr_next = {}


def _take_ctr(nid):
    with _ctr_lock:
        c = max(_ctr_next.get(nid, 0), int(time.time() * 1000))
        _ctr_next[nid] = c + 1
        return c


def _bump_ctr(nid, at_least):
    with _ctr_lock:
        if at_least > _ctr_next.get(nid, 0):
            _ctr_next[nid] = at_least


def _sig_msg(method, path, ctr, body_sha, central):
    return "%s\n%s\n%s\n%s\n%s" % (method, path, ctr, body_sha, central)


def _auth_headers(node, method, path, data):
    tok = node.get("token", "")
    ctr = _take_ctr(_node_key(node))
    bs = hashlib.sha256(data).hexdigest() if data else ""
    hdrs = _central_headers(node)
    central = "|".join(hdrs.get(h, "") for h in ("X-Central-Host", "X-Central-Port", "X-Central-TLS"))
    mac = hmac.new(tok.encode("utf-8"), _sig_msg(method, path, ctr, bs, central).encode("utf-8"),
                   hashlib.sha256).digest()
    hdrs.update({"X-Ctr": str(ctr), "X-Body": bs, "X-Sig": base64.b64encode(mac).decode()})
    return hdrs


def _resp_sig_msg(ctr, status, body_sha):
    return "resp\n%s\n%s\n%s" % (ctr, status, body_sha)


def _resp_verified(node, ctr, status, raw, sig_b64):
    tok = str(node.get("token") or "")
    if not tok or not sig_b64:
        return False
    try:
        got = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    want = hmac.new(tok.encode("utf-8"),
                    _resp_sig_msg(ctr, status, hashlib.sha256(raw).hexdigest()).encode("utf-8"),
                    hashlib.sha256).digest()
    return hmac.compare_digest(want, got)


def _unsigned_reply():
    return {"ok": False, "offline": True, "error": tx("پاسخِ نود امضای معتبر ندارد", "the node's answer has no valid signature")}


def _stale_ctr(node, res):
    if not isinstance(res, dict) or res.get("code") != "stale_counter":
        return False
    try:
        _bump_ctr(_node_key(node), int(res["ctr"]) + 1)
    except (KeyError, TypeError, ValueError):
        return False
    return True


def node_call(node, endpoint, method="POST", body=None, timeout=8, _retry=True):
    path = f"/api/{wire(endpoint)}"
    data = json.dumps(body or {}).encode() if method == "POST" else None
    try:
        out = _node_exchange(node, _node_sock(node, timeout), method, path, data)
    except Exception as e:
        return _node_offline(node, e)
    if _retry and _stale_ctr(node, out):
        return node_call(node, endpoint, method, body, timeout, _retry=False)
    return out


def _recv_ready(sock):
    t = sock.gettimeout()
    sock.setblocking(False)
    try:
        return sock.recv(65536)
    except ssl.SSLWantReadError:
        return None
    finally:
        sock.settimeout(t)


def node_push(node, endpoint, body, on_progress=None, timeout=NODE_UPLOAD_TIMEOUT, chunk=64 * 1024,
              should_abort=None, _retry=True):
    dh, dp = node["host"], int(node["port"])
    data = bytes(body) if isinstance(body, (bytes, bytearray)) else json.dumps(body or {}).encode()
    total = len(data)
    sock = None
    try:
        sock = _node_sock(node, timeout)
        sock.settimeout(timeout)
        path = "/api/%s" % wire(endpoint)
        head = ["POST %s HTTP/1.1" % path, "Host: %s:%d" % (dh, dp),
                "Content-Type: application/json", "Content-Length: %d" % total,
                "Connection: close"]
        hdrs = _auth_headers(node, "POST", path, data)
        ctr = hdrs["X-Ctr"]
        head += ["%s: %s" % kv for kv in hdrs.items()]
        sock.sendall(("\r\n".join(head) + "\r\n\r\n").encode())
        sent, pre = 0, b""
        deadline = time.monotonic() + timeout
        if on_progress:
            on_progress(0, total)
        while sent < total:
            if should_abort and should_abort():
                return {"ok": False, "cancelled": True, "delivered": False}
            if select.select([sock], [], [], 0)[0]:
                got = _recv_ready(sock)
                if got is not None:
                    if not got:
                        raise OSError(_NODE_CUT)
                    pre = got
                    break
            n = sock.send(data[sent:sent + chunk])
            if not n:
                raise OSError(_NODE_CUT)
            sent += n
            if on_progress:
                on_progress(sent, total)
        raw, clen = pre, None
        sock.settimeout(min(0.25, timeout))
        while True:
            head_blob, sep, rest = raw.partition(b"\r\n\r\n")
            if sep:
                clen = next((int(l.split(b":", 1)[1]) for l in head_blob.split(b"\r\n")
                             if l.lower().startswith(b"content-length:")), None)
                if clen is not None and len(rest) >= clen:
                    break
            if should_abort and should_abort():
                return {"ok": False, "cancelled": True, "delivered": True}
            if time.monotonic() > deadline:
                raise OSError(tx("نود در مهلت جواب نداد", "the node did not answer in time"))
            try:
                b = sock.recv(65536)
            except socket.timeout:
                continue
            if not b:
                break
            raw += b
            if len(raw) > 1048576:
                raise OSError(tx("پاسخِ نود بیش از حد بزرگ است", "the node's answer is too large"))
        st = head_blob.split(b" ")
        status = st[1].decode() if len(st) > 1 else "?"
        sig = next((l.split(b":", 1)[1].strip().decode() for l in head_blob.split(b"\r\n")
                    if l.lower().startswith(b"x-resp-sig:")), "")
        out = _node_reply(node, ctr, status, rest[:clen] if clen is not None else rest, sig)
        if _retry and _stale_ctr(node, out):
            return node_push(node, endpoint, body, on_progress, timeout, chunk, should_abort,
                             _retry=False)
        return out
    except Exception as e:
        return _node_offline(node, e)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def parallel_map(fn, items, workers=32):
    items = list(items)
    if not items:
        return []
    with ThreadPoolExecutor(max_workers=min(workers, len(items))) as ex:
        return list(ex.map(fn, items))


POLL_WORKERS = 64
POLL_GAP = 2
NODE_DOWN_PINGS = 3
NODE_GROUP_SECS = 10
NODE_HOLD_SECS = 30
CORE_SILENT_SECS = 30
_pc = {}
_pc_lock = threading.Lock()
_poll_seq = itertools.count(1)
_tf = {}
_tf_lock = threading.Lock()
TF_MAX_GAP = 120.0
TF_BPS_CEIL = 100e9
_uh = {}
_uh_lock = threading.Lock()
UPTIME_BUCKET = 60
UPTIME_KEEP = 1440
UPTIME_CELLS = 60
UPTIME_OK = 99
UPTIME_BAD = 50
BW_TIERS = ((10, 375), (60, 1450), (600, 1015))
BW_RANGES = {"1h": (0, 3600, 2), "4h": (1, 14400, 1), "6h": (1, 21600, 2), "8h": (1, 28800, 2),
             "12h": (1, 43200, 3), "1d": (1, 86400, 6), "3d": (2, 259200, 2), "7d": (2, 604800, 6)}
_bw = {}
_bw_lock = threading.Lock()
_tomb = {}
_tomb_lock = threading.Lock()
_addr_gen = {}
_addr_gen_lock = threading.Lock()


def _addr_bump(nid):
    with _addr_gen_lock:
        _addr_gen[nid] = _addr_gen.get(nid, 0) + 1


def _addr_at(nid):
    with _addr_gen_lock:
        return _addr_gen.get(nid, 0)


def _cache_get(nid):
    with _pc_lock:
        e = _pc.get(nid)
        return dict(e) if e else None


def _tombed(nid, ts):
    with _tomb_lock:
        exp = _tomb.get(nid)
        return bool(exp and ts < exp)


def _pending_drain(n):
    nid = n["id"]
    names = _pending_names(nid)
    if not names:
        return
    live = {L["name"] for L in load_links() if L.get("a_node") == nid or L.get("b_node") == nid}
    for nm in names:
        if _name_busy(nid, nm):
            continue
        if nm in live:
            _pending_remove(nid, nm)
            continue
        r = node_call(n, "delete", "POST", {"name": nm}, timeout=8)
        if r.get("ok"):
            _pending_remove(nid, nm)
            _tf_forget(nid, [nm])


def _tun_ok(h):
    if isinstance(h, dict) and h.get("up") is None:
        return None
    return bool(isinstance(h, dict) and h.get("up") and not h.get("dead"))


def _mark(prev, val, at):
    return prev if prev and prev[0] == val else (val, at)


def _marks(prev, ping, lst, ping_at, list_at):
    ok = bool(ping.get("ok"))
    seen = lst.get("configs") is not None
    tun = prev.get("tun") or {}
    node = _mark(prev.get("node"), ok, ping_at)
    fails = 0 if ok else prev.get("fails", 0) + 1
    conf = prev.get("conf")
    if ok or fails >= NODE_DOWN_PINGS:
        conf = _mark(conf, ok, node[1])
    return {"node": node, "fails": fails, "conf": conf,
            "seen": _mark(prev.get("seen"), seen, list_at),
            "tun": {nm: _mark(tun.get(nm), _tun_ok(h), list_at)
                    for nm, h in (lst.get("health") or {}).items()} if seen else tun}


def _poll_node(n):
    seq = next(_poll_seq)
    gen = _addr_at(n["id"])
    ping_at = time.time()
    _t0 = time.perf_counter()
    ping = node_call(n, "ping", "GET", timeout=6)
    if ping.get("ok"):
        ping = {**ping, "rtt_ms": int((time.perf_counter() - _t0) * 1000)}
    t_ping = time.time()
    if gen != _addr_at(n["id"]):
        return
    if not _tombed(n["id"], t_ping):
        if ping.get("ok"):
            s = ping.get("stats") or {}
            _tf_ingest(n["id"], s.get("net"), s.get("uptime"), t_ping)
        else:
            _tf_zero_rates(n["id"])
        _uh_sample(n["id"], bool(ping.get("ok")), t_ping)
    if ping.get("offline"):
        list_at, lst = ping_at, ping
    else:
        list_at = time.time()
        lst = node_call(n, "list", "GET", timeout=12)
    now = time.time()
    if _tombed(n["id"], now) or gen != _addr_at(n["id"]):
        return
    with _pc_lock:
        old = _pc.get(n["id"]) or {}
        if old.get("seq", 0) > seq:
            return
        _pc[n["id"]] = {"ping": ping, "list": lst, "seq": seq, "sampled": t_ping,
                        "marks": _marks(old.get("marks") or {}, ping, lst, ping_at, list_at)}
    if ping.get("ok"):
        _pending_drain(n)
        if lst.get("configs") is not None and (_M.directional or lst.get("directional")):
            _sync_directional(n, lst)


def _refresh_cache(nids):
    nodes = {n["id"]: n for n in load_nodes()}
    parallel_map(_poll_node, [nodes[i] for i in dict.fromkeys(nids) if i in nodes])


_warm_inflight = set()
_warm_lock = threading.Lock()


def _ensure_cached(nodes):
    miss = [n for n in nodes if not _cache_get(n["id"])]
    if not miss:
        return
    with _warm_lock:
        miss = [n for n in miss if n["id"] not in _warm_inflight]
        for n in miss:
            _warm_inflight.add(n["id"])
    if not miss:
        return

    def _warm():
        try:
            parallel_map(_poll_node, miss)
        finally:
            with _warm_lock:
                for n in miss:
                    _warm_inflight.discard(n["id"])

    threading.Thread(target=_warm, daemon=True).start()


NODE_STATE = ("_pc", "_tf", "_uh", "_bw", "_addr_gen")


def _prune_node_state(valid):
    g = globals()
    for name in NODE_STATE:
        with g[name + "_lock"]:
            store = g[name]
            for nid in [k for k in store if k not in valid]:
                store.pop(nid, None)
    with _tomb_lock:
        for nid in [k for k, exp in _tomb.items() if time.time() > exp]:
            _tomb.pop(nid, None)
    with _node_locks_guard:
        for nid in [k for k in _node_locks if k not in valid]:
            lk = _node_locks.get(nid)
            if lk is not None and not lk.locked():
                _node_locks.pop(nid, None)
    _pending_gc(valid)
    _moved_gc(valid)


def poller_loop():
    ex = ThreadPoolExecutor(max_workers=POLL_WORKERS)
    inflight = set()
    inflight_lock = threading.Lock()

    def _run(n):
        try:
            _poll_node(n)
        finally:
            with inflight_lock:
                inflight.discard(n["id"])

    def _run_px(p):
        try:
            _px_sweep(p)
        finally:
            with inflight_lock:
                inflight.discard("px:" + p["id"])

    while True:
        try:
            nodes = load_nodes()
            valid = {n["id"] for n in nodes}
            _prune_node_state(valid)
            if nodes:
                with inflight_lock:
                    todo = [n for n in nodes if n["id"] not in inflight]
                    inflight.update(n["id"] for n in todo)
                for n in todo:
                    ex.submit(_run, n)
            pxs = load_proxies()
            live_px = {p["id"] for p in pxs}
            with _px_lock:
                for store in (_px, _px_reach):
                    for pid in [k for k in store if k not in live_px]:
                        store.pop(pid, None)
            for p in pxs:
                with inflight_lock:
                    if ("px:" + p["id"]) in inflight:
                        continue
                    inflight.add("px:" + p["id"])
                ex.submit(_run_px, p)
        except RegistryError as e:
            log_warn("poll", str(e))
        except Exception:
            pass
        try:
            gap = get_settings()["poll_interval"]
        except Exception:
            gap = POLL_GAP
        time.sleep(gap)


_px_lock = threading.Lock()
_px = {}


def _proxy_probe(p, timeout=6):
    t0 = time.monotonic()
    host, port = p["host"], int(p["port"])
    user, pw = p.get("user") or "", p.get("pass") or ""
    s = None
    try:
        s = socket.create_connection((host, port), timeout)
        s.settimeout(timeout)
        if p["scheme"] == "socks5":
            _socks5_hello(s, user, pw)
        else:
            line = _http_connect_line(s, user, pw, host, port).split(b"\r\n", 1)[0]
            if line.split(b" ")[1:2] == [b"407"]:
                raise OSError(tx("یوزر/پسوردِ پروکسی پذیرفته نشد (407)", "the proxy rejected the username and password (407)"))
    except Exception as e:
        return {"ok": False, "ms": None, "code": "proxy_unreachable", "error": tx_cut(_net_why(e), 90), "ts": time.time()}
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    return {"ok": True, "ms": int((time.monotonic() - t0) * 1000), "error": "", "ts": time.time()}


PX_REACH_GAP = 60
PX_REACH_HOST = "www.google.com"
PX_REACH_PATH = "/generate_204"
_px_reach = {}


def _proxy_reach(p, timeout=8):
    t0 = time.monotonic()
    sock = None
    conn = None
    try:
        sock = _proxy_socket(proxy_url(p), PX_REACH_HOST, 443, timeout)
        tls = ssl.create_default_context().wrap_socket(sock, server_hostname=PX_REACH_HOST)
        sock = None
        conn = http.client.HTTPConnection(PX_REACH_HOST, 443, timeout=timeout)
        conn.sock = tls
        conn.request("GET", PX_REACH_PATH, headers={"user-agent": "tnl-central"})
        code = conn.getresponse().status
        if code not in (200, 204):
            raise OSError("HTTP %d" % code)
    except Exception as e:
        return {"ok": False, "ms": None, "ts": time.time(), "code": "proxy_no_reach",
                "error": tx("از پروکسی به گوگل نرسید — {0}", "could not reach Google through the proxy — {0}",
                            tx_cut(_net_why(e), 60))}
    finally:
        for c in (conn, sock):
            if c is not None:
                try:
                    c.close()
                except Exception:
                    pass
    return {"ok": True, "ms": int((time.monotonic() - t0) * 1000), "error": "", "ts": time.time()}


def _px_key(p):
    return (p["scheme"], p["host"], int(p["port"]), p.get("user") or "", p.get("pass") or "")


def _px_cached(p, fresh=False):
    key = _px_key(p)
    with _px_lock:
        prev = _px_reach.get(p["id"])
    if fresh or not prev or prev[0] != key or time.time() - prev[1]["ts"] >= PX_REACH_GAP:
        res = _proxy_reach(p)
        with _px_lock:
            _px_reach[p["id"]] = (key, res)
        return res
    return prev[1]


def _px_deep(p, st, fresh=False):
    if not st.get("ok"):
        return st
    reach = _px_cached(p, fresh)
    if not reach.get("ok"):
        return {**st, "ok": False, "code": reach["code"], "error": reach["error"]}
    return {**st, "reach": reach["ms"]}


def _px_sweep(p):
    _px_publish(p, _px_deep(p, _proxy_probe(p)))


def _px_publish(p, st):
    with _px_lock:
        _px[p["id"]] = (_px_key(p), st)


def _px_get(p):
    with _px_lock:
        got = _px.get(p["id"])
    return dict(got[1]) if got and got[0] == _px_key(p) else {}


def _cached_ping(nid):
    return (_cache_get(nid) or {}).get("ping") or {}


def _node_answered(nid):
    return bool(_cached_ping(nid).get("ok")) or _cached_list(nid).get("configs") is not None


def _known_offline(n):
    p = _cached_ping(n["id"])
    if "ok" in p:
        return not p["ok"]
    return not bool(node_call(n, "ping", "GET").get("ok"))


def _cached_list(nid):
    return (_cache_get(nid) or {}).get("list") or {}


TF_IF_MAX = 512
TF_IF_KEY_MAX = 32
TF_FLEET_BASE = "/fleet-base"
TF_CTR_CEIL = 1 << 64
TF_IF_PRUNE_MISSES = 15


def _tf_valid_key(key):
    return (isinstance(key, str) and 1 <= len(key) <= TF_IF_KEY_MAX
            and re.match(r"^[A-Za-z0-9_.@:-]+$", key) is not None)


def _tf_ingest(nid, net, up, now):
    if not isinstance(net, dict):
        return
    with _tf_lock:
        e = _tf.get(nid)
        if e is None:
            e = _tf[nid] = {"prev_ts": 0.0, "prev_up": None, "if": {}, "seed": {}}
        if e["prev_ts"] and now < e["prev_ts"]:
            return
        dt = (now - e["prev_ts"]) if e["prev_ts"] else 0
        reboot = e["prev_up"] is not None and up is not None and up < e["prev_up"]
        emit = (0 < dt <= TF_MAX_GAP) and not reboot
        gap = dt > TF_MAX_GAP and not reboot
        ifs = e["if"]
        feed = None
        for key, v in net.items():
            if not _tf_valid_key(key):
                continue
            if not (isinstance(v, list) and len(v) == 2):
                continue
            try:
                rx, tx = int(v[0]), int(v[1])
            except (TypeError, ValueError):
                continue
            if not (0 <= rx < TF_CTR_CEIL and 0 <= tx < TF_CTR_CEIL):
                continue
            s = ifs.get(key)
            if s is None:
                if len(ifs) >= TF_IF_MAX:
                    continue
                sd = e["seed"].get(key)
                ifs[key] = {"prx": rx, "ptx": tx, "rx_bps": 0.0, "tx_bps": 0.0,
                            "crx": sd[0] if sd else 0, "ctx": sd[1] if sd else 0, "miss": 0}
                continue
            sound = emit and not s["miss"]
            s["miss"] = 0
            for raw, pk, ck, bk in ((rx, "prx", "crx", "rx_bps"), (tx, "ptx", "ctx", "tx_bps")):
                draw = raw - s[pk]
                if draw < 0 or reboot:
                    s[bk] = 0.0
                    sound = False
                elif emit:
                    bps = draw * 8.0 / dt
                    if bps > TF_BPS_CEIL:
                        s[bk] = 0.0
                        sound = False
                    else:
                        s[bk] = bps
                        s[ck] += draw
                elif gap:
                    s[bk] = 0.0
                    if draw <= TF_BPS_CEIL / 8.0 * dt:
                        s[ck] += draw
                s[pk] = raw
            if key == "_node" and sound:
                feed = (s["rx_bps"], s["tx_bps"])
        stale = []
        for key, s in e["if"].items():
            if key not in net:
                s["rx_bps"] = 0.0
                s["tx_bps"] = 0.0
                s["miss"] += 1
                if s["miss"] > TF_IF_PRUNE_MISSES:
                    stale.append(key)
        for key in stale:
            s = e["if"].pop(key, None)
            if s and (key == "_node" or len(e["seed"]) < TF_IF_MAX):
                e["seed"][key] = [int(s["crx"]), int(s["ctx"])]
        e["prev_ts"] = now
        e["prev_up"] = up
    if feed:
        _bw_add(nid, now - dt, now, *feed)


def _tf_forget(nid, keys):
    if not keys:
        return
    with _tf_lock:
        e = _tf.get(nid)
        if not e:
            return
        for k in keys:
            e["if"].pop(k, None)
            e["seed"].pop(k, None)


def _tf_reset(nid, keys):
    if not keys:
        return
    with _tf_lock:
        e = _tf.get(nid)
        for k in keys:
            if e:
                s = e["if"].get(k)
                if s:
                    s["crx"] = 0
                    s["ctx"] = 0
                if k in e["seed"]:
                    e["seed"][k] = [0, 0]
                if k == "_node":
                    e.pop("fleet_base", None)


def _tf_read(nid, keys=None):
    with _tf_lock:
        e = _tf.get(nid)
        if not e:
            return {}
        seed, live = e["seed"], e["if"]
        if keys is not None:
            seed = {k: seed[k] for k in keys if k in seed}
            live = {k: live[k] for k in keys if k in live}
        out = {k: {"prx": 0, "ptx": 0, "rx_bps": 0.0, "tx_bps": 0.0,
                   "crx": int(v[0]), "ctx": int(v[1]), "miss": 0}
               for k, v in seed.items()}
        out.update({k: dict(v) for k, v in live.items()})
        return out


def _tf_fields(s):
    return {"rx_bps": s["rx_bps"], "tx_bps": s["tx_bps"], "rx_total": s["crx"], "tx_total": s["ctx"]}


def _tf_node_view(nid):
    s = _tf_read(nid, ("_node",)).get("_node")
    return _tf_fields(s) if s else None


def _tf_fleet_totals(nodes):
    rx = tx = 0
    rx_bps = tx_bps = 0.0
    with _tf_lock:
        for node in nodes:
            e = _tf.get(node["id"])
            if not e:
                continue
            live = e["if"].get("_node")
            if live:
                nrx, ntx = live["crx"], live["ctx"]
                rx_bps += live["rx_bps"]
                tx_bps += live["tx_bps"]
            else:
                nrx, ntx = e["seed"].get("_node", (0, 0))
            brx, btx = e.get("fleet_base", (0, 0))
            rx += nrx - brx
            tx += ntx - btx
    return rx_bps, tx_bps, rx, tx


def _tf_reset_fleet():
    with _reg_lock:
        nodes = load_nodes()
        with _tf_lock:
            bases, saved = {}, {}
            for node in nodes:
                nid = node["id"]
                if nid not in _tf:
                    continue
                data = _tf_saved(_tf[nid])
                if "_node" in data:
                    bases[nid] = data["_node"]
                    data[TF_FLEET_BASE] = bases[nid]
                    saved[nid] = _enc(data)
            if saved:
                _redis().hset(K_TRAFFIC, mapping=saved)
                _tf_flushed.update(saved)
                for nid, base in bases.items():
                    _tf[nid]["fleet_base"] = base


def _tf_zero_rates(nid):
    with _tf_lock:
        e = _tf.get(nid)
        if e:
            for s in e["if"].values():
                s["rx_bps"] = 0.0
                s["tx_bps"] = 0.0


def _uh_sample(nid, up, now):
    with _uh_lock:
        e = _uh.get(nid)
        if e is None:
            e = _uh[nid] = {"ring": [], "bts": now // UPTIME_BUCKET * UPTIME_BUCKET, "up": 0, "tot": 0, "n": 0}
        gone = int((now - e["bts"]) // UPTIME_BUCKET)
        if gone > 0:
            frac = e["up"] / e["tot"] if e["tot"] else None
            add = min(gone, UPTIME_KEEP)
            e["ring"].extend([frac] * add)
            e["n"] += add
            if len(e["ring"]) > UPTIME_KEEP:
                e["ring"] = e["ring"][-UPTIME_KEEP:]
            e["bts"] += gone * UPTIME_BUCKET
            e["up"], e["tot"] = 0, 0
        e["up"] += 1 if up else 0
        e["tot"] += 1


def _uh_share(part):
    total, n = sum(part), len(part)
    return 100.0 if total >= n else int(total * 10000 / n + 1e-6) / 100


def _uh_view(nid, window_hours):
    n = window_hours * 3600 // UPTIME_BUCKET
    with _uh_lock:
        e = _uh.get(nid)
        ring, end = (e["ring"][-n:], e["bts"]) if e else ([], None)
    per = n // UPTIME_CELLS
    slots = [None] * (n - len(ring)) + ring
    cells = []
    for i in range(UPTIME_CELLS):
        chunk = [x for x in slots[i * per:(i + 1) * per] if x is not None]
        cells.append(_uh_share(chunk) if chunk else None)
    seen = [x for x in ring if x is not None]
    return {"uptime": cells, "uptime_pct": _uh_share(seen) if seen else 100.0, "uptime_end": end}


def _bw_tier(step, now):
    return {"ring": [], "bts": now // step * step, "rx": 0.0, "tx": 0.0, "secs": 0.0, "n": 0, "fed": 0.0}


def _bw_close(t, step, keep, upto):
    gone = int((upto - t["bts"]) // step)
    if gone <= 0:
        return
    if gone > keep:
        t["ring"] = [None] * keep
    else:
        t["ring"].append((t["rx"] / t["secs"], t["tx"] / t["secs"]) if t["secs"] else None)
        t["ring"].extend([None] * (gone - 1))
        del t["ring"][:-keep]
    t["n"] += min(gone, keep)
    t["bts"] += gone * step
    t["rx"] = t["tx"] = t["secs"] = 0.0


def _bw_add(nid, a, b, rx_bps, tx_bps):
    with _bw_lock:
        tiers = _bw.get(nid)
        if tiers is None:
            tiers = _bw[nid] = [_bw_tier(step, a) for step, _keep in BW_TIERS]
        for t, (step, keep) in zip(tiers, BW_TIERS):
            x = max(a, t["bts"])
            while x < b:
                _bw_close(t, step, keep, x)
                seg = min(b, t["bts"] + step) - x
                t["rx"] += rx_bps * seg
                t["tx"] += tx_bps * seg
                t["secs"] += seg
                x += seg
            _bw_close(t, step, keep, b)
            t["fed"] = b


def _bw_series(nids, rng, now):
    ti, span, k = BW_RANGES[rng]
    step = BW_TIERS[ti][0]
    n = span // step
    rxs, txs, hit = [0.0] * n, [0.0] * n, [False] * n
    with _bw_lock:
        tiers = [_bw[nid][ti] for nid in nids if nid in _bw]
        closed = [t["bts"] for t in tiers if now - t["fed"] <= TF_MAX_GAP]
        end = min([now // step * step] + closed) // (step * k) * (step * k)
        for t in tiers:
            last = n - 1 - int((end - t["bts"]) // step)
            for j, v in enumerate(reversed(t["ring"])):
                i = last - j
                if i < 0:
                    break
                if i < n and v is not None:
                    rxs[i] += v[0]
                    txs[i] += v[1]
                    hit[i] = True
    out_rx, out_tx = [], []
    for i in range(0, n, k):
        got = [j for j in range(i, i + k) if hit[j]]
        out_rx.append(round(sum(rxs[j] for j in got) / len(got)) if got else None)
        out_tx.append(round(sum(txs[j] for j in got) / len(got)) if got else None)
    return {"range": rng, "step": step * k, "end": int(end), "rx": out_rx, "tx": out_tx}


def _tf_saved(e):
    data = dict(e["seed"])
    data.update({k: [s["crx"], s["ctx"]] for k, s in e["if"].items()})
    if "fleet_base" in e:
        data[TF_FLEET_BASE] = e["fleet_base"]
    return data


def _tf_snapshot():
    out = {}
    with _tf_lock:
        for nid, e in _tf.items():
            d = _tf_saved(e)
            if d:
                out[nid] = d
    return out


K_TRAFFIC = "tnl:traffic"
K_UPTIME = "tnl:uptime:"
K_UPTIME_AT = "tnl:uptime_at"
K_CHECKIN = "tnl:checkin"
K_BW = "tnl:bw:"
K_BW_AT = "tnl:bw_at"
_tf_flushed = {}
_uh_flushed = {}
_bw_flushed = {}


def _bw_enc(v):
    return "-" if v is None else "%d,%d" % (round(v[0]), round(v[1]))


def _bw_dec(x):
    if x == "-":
        return None
    rx, tx_ = x.split(",")
    return (float(rx), float(tx_))


def _stats_read(r):
    tf, ck, up, at, bw, bw_at = {}, {}, {}, {}, {}, {}
    for k, v in r.hgetall(K_TRAFFIC).items():
        try:
            d = json.loads(v)
            tf[k] = {i: [int(x[0]), int(x[1])] for i, x in d.items() if isinstance(x, list) and len(x) == 2}
        except (ValueError, TypeError, AttributeError, IndexError):
            log_warn("stats", "bad traffic field %s in redis skipped" % k)
    for k, v in r.hgetall(K_CHECKIN).items():
        try:
            ck[k] = int(v)
        except (TypeError, ValueError):
            log_warn("stats", "bad checkin field %s in redis skipped" % k)
    ukeys = list(r.scan_iter(K_UPTIME + "*", count=1000))
    p = r.pipeline(transaction=False)
    for k in ukeys:
        p.lrange(k, 0, -1)
    for k, ring in zip(ukeys, p.execute()):
        try:
            up[k[len(K_UPTIME):]] = [None if float(x) < 0 else float(x) for x in ring]
        except ValueError:
            log_warn("stats", "bad uptime list %s in redis skipped" % k)
    for k, v in r.hgetall(K_UPTIME_AT).items():
        try:
            at[k] = float(v)
        except (TypeError, ValueError):
            log_warn("stats", "bad uptime time %s in redis skipped" % k)
    bkeys = list(r.scan_iter(K_BW + "*", count=1000))
    p = r.pipeline(transaction=False)
    for k in bkeys:
        p.lrange(k, 0, -1)
    for k, ring in zip(bkeys, p.execute()):
        try:
            step, nid = k[len(K_BW):].split(":", 1)
            bw.setdefault(nid, {})[int(step)] = [_bw_dec(x) for x in ring]
        except ValueError:
            log_warn("stats", "bad traffic history %s in redis skipped" % k)
    for k, v in r.hgetall(K_BW_AT).items():
        try:
            step, nid = k.split(":", 1)
            bw_at[(int(step), nid)] = float(v)
        except (TypeError, ValueError):
            log_warn("stats", "bad traffic history time %s in redis skipped" % k)
    return tf, ck, up, at, bw, bw_at


def _stats_boot():
    r = _redis()
    valid = {n["id"] for n in load_nodes()}
    tf_raw, ck_raw, rings, ats, bw, bw_at = _stats_read(r)
    seen = set(tf_raw) | set(ck_raw) | set(rings) | set(ats) | set(bw) | {nid for _s, nid in bw_at}
    stale = [k for k in seen if k not in valid]
    if stale:
        with _reg_lock, store_tx() as t:
            for nid in stale:
                t.raw(lambda p, nid=nid: _stats_forget(p, nid))
    now = time.time()
    with _tf_lock:
        for nid in valid & set(tf_raw):
            e = _tf.setdefault(nid, {"prev_ts": 0.0, "prev_up": None, "if": {}, "seed": {}})
            saved = dict(tf_raw[nid])
            if TF_FLEET_BASE in saved:
                e["fleet_base"] = saved.pop(TF_FLEET_BASE)
            e["seed"].update(saved)
            _tf_flushed[nid] = _enc(tf_raw[nid])
    with _uh_lock:
        for nid in valid & set(rings):
            at = ats[nid]
            gap = min(max(0, int((now - at) // UPTIME_BUCKET)), UPTIME_KEEP)
            ring = (rings[nid] + [None] * gap)[-UPTIME_KEEP:]
            _uh[nid] = {"ring": ring, "bts": at + int((now - at) // UPTIME_BUCKET) * UPTIME_BUCKET,
                        "up": 0, "tot": 0, "n": len(rings[nid]) + gap}
            _uh_flushed[nid] = len(rings[nid])
    with _bw_lock:
        for nid in valid & set(bw):
            tiers = []
            for step, keep in BW_TIERS:
                t = _bw_tier(step, now)
                ring = bw[nid].get(step, [])[-keep:]
                at = min(bw_at.get((step, nid), t["bts"]), t["bts"])
                gone = int((now - at) // step)
                t["ring"] = (ring + [None] * min(gone, keep))[-keep:]
                t["bts"] = at + gone * step
                t["n"] = len(ring) + min(gone, keep)
                _bw_flushed[(nid, step)] = len(ring)
                tiers.append(t)
            _bw[nid] = tiers
    with _checkin_ctr_lock:
        for nid in valid & set(ck_raw):
            _checkin_ctr[nid] = _checkin_ctr_saved[nid] = ck_raw[nid]


def _stats_forget(p, nid):
    p.hdel(K_TRAFFIC, nid)
    p.hdel(K_CHECKIN, nid)
    p.delete(K_UPTIME + nid)
    p.hdel(K_UPTIME_AT, nid)
    for step, _keep in BW_TIERS:
        p.delete("%s%d:%s" % (K_BW, step, nid))
        p.hdel(K_BW_AT, "%d:%s" % (step, nid))


def _stats_drop(nid):
    with _tf_lock:
        _tf.pop(nid, None)
        _tf_flushed.pop(nid, None)
    with _uh_lock:
        _uh.pop(nid, None)
        _uh_flushed.pop(nid, None)
    with _bw_lock:
        _bw.pop(nid, None)
        for step, _keep in BW_TIERS:
            _bw_flushed.pop((nid, step), None)
    with _checkin_ctr_lock:
        _checkin_ctr.pop(nid, None)
        _checkin_ctr_saved.pop(nid, None)


def _persist_stats():
    with _reg_lock:
        valid = {n["id"] for n in load_nodes()}
        tf = {k: _enc(v) for k, v in _tf_snapshot().items() if k in valid}
        with _tf_lock:
            tf_new = {k: v for k, v in tf.items() if _tf_flushed.get(k) != v}
        with _uh_lock:
            uh_new = {}
            for nid, e in _uh.items():
                fresh = e.get("n", 0) - _uh_flushed.get(nid, 0)
                if fresh > 0 and nid in valid:
                    uh_new[nid] = (e["n"], e["ring"][-min(fresh, UPTIME_KEEP):], e["bts"])
        with _bw_lock:
            bw_new = []
            for nid, tiers in _bw.items():
                if nid not in valid:
                    continue
                for t, (step, keep) in zip(tiers, BW_TIERS):
                    fresh = t["n"] - _bw_flushed.get((nid, step), 0)
                    if fresh > 0:
                        bw_new.append((nid, step, keep, t["n"], t["ring"][-min(fresh, keep):], t["bts"]))
        if not tf_new and not uh_new and not bw_new:
            return
        p = _redis().pipeline(transaction=True)
        if tf_new:
            p.hset(K_TRAFFIC, mapping=tf_new)
        for nid, (_n, vals, _at) in uh_new.items():
            p.rpush(K_UPTIME + nid, *[-1 if x is None else x for x in vals])
            p.ltrim(K_UPTIME + nid, -UPTIME_KEEP, -1)
        if uh_new:
            p.hset(K_UPTIME_AT, mapping={nid: at for nid, (_n, _v, at) in uh_new.items()})
        for nid, step, keep, _n, vals, _at in bw_new:
            p.rpush("%s%d:%s" % (K_BW, step, nid), *[_bw_enc(v) for v in vals])
            p.ltrim("%s%d:%s" % (K_BW, step, nid), -keep, -1)
        if bw_new:
            p.hset(K_BW_AT, mapping={"%d:%s" % (step, nid): at for nid, step, _k, _n, _v, at in bw_new})
        p.execute()
        with _tf_lock:
            _tf_flushed.update(tf_new)
    with _uh_lock:
        _uh_flushed.update({nid: n for nid, (n, _v, _a) in uh_new.items()})
    with _bw_lock:
        _bw_flushed.update({(nid, step): n for nid, step, _k, n, _v, _a in bw_new})


def traffic_persist_loop():
    while True:
        time.sleep(60)
        try:
            _persist_stats()
        except Exception as e:
            try:
                log_warn("persist", _store_msg(e))
            except Exception:
                log_internal("persist")
        try:
            _store_health()
        except Exception:
            log_internal("store health")


def query_dict(path):
    return {k: v[-1] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(path).query).items()}


def _list_query(d):
    return str(d.get("q") or "").strip().lower()


def _q_match(q, values):
    if len(q) > 1 and q[0] == q[-1] == '"':
        return any(q[1:-1] == v for v in values)
    return any(q in v for v in values)


SUBNET_BASES = {"192.168": ("192.168.0.0", 16), "172.16": ("172.16.0.0", 12), "10": ("10.0.0.0", 8)}
SUBNET_BASE_DEFAULT = "192.168"


def subnet_cap(base=None):
    _, prefix = SUBNET_BASES.get(str(base or SUBNET_BASE_DEFAULT), SUBNET_BASES[SUBNET_BASE_DEFAULT])
    return (1 << (24 - prefix)) - 1


TID_MIN = 1
TID_MAX = max(subnet_cap(b) for b in SUBNET_BASES)


def tunnel_name(ttype, tid):
    return f"core{tid}" if ttype == "core" else f"native{tid}"


def overlay_host(ttype, server_side, is_a):
    if ttype == "core":
        return 1 if (server_side == "a") == bool(is_a) else 2
    return 1 if is_a else 2


def subnet_default(ttype, tid, base=None):
    if ttype == "sit":
        return "fd00:%x:%x::/64" % (tid >> 16, tid & 0xFFFF)
    if not base:
        base = next((b for b in SUBNET_BASES if tid <= subnet_cap(b)), max(SUBNET_BASES, key=subnet_cap))
    net, prefix = SUBNET_BASES.get(str(base), SUBNET_BASES[SUBNET_BASE_DEFAULT])
    cap = subnet_cap(base)
    if not TID_MIN <= tid <= cap:
        raise Bad("tunnel_id_range", "شناسهٔ {0} در بازهٔ «{1}/{2}» جا نمی‌شود "
                  "(این بازه {3} تونل می‌گیرد)؛ بازهٔ بزرگ‌تری انتخاب کن",
                  "tunnel id {0} does not fit in the range '{1}/{2}' (this range takes {3} tunnels); pick a larger range",
                  tid, net, prefix, cap)
    return "%s/24" % (ipaddress.IPv4Address(int(ipaddress.IPv4Address(net)) + tid * 256))


PORT_BAND_LO = 20000
PORT_BAND_HI = 29999
VXLAN_PORT = 4789


def rand_port(taken=()):
    free = [p for p in range(PORT_BAND_LO, PORT_BAND_HI + 1) if p not in taken]
    if not free:
        raise Bad("no_free_port", "پورتِ آزادی در بازهٔ {0} تا {1} نمانده است",
                  "no free port is left from {0} to {1}", PORT_BAND_LO, PORT_BAND_HI)
    return free[secrets.randbelow(len(free))]


def free_tunnel_port(exclude_id=None):
    used = set()
    for L in load_links():
        if exclude_id is not None and L.get("id") == exclude_id:
            continue
        try:
            used.add(int(L.get("port") or 0))
        except (TypeError, ValueError):
            pass
    return rand_port(used)


def _subnet_fits(ttype, sub):
    try:
        net = ipaddress.ip_network(sub, strict=False)
    except Exception:
        return False
    if net.version != (6 if ttype == "sit" else 4):
        return False
    return net.prefixlen <= (126 if net.version == 6 else 30)


def carry_subnet(ttype, tid, stored):
    return stored if stored and _subnet_fits(ttype, stored) else subnet_default(ttype, tid)


def norm_subnet(ttype, tid, provided, base=None):
    want6 = (ttype == "sit")
    if not provided:
        return subnet_default(ttype, tid, base)
    if _subnet_fits(ttype, provided):
        return provided
    raise Bad("bad_subnet", "سابنتِ «{0}» خوانده نمی‌شود — این تونل به یک شبکهٔ {1} نیاز دارد، مثلاً {2}",
              "subnet '{0}' cannot be read — this tunnel needs an {1} network, for example {2}",
              provided, "IPv6" if want6 else "IPv4", subnet_default(ttype, tid, base))


_ROTATION_KEYS = ("ip_rotate", "a_ip_pool", "b_ip_pool", "rotate_secs")

_RAW_DOWN_IPS = ("a_raw_down_ip", "b_raw_down_ip")
_END_KEYS = _RAW_DOWN_IPS + ("a_workers", "b_workers", "ws_port_roll")

_LINK_EXTRA_KEYS = ("port", "psk", "cipher", "transport", "obfs", "cover", "cover_sni", "raw_profile",
                    "raw_profile_down", "raw_gre_ptype", "raw_gre_ptype_down",
                    "raw_proto", "raw_port", "raw_sport", "raw_sport_random", "raw_sport_rotate", "raw_dports",
                    "raw_facade",
                    "sport_lo", "sport_hi", "conntrack_bypass", "port_tries", "a_workers", "b_workers",
                    "fec", "fec_data", "fec_parity", "ws_host", "ws_path", "ws_tls",
                    "sni_split", "split_pos", "sni_mode", "split_ttl", "cdn_carrier",
                    "http_up_workers", "http_up_batch_kb", "http_streams", "http_up_rate", "http_direct_return", "http_direct_upload", "cdn_download_mode", "cdn_uplink", "cdn_downlink",
                    "ech", "ws_ech", "ech_proxy", "ech_proxy_id", "edge_ip", "ws_pool",
                    "ws_edge_ips", "ws_edge_ip_groups", "ws_edge_snis", "ws_pool_auto",
                    "ws_rotate_secs", "ws_port_roll", "gso",
                    "self_ech", "ech_public", "self_ech_mat", "edges", "edge_rotate",
                    "fake_desync", "fake_ttl", "fake_count", "fake_mode") + _ROTATION_KEYS + _RAW_DOWN_IPS


_PANEL_ONLY_KEYS = ("ech_proxy", "ech_proxy_id", "ech", "ws_pool", "ws_pool_auto",
                    "self_ech", "ech_public", "self_ech_mat", "edges", "edge_rotate")


def _node_extra(extra):
    e = dict(extra)
    skip = _ROTATION_KEYS + _END_KEYS + _PANEL_ONLY_KEYS
    return {k: v for k, v in e.items() if k not in skip}


def _rotate_secs(raw, hi, what):
    try:
        n = int(raw or 0)
    except (TypeError, ValueError):
        raise Bad("bad_number", "«{0}» باید عدد باشد", "'{0}' must be a number", what)
    if n < 0 or n > hi:
        raise Bad("rotate_range", "«{0}» باید بین 0 تا {1} ثانیه باشد", "'{0}' must be from 0 to {1} seconds", what, hi)
    if 0 < n < MIN_ROTATE_SECS:
        raise Bad("rotate_too_short",
                  "«{0}» یا 0 است (فقط روی خرابی) یا دستِ‌کم {1} ثانیه — زیرِ آن پروب فرصتِ قضاوت ندارد و هسته بالا نمی‌آید",
                  "'{0}' is either 0 (only on failure) or at least {1} seconds — below that the probe has no time "
                  "to judge and the core does not come up", what, MIN_ROTATE_SECS)
    return n


def _apply_core_rotation(body, is_client, own_pool, peer_pool, rotate_secs):
    if is_client:
        if len(peer_pool) >= 2:
            body["peer_ips"] = list(peer_pool)
        if len(own_pool) >= 2:
            body["src_ips"] = list(own_pool)
        body["peer_rotate_secs"] = rotate_secs
        return
    if len(own_pool) >= 2:
        body["pool_listen"] = True
        if body.get("transport") in ("udp", "tcp"):
            body["listen_ips"] = list(own_pool)
    if len(peer_pool) >= 2 and body.get("transport") == "raw":
        body["peer_src_ips"] = list(peer_pool)


def _pool_with(ip, pool, live):
    got = [x for x in (str(p).strip() for p in (pool or [])) if x in live]
    return got if ip in got else [ip] + got


def _live_pool(pool, live):
    got = [x for x in (pool or []) if x]
    return [x for x in got if x in live] if live else got


def _core_rotation_bodies(src, a_body, b_body, a_ips=None, b_ips=None):
    if not src.get("ip_rotate") or src.get("transport") not in DIRECT_TRANSPORTS:
        return
    ap = _live_pool(src.get("a_ip_pool"), a_ips)
    bp = _live_pool(src.get("b_ip_pool"), b_ips)
    if len(ap) < 2 and len(bp) < 2:
        return
    rs = int(src.get("rotate_secs") or 0)
    _apply_core_rotation(a_body, a_body.get("role") == "client", ap, bp, rs)
    _apply_core_rotation(b_body, b_body.get("role") == "client", bp, ap, rs)


def _self_ech_bodies(src, a_body, b_body):
    if not src.get("self_ech"):
        return
    mat = src["self_ech_mat"]
    for body in (a_body, b_body):
        if body.get("role") == "server":
            body["srv_cert"] = mat["srv_cert"]
            body["srv_key"] = mat["srv_key"]
            body["srv_ech_key"] = mat["srv_ech_key"]
            body["srv_ech_conf"] = mat["srv_ech_conf"]
        elif body.get("role") == "client":
            body["ws_ech"] = mat["ws_ech"]
            body["ws_ca"] = mat["ws_ca"]


def _edge_choices(N):
    ips = [N["host"]] + _flat_ips(_cached_ping(N["id"]))
    return [ip for ip in dict.fromkeys(ips) if _global_v4(ip)]


def _edge_hosts(N, ips):
    picked = ips or ([N["host"]] if is_ipv4(N["host"]) else _edge_choices(N)[:1])
    if not picked:
        raise Bad("edge_no_ip", "آی‌پیِ عمومیِ نودِ لبهٔ «{0}» معلوم نیست — نود جواب نمی‌دهد؛ وقتی برگشت دوباره بزن",
                  "the public IP of edge node '{0}' is not known — the node does not answer; try again when it is back", N["name"])
    gone = [ip for ip in ips or () if ip not in _edge_choices(N)]
    if gone:
        raise Bad("edge_ip_gone",
                  "آی‌پیِ «{0}» روی نودِ لبهٔ «{1}» دیده نمی‌شود (نود جواب نمی‌دهد یا آی‌پی‌اش عوض شده) — "
                  "اگر عوض شده، تونل را ویرایش کن و آی‌پی‌های لبه را دوباره انتخاب کن",
                  "IP '{0}' is not seen on edge node '{1}' (the node does not answer or its IPs changed) — "
                  "if they changed, edit the tunnel and pick the edge IPs again",
                  tx_join("»، «", gone, "', '"), N["name"])
    return list(picked)


def _edge_dials(N, ips):
    port = _edge_port(_edge_of(N))
    return ["%s:%d" % (ip, port) for ip in _edge_hosts(N, ips)]


def _edge_ids(L):
    return [e["node"] for e in L.get("edges") or []]


def _edge_count(L):
    return sum(len(e.get("front") or ()) for e in L.get("edges") or [])


def _edge_ws_client(rows, src, body):
    dials = [_edge_dials(N, e.get("ips")) for N, e in rows]
    flat = [d for ds in dials for d in ds]
    body["ws_ca"] = "".join(e["cert"] for _N, e in rows)
    if len(flat) == 1:
        body["edge_ip"] = flat[0]
        body["ws_ech"] = _edge_of(rows[0][0])["ws_ech"]
        return
    two = len(rows) > 1
    body["ws_edge_ips"] = flat
    body["ws_edge_snis"] = [{"host": e["inner"], "ech": _edge_of(N)["ws_ech"], **({"group": "e%d" % i} if two else {})}
                            for i, (N, e) in enumerate(rows)]
    if two:
        body["ws_edge_ip_groups"] = {d: "e%d" % i for i, ds in enumerate(dials) for d in ds}
    body["ws_rotate_secs"] = src["edge_rotate"]


def _edge_bodies(src, a_body, b_body):
    rows = [(N, e) for N, e in ((get_node(e["node"]), e) for e in src.get("edges") or []) if N]
    if not rows:
        return
    ips = [ip for N, e in rows for ip in _edge_hosts(N, e.get("ips"))]
    ws = src.get("transport") == "ws"
    for body in (a_body, b_body):
        if body.get("role") == "client":
            body["peer_ip"] = ips[0]
            if ws:
                _edge_ws_client(rows, src, body)
            elif len(ips) > 1:
                body["peer_ips"] = ips
                body["peer_rotate_secs"] = src["edge_rotate"]
        else:
            body["peer_ip"] = ips[0]
            if len(ips) > 1 and src.get("transport") == "raw":
                body["peer_src_ips"] = ips


def _raw_down_available(link, a_ips, b_ips):
    return all(not link.get(key) or link[key] in ips for key, ips in zip(_RAW_DOWN_IPS, (a_ips, b_ips)))


def _core_end_bodies(src, a_body, b_body):
    if any(src.get(k) for k in _RAW_DOWN_IPS):
        a = src.get("a_raw_down_ip") or a_body["self_ip"]
        b = src.get("b_raw_down_ip") or b_body["self_ip"]
        a_body.update(raw_down_local=a, raw_down_peer=b)
        b_body.update(raw_down_local=b, raw_down_peer=a)
    for body, key in ((a_body, "a_workers"), (b_body, "b_workers")):
        n = int(src.get(key) or 1)
        if n > 1:
            body["workers"] = n
        if src.get("ws_port_roll") and body.get("role") == "client":
            body["ws_port_roll"] = True


def _buf_bytes(mb):
    return -1 if mb == 0 else mb * (1 << 20)


def _apply_core_tuning(a_body, b_body):
    tn = _settings_tuning()
    for key, field, carriers in (("sock_buf_mb", "sock_buf", SOCKBUF_TRANSPORTS),
                                 ("tcp_buf_mb", "tcp_buf", TCPBUF_TRANSPORTS)):
        if key in tn and a_body.get("transport") in carriers:
            a_body[field] = b_body[field] = _buf_bytes(tn[key])
    _tn = {k: v for k, v in tn.items()
           if k not in ("sock_buf_mb", "tcp_buf_mb", "probe_min_pct")}
    if _tn:
        for body in (a_body, b_body):
            if body.get("role") == "client":
                body["tuning"] = _tn


def _apply_probe_tuning(*bodies):
    tn = _settings_tuning()
    if "probe_min_pct" not in tn:
        return
    for b in bodies:
        b["probe_min_pct"] = tn["probe_min_pct"]


HTTP_SHAPE = {"http_up_workers": (1, 96, 8), "http_up_batch_kb": (8, 512, 512),
              "http_up_rate": (0, 1000, 0), "http_streams": (1, 16, 1)}


def _flow_defaults(carrier, up, down):
    if up == "direct" and down == "chunked":
        return {}
    fields = {}
    if carrier == "http" or up == "chunked":
        fields.update(http_up_workers=HTTP_SHAPE["http_up_workers"][2] if carrier == "http" else 48,
                      http_up_batch_kb=HTTP_SHAPE["http_up_batch_kb"][2], http_up_rate=0)
    if carrier in ("http", "grpc"):
        fields["http_streams"] = HTTP_SHAPE["http_streams"][2]
    return fields


_CDN_PATHS = ("direct", "stream", "chunked")
HTTP_FLOW_MODES = {c: {f"{u}/{d}": _flow_defaults(c, u, d) for u in _CDN_PATHS for d in _CDN_PATHS}
                   for c in ("http", "grpc", "ws")}


def _ech_why(fetched):
    if fetched is None:
        return tx("نه dig نه هیچ DoH‌ی جواب نداد — یعنی DNS یا پروکسیِ خودِ پنل قطع است، نه اینکه رکورد پاک شده باشد",
                  "neither dig nor any DoH answered — the panel's own DNS or proxy is down, the record was not removed")
    return tx("رکوردِ HTTPS جواب داد ولی ech= نداشت", "the HTTPS record answered but had no ech=")


def _ech_or_stored(host, fetched, stored):
    if fetched:
        return fetched
    if stored:
        log_event("warn", "ech-stale",
                  tx("کلیدِ ECH برای «{0}» تازه خوانده نشد", "the ECH key for '{0}' was not read fresh", host),
                  tx("{0}؛ کلیدِ ذخیره‌شده به کار رفت. اگر کلاودفلر"
                     " کلید را چرخانده باشد این تونل تا خواندنِ بعدی بالا نمی‌آید.",
                     "{0}; the stored key was used. If Cloudflare rotated the key, this tunnel stays down until the next read.",
                     _ech_why(fetched)))
        return stored
    log_event("warn", "ech-stale",
              tx("کلیدِ ECH برای «{0}» نه تازه خوانده شد نه ذخیره‌ای دارد",
                 "the ECH key for '{0}' was neither read fresh nor stored", host),
              tx("این تونل بدونِ ECH بالا می‌آید، یعنی SNI در روشناییِ روز می‌رود. تا وقتی رکوردِ"
                 " HTTPS/ech= دوباره خوانده شود همین‌طور می‌ماند.",
                 "this tunnel comes up without ECH, so the SNI travels in the clear. It stays so until the "
                 "HTTPS/ech= record is read again."))
    return ""


def _ech_known(cur):
    if not cur.get("ech") or _direct_only(cur):
        return {}
    got = {s["host"]: s.get("ech") or "" for s in cur.get("ws_edge_snis") or []}
    if cur.get("ws_host"):
        got[cur["ws_host"].lower()] = cur.get("ws_ech") or ""
    return got


def _tunnel_extra(src):
    e = {}
    if src.get("port"):
        e["port"] = src["port"]
    if src.get("psk"):
        e["psk"] = src["psk"]
    if src.get("cipher"):
        e["cipher"] = src["cipher"]
    if src.get("transport"):
        e["transport"] = src["transport"]
    if src.get("obfs"):
        e["obfs"] = True
    if src.get("cover"):
        e["cover"] = True
        if src.get("cover_sni"):
            e["cover_sni"] = src["cover_sni"]
    if src.get("raw_profile"):
        e["raw_profile"] = src["raw_profile"]
    if src.get("raw_profile_down"):
        e["raw_profile_down"] = src["raw_profile_down"]
    if src.get("raw_gre_ptype"):
        e["raw_gre_ptype"] = src["raw_gre_ptype"]
    if src.get("raw_gre_ptype_down"):
        e["raw_gre_ptype_down"] = src["raw_gre_ptype_down"]
    if src.get("raw_proto"):
        e["raw_proto"] = src["raw_proto"]
    if src.get("raw_port"):
        e["raw_port"] = src["raw_port"]
    if src.get("port_tries"):
        e["port_tries"] = src["port_tries"]
    if src.get("raw_sport_random"):
        e["raw_sport_random"] = True
    elif src.get("raw_sport"):
        e["raw_sport"] = src["raw_sport"]
    if src.get("raw_sport_rotate"):
        e["raw_sport_rotate"] = src["raw_sport_rotate"]
    if src.get("raw_dports"):
        e["raw_dports"] = src["raw_dports"]
    if src.get("raw_facade"):
        e["raw_facade"] = True
    if src.get("sport_lo") and src.get("sport_hi"):
        e["sport_lo"] = src["sport_lo"]
        e["sport_hi"] = src["sport_hi"]
    if src.get("conntrack_bypass"):
        e["conntrack_bypass"] = True
    if src.get("fec"):
        e["fec"] = True
        e["fec_data"] = src["fec_data"]
        e["fec_parity"] = src["fec_parity"]
    if src.get("fake_desync"):
        e["fake_desync"] = True
        if "fake_ttl" in src:
            e["fake_ttl"] = src["fake_ttl"]
        e["fake_count"] = src["fake_count"]
        e["fake_mode"] = src["fake_mode"]
    if src.get("ws_host"):
        e["ws_host"] = src["ws_host"]
    if src.get("ws_path"):
        e["ws_path"] = src["ws_path"]
    if src.get("ws_tls"):
        e["ws_tls"] = True
    if src.get("sni_split"):
        e["sni_split"] = True
        if src.get("split_pos"):
            e["split_pos"] = src["split_pos"]
        if src.get("sni_mode") in ("disorder", "fake"):
            e["sni_mode"] = src["sni_mode"]
            if src.get("split_ttl"):
                e["split_ttl"] = src["split_ttl"]
    if src.get("cdn_carrier"):
        _cdn = _cdn_carrier(src, None)
        e["cdn_carrier"] = _cdn
    if src.get("transport") == "ws":
        e.update(_cdn_shape_fields({}, src, src, "ws"))
    if src.get("http_direct_return"):
        e["http_direct_return"] = True
        if src.get("cdn_uplink"):
            e.update(cdn_uplink=src["cdn_uplink"], cdn_downlink=src["cdn_downlink"])
        if src.get("http_direct_upload"):
            e["http_direct_upload"] = True
            if "cdn_download_mode" in src:
                e["cdn_download_mode"] = src["cdn_download_mode"]
    if src.get("ech") and not _direct_only(src):
        host = src.get("ws_host")
        if host:
            e["ws_ech"] = _ech_or_stored(host, _fetch_ech(host, _ech_px(src)), src.get("ws_ech"))
    if src.get("edge_ip"):
        e["edge_ip"] = src["edge_ip"]
    if src.get("ws_pool"):
        e["ws_edge_ips"] = src["ws_edge_ips"]
        pool_ech = bool(src.get("ech")) and not _direct_only(src)
        hosts = [s["host"] for s in src["ws_edge_snis"]]
        ech_map = _fetch_ech_map(hosts, _ech_px(src)) if pool_ech else {}
        psnis = []
        for s in src["ws_edge_snis"]:
            h = s["host"]
            ec = _ech_or_stored(h, ech_map.get(h, ""), s.get("ech")) if pool_ech else ""
            psnis.append({"host": h, "ech": ec, **({"group": s["group"]} if s.get("group") else {})})
        e["ws_edge_snis"] = psnis
        if src.get("ws_edge_ip_groups"):
            e["ws_edge_ip_groups"] = src["ws_edge_ip_groups"]
        e["ws_rotate_secs"] = src["ws_rotate_secs"]
    if src.get("gso"):
        e["gso"] = True
    return _node_extra(_carried(e, _shape_of({}, src)))


def _core_role(L, node_id):
    return "server" if node_id == _node_id_of(L, "srv") else "client"


def _require(d, keys):
    for k in keys:
        if k not in d or d[k] in (None, ""):
            raise Bad("missing_field", "فیلدِ «{0}» فرستاده نشد", "field '{0}' is missing", k)


def valid_proxy_ref(d):
    on = bool(d.get("proxy_on"))
    pid = str(d.get("proxy_id") or "").strip()
    if not on:
        return False, ""
    if not pid or not get_proxy(pid):
        raise Bad("proxy_missing", "پروکسی انتخاب نشده — از بخشِ «پروکسی‌ها» یکی بساز و انتخابش کن",
                  "no proxy picked — create one under proxies and pick it")
    return True, pid


def _proxy_names():
    return {p["id"]: p["name"] for p in load_proxies()}


def _node_view(n, pend, pxn, uw):
    _pon = bool(n.get("proxy_on"))
    _pid = str(n.get("proxy_id") or "")
    base = {"id": n["id"], "name": n["name"], "host": n["host"], "port": n["port"],
            "proxy_on": _pon, "proxy_id": _pid,
            "proxy_name": pxn.get(_pid, "") if _pon else "",
            "disabled": bool(n.get("disabled")),
            "pending_del": pend.get(n["id"], 0),
            "moved_to": moved_addr(n["id"]),
            "central_want": _panel_origin_for(n),
            **_uh_view(n["id"], uw),
            "traffic": _tf_node_view(n["id"])}
    c = _cache_get(n["id"])
    if not c or c.get("ping") is None:
        return {**base, "online": False, "pending": True, "info": {"error": tx("در حال بررسی…", "checking…")}}
    p = c["ping"]
    return {**base, "online": bool(p.get("ok")),
            "info": p if p.get("ok") else {"error": p.get("error", "unreachable")}}


def api_nodes(d):
    q = _list_query(d)
    nodes = load_nodes()
    if q:
        nodes = [n for n in nodes if _q_match(q, (n["name"].lower(), n["host"].lower()))]
    _ensure_cached(nodes)
    _pend = _pending_counts()
    _pxn = _proxy_names()
    _uw = get_settings()["uptime_window"]
    return {"nodes": [_node_view(n, _pend, _pxn, _uw) for n in nodes], "total": len(nodes),
            "uptime_window": _uw}


def api_node_names(d):
    q = _list_query(d)
    out = []
    for n in load_nodes():
        if q and not _q_match(q, (n["name"].lower(), n["host"].lower())):
            continue
        p = _cached_ping(n["id"])
        out.append({"id": n["id"], "name": n["name"], "host": n["host"], "hidden": bool(n.get("disabled")),
                    "online": bool(p.get("ok")), "cpus": (p.get("stats") or {}).get("cpus"),
                    "info": {"ips": p.get("ips") or {}}})
    return {"nodes": out, "total": len(out)}


def _link_side_health(L, node_key):
    lst = _cached_list(L[node_key])
    if lst.get("configs") is None:
        return None, False
    return (lst.get("health") or {}).get(L["name"]), True


def _cpu_snap():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    idle = v[3] + (v[4] if len(v) > 4 else 0)
    return sum(v), idle


def central_stats():
    st = {"cpus": os.cpu_count()}
    try:
        t1, i1 = _cpu_snap(); time.sleep(0.1); t2, i2 = _cpu_snap(); dt = t2 - t1
        st["cpu_pct"] = round((1 - (i2 - i1) / dt) * 100) if dt > 0 else 0
    except Exception:
        pass
    try:
        mt = ma = 0
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    mt = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    ma = int(line.split()[1])
        st["mem_total_mb"], st["mem_used_mb"] = mt // 1024, (mt - ma) // 1024
        st["ram_pct"] = round((mt - ma) / mt * 100) if mt else 0
    except Exception:
        pass
    try:
        s = os.statvfs("/")
        avail = s.f_bavail * s.f_frsize
        used = (s.f_blocks - s.f_bfree) * s.f_frsize
        st["disk_total_mb"] = (s.f_blocks * s.f_frsize) // (1024 * 1024)
        st["disk_used_mb"] = used // (1024 * 1024)
        st["disk_pct"] = round(used / (used + avail) * 100) if (used + avail) else 0
    except Exception:
        pass
    try:
        with open("/proc/loadavg") as f:
            st["load"] = f.read().split()[:3]
    except Exception:
        pass
    return st


UP_CRIT = 85
PING_BAD = 150


def subnet_free_counts(links):
    used = {int(L["tunnel_id"]) for L in links if str(L.get("tunnel_id", "")).isdigit()}
    return {b: max(0, subnet_cap(b) - sum(1 for t in used if 1 <= t <= subnet_cap(b)))
            for b in SUBNET_BASES}


def api_next_port(d):
    return {"ok": True, "port": free_tunnel_port(), "lo": PORT_BAND_LO, "hi": PORT_BAND_HI}


def api_summary(d):
    _ev_total, _ev_newest, _ev_unread = _ev_badge(d.get("seen"))
    nodes = load_nodes()
    links = load_links()
    try:
        with open(AGENT_META) as f:
            staged_sha = json.load(f).get("sha256")
    except Exception:
        staged_sha = None

    on = mu = mt = du = dt = 0
    heat, crit, alerts, outdated = [], [], [], 0
    alerts.extend({"level": "bad", "kind": "store", "tab": "settings", "msg": m} for m in _store_issues)
    worst = {"disk": None, "ram": None, "cpu": None}
    for n in nodes:
        nid, nm = n["id"], n.get("name", "")
        p = _cached_ping(nid)
        if not p.get("ok"):
            heat.append({"name": nm, "pct": None, "online": False, "pending": not _cache_get(nid),
                         "disabled": bool(n.get("disabled"))})
            if _cache_get(nid):
                alerts.append({"level": "bad", "kind": "node", "node": nid, "q": nm,
                               "msg": tx("نودِ «{0}» آفلاین است", "node '{0}' is offline", nm)})
            mv = moved_addr(nid)
            if mv:
                alerts.append({"level": "warn", "kind": "node", "node": nid, "q": nm, "msg": tx(
                    "نودِ «{0}» از {1} جواب می‌دهد — نشانی‌اش را عوض کن",
                    "node '{0}' answers from {1} — change its address", nm, mv)})
            continue
        on += 1
        if staged_sha and p.get("sha256") and p.get("sha256") != staged_sha:
            outdated += 1
        s = p.get("stats") if isinstance(p.get("stats"), dict) else {}
        mu += _sint(s.get("mem_used_mb")); mt += _sint(s.get("mem_total_mb"))
        du += _sint(s.get("disk_used_mb")); dt += _sint(s.get("disk_total_mb"))
        cpu = round(_sflt(s.get("cpu_pct")))
        disk = round(_sflt(s.get("disk_pct")))
        ram = round(_sint(s.get("mem_used_mb")) / _sint(s.get("mem_total_mb")) * 100) if _sint(s.get("mem_total_mb")) else 0
        for key, val, lab in (("disk", disk, tx("دیسکِ", "disk")), ("ram", ram, tx("رمِ", "RAM")), ("cpu", cpu, tx("CPU", "CPU"))):
            if worst[key] is None or val > worst[key]["pct"]:
                worst[key] = {"name": nm, "pct": val}
            if val >= UP_CRIT:
                alerts.append({"level": "bad", "kind": key, "node": nid, "q": nm,
                               "msg": tx("{0} «\u2068{1}\u2069» به {2}٪ رسیده", "{0} of '{1}' is at {2}%", lab, nm, val)})
        w, met = max((cpu, "cpu"), (ram, "ram"), (disk, "disk"))
        heat.append({"name": nm, "pct": w, "met": met, "online": True, "disabled": bool(n.get("disabled"))})
        if w >= UP_CRIT:
            crit.append(nid)
        ips = _flat_ips(p)
        for c in _pf_node_configs(nid)[0]:
            if c.get("enabled", True) is not False and _pf_lip_gone(c, ips):
                alerts.append({"level": "warn", "kind": "portfw", "tab": "portfw", "id": _pf_key(nid, c.get("name")),
                               "q": c.get("name"), "msg": tx("پورت‌فورواردِ «{0}» روی نودِ «{1}» فقط روی آی‌پیِ {2} گوش می‌دهد که دیگر روی نود نیست",
                                         "port forward '{0}' on node '{1}' listens only on {2}, which the node no longer has",
                                         c.get("name"), nm, c.get("listen_ip"))})

    nmap = {n["id"]: n.get("name", "") for n in nodes}
    up = noping = down = drift_n = off_n = 0
    types = dict.fromkeys(TYPES, 0)
    worst_tun = None
    rtts = []
    tgroups = {k: [] for k in ("down", "drift", "noping", "wait", "up", "off")}
    for L in links:
        types[L.get("type", "")] = types.get(L.get("type", ""), 0) + 1
        tab = "core" if L.get("type") == "core" else "tunnels"
        row = {"name": L.get("name"), "tab": tab, "type": L.get("type", ""),
               "a": nmap.get(L.get("a_node"), L.get("a_name", "")),
               "b": nmap.get(L.get("b_node"), L.get("b_name", ""))}
        if not L.get("enabled", True):
            off_n += 1
            tgroups["off"].append(row)
            continue
        ah = _link_side_health(L, "a_node")[0]
        bh = _link_side_health(L, "b_node")[0]
        state = _link_mark(L)[0]
        if state is None:
            tgroups["wait"].append(row)
            continue
        if link_drift(L["id"]):
            drift_n += 1
            tgroups["drift"].append(row)
            alerts.append({"level": "warn", "kind": "drift", "tab": tab, "id": L["id"], "q": L.get("name"), "msg": tx(
                "تونلِ «{0}» نیازمندِ بازسازی است", "tunnel '{0}' needs a rebuild", L.get("name"))})
            continue
        if not state:
            down += 1
            tgroups["down"].append(row)
            leak = _leak_end(L, nmap)
            msg = tx("تونلِ «{0}» قطع است — روی «{1}» مسیر به {2} می‌رود", "tunnel '{0}' is down — on '{1}' the route goes to {2}",
                     L.get("name"), *leak) if leak else tx("تونلِ «{0}» قطع است", "tunnel '{0}' is down", L.get("name"))
            alerts.append({"level": "bad", "kind": "link", "tab": tab, "id": L["id"], "q": L.get("name"), "msg": msg})
            continue
        sides = [h for h in (ah, bh) if isinstance(h, dict)]
        lrtt = max([_sflt(h.get("rtt_ms")) for h in sides if h.get("rtt_ms") is not None] or [0])
        lloss = max([_sflt(h.get("loss_pct")) for h in sides] or [0])
        row["rtt"] = round(lrtt) if lrtt > 0 else None
        row["loss"] = round(lloss)
        if any(h.get("alive") is True for h in sides):
            up += 1
            tgroups["up"].append(row)
        else:
            noping += 1
            tgroups["noping"].append(row)
        if lrtt > 0:
            rtts.append(lrtt)
        if lrtt > PING_BAD:
            cand = {"name": row["name"], "a": row["a"], "b": row["b"], "rtt": lrtt, "loss": lloss}
            if worst_tun is None or (cand["loss"], cand["rtt"]) > (worst_tun["loss"], worst_tun["rtt"]):
                worst_tun = cand
    for nid, who, nm in _stray_snapshot():
        alerts.append({"level": "warn", "kind": "stray", "tab": "nodes", "q": who, "stray": {"node": nid, "name": nm},
                       "msg": tx("تونلِ «{0}» روی نودِ «{1}» هست ولی در پنل ثبت نیست",
                                 "tunnel '{0}' is on node '{1}' but not registered in the panel", nm, who)})
    if outdated:
        alerts.append({"level": "warn", "kind": "agent", "tab": "set-upkeep", "msg": tx(
            "ایجنتِ {0} نود با ایجنتِ پنل یکی نیست", "the agent on {0} nodes differs from the panel's agent", outdated)})

    _sset = get_settings()
    win = _sset["uptime_window"]
    ups, downcnt = [], 0
    for n in nodes:
        v = _uh_view(n["id"], win)
        if any(c is not None for c in v["uptime"]):
            ups.append(v["uptime_pct"])
            if any(c is not None and c < UPTIME_OK for c in v["uptime"]):
                downcnt += 1

    frx_bps, ftx_bps, frx, ftx = _tf_fleet_totals(nodes)

    offline = len(nodes) - on
    score = max(0, min(100, 100 - offline * 8 - len(crit) * 6 - down * 10 - drift_n * 4 - noping * 3))
    n_core = sum(1 for L in links if L.get("type") == "core")
    alerts.sort(key=lambda a: a["level"] != "bad")
    return {"nodes_online": on, "nodes_total": len(nodes),
            "proxies": len(load_proxies()),
            "links": len(links) - n_core, "core": n_core, "link_total": len(links),
            "portfw": sum(len(_pf_node_configs(n["id"])[0]) for n in nodes),
            "directional": len(_M.directional), "health_score": score,
            "central": central_stats(),
            "heat": heat, "worst": worst, "tunnel_groups": tgroups,
            "crit": len(crit),
            "alerts": alerts, "alert_count": len(alerts),
            "link_up": up, "link_noping": noping, "link_down": down, "link_drift": drift_n,
            "link_off": off_n,
            "link_types": types, "worst_tunnel": worst_tun,
            "subnet_free": subnet_free_counts(links),
            "fleet_avg_ping": round(sum(rtts) / len(rtts)) if rtts else None,
            "uptime_avg": (int(sum(ups) / len(ups) * 10) / 10 if ups else 100), "uptime_down_nodes": downcnt, "uptime_window": win,
            "mem_used_mb": mu, "mem_total_mb": mt, "disk_used_mb": du, "disk_total_mb": dt,
            "fleet_rx_bps": frx_bps, "fleet_tx_bps": ftx_bps,
            "fleet_rx_total": frx, "fleet_tx_total": ftx,
            "ev_seq": _ev_newest, "log_count": _ev_total, "log_unread": _ev_unread, "boot": _BOOT_ID,
            "ui_interval": _sset["ui_interval"]}


def _name_taken(nodes, name, exclude_id=None):
    key = str(name).strip().lower()
    return any(n.get("id") != exclude_id and str(n.get("name", "")).strip().lower() == key for n in nodes)


def _host_taken(nodes, host, exclude_id=None):
    key = str(host).strip().lower()
    return any(n.get("id") != exclude_id and str(n.get("host", "")).strip().lower() == key for n in nodes)


def _node_first_contact(node):
    p = node_call(node, "ping", "GET")
    _refresh_cache([node["id"]])
    N = get_node(node["id"])
    if p.get("ok") and N:
        _push_staged_on_add(N)


def _refresh_bg(nids):
    threading.Thread(target=_refresh_cache, args=(list(nids),), daemon=True).start()


def _node_token(value):
    token = str(value or "").strip()
    if token and len(token) < 16:
        raise Bad("token_short", "توکن کوتاه است — حداقل 16 کاراکتر بگذار", "the token is too short — use at least 16 characters")
    return token


def _node_name(v):
    name = str(v).strip()
    if not re.match(r"^[A-Za-z0-9 _.-]{1,40}$", name):
        raise Bad("bad_node_name", "نامِ نود نامعتبر است", "invalid node name")
    return name


def _node_host(v):
    host = str(v).strip()
    if not is_ipv4(host):
        raise Bad("bad_node_host", "یک آدرس IPv4 معتبر وارد کن، مثل 192.0.2.22", "enter a valid IPv4 address")
    return host


def _node_port(v):
    return _int_in(v, 1, 65535, Bad("bad_port", "پورت نامعتبر است", "invalid port"))


def _node_unique(nodes, name, host):
    if _name_taken(nodes, name):
        raise Bad("node_name_taken", "نودی با نامِ «{0}» از قبل وجود دارد — یک نامِ یکتا انتخاب کن",
                  "a node named '{0}' already exists — pick a unique name", name)
    if _host_taken(nodes, host):
        raise Bad("node_host_taken", "نودی با آی‌پیِ «{0}» از قبل وجود دارد", "a node with IP '{0}' already exists", host)


def api_node_add(d):
    _require(d, ["name", "host", "port", "token"])
    name, host, port = _node_name(d["name"]), _node_host(d["host"]), _node_port(d["port"])
    token = _node_token(d["token"])
    if not token:
        raise Bad("token_missing", "توکن لازم است", "a token is required")
    with _reg_lock:
        pon, pid = valid_proxy_ref(d)
        node = {"id": secrets.token_hex(5), "name": name, "host": host, "port": port, "token": token,
                "proxy_on": pon, "proxy_id": pid}
        _node_unique(load_nodes(), name, host)
        with store_tx() as t:
            t.put(_NODES, node)
    threading.Thread(target=_node_first_contact, args=(node,), daemon=True).start()
    return {"ok": True, "id": node["id"], "checking": True}


def api_node_install_cmd(d):
    port = _node_port(d.get("port") or 8099)
    return {"ok": True, "cmd": "curl -fsSL %s/latest/download/tnl-node.py -o /tmp/tnl-node.py\n"
                               "sudo python3 /tmp/tnl-node.py --install %d %s" % (_NODE_REL, port, _panel_key_b64())}


_NODE_REL = "https://github.com/Angize/TUNNEL-MANAGER-NODE/releases"
_NODE_REL_LATEST = "https://api.github.com/repos/Angize/TUNNEL-MANAGER-NODE/releases/latest"
_AGENT_VER_RE = re.compile(r'^AGENT_VERSION = "(dev|v\d+\.\d+\.\d+)"\r?$', re.M)


def _agent_release_url(version):
    return f"{_NODE_REL}/download/{version}/tnl-node.py"


_INSTALL_STEPS = [("ssh", tx("اتصالِ SSH", "SSH connection")), ("agent", tx("رساندنِ ایجنت به نود", "delivering the agent to the node")),
                  ("install", tx("نصب و راه‌اندازیِ سرویس", "installing and starting the service")),
                  ("register", tx("ثبت و اتصال در پنل", "registering and connecting in the panel"))]
_TRANSFER_STEPS = [_INSTALL_STEPS[0],
                   ("agent", tx("بررسی و آماده‌سازی ایجنت", "checking and preparing the agent")),
                   ("install", tx("راه‌اندازی یا تأیید سرویس ایجنت", "starting or verifying the agent service")),
                   _INSTALL_STEPS[-1],
                   ("inventory", tx("بررسی تونل‌های مقصد", "listing destination tunnels")),
                   ("core", tx("بررسی و آماده‌سازی هسته", "checking and preparing the core"))]
_install_jobs = {}
_install_lock = threading.Lock()
_INSTALL_PARALLEL = 4
_install_batches = {}


def _scrub(s):
    return re.sub(r"TNL_NODE_TOKEN=\S+", "TNL_NODE_TOKEN=***", s or "")[-1400:]


def _install_step(jid, key, state, detail=None, log=None):
    with _install_lock:
        j = _install_jobs.get(jid)
        if not j:
            return
        for s in j["steps"]:
            if s["key"] == key:
                s["state"] = state
                if detail is not None:
                    s["detail"] = detail
                if log is not None:
                    s["log"] = Tx(_scrub(log), _scrub(_en(log))) if isinstance(log, Tx) else _scrub(log)
                return s["label"]


def _install_running(jid):
    with _install_lock:
        j = _install_jobs.get(jid)
        if not j:
            return _INSTALL_STEPS[0][0]
        for s in j["steps"]:
            if s["state"] == "run":
                return s["key"]
        for s in reversed(j["steps"]):
            if s["state"] != "wait":
                return s["key"]
    return _INSTALL_STEPS[0][0]


def _install_finish(jid, ok, banner):
    with _install_lock:
        j = _install_jobs.get(jid)
        if j:
            j["done"], j["ok"], j["banner"] = True, ok, banner
            j["ts"] = int(time.time())


SSH_KNOWN_HOSTS = os.path.join(CENTRAL_DIR, "known_hosts")
_known_hosts_lock = threading.Lock()

_PROXY_RELAY_SRC = r'''#!/usr/bin/env python3
import os, sys, socket, base64, select

def _recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise OSError("the proxy closed the connection")
        b += c
    return b

def _socks5(s, pu, pw, dh, dp):
    s.sendall(b"\x05\x02\x00\x02" if pu else b"\x05\x01\x00")
    method = _recvn(s, 2)[1]
    if method == 2:
        if not pu:
            raise OSError("the proxy wants a username and password")
        u, w = pu.encode(), (pw or "").encode()
        s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(w)]) + w)
        if _recvn(s, 2)[1] != 0:
            raise OSError("the proxy rejected the username and password")
    elif method != 0:
        raise OSError("the proxy rejected our authentication method")
    try:
        addr = b"\x01" + socket.inet_aton(dh)
    except OSError:
        hb = dh.encode()
        addr = b"\x03" + bytes([len(hb)]) + hb
    s.sendall(b"\x05\x01\x00" + addr + int(dp).to_bytes(2, "big"))
    rep = _recvn(s, 4)
    if rep[1] != 0:
        raise OSError("the SOCKS5 proxy did not open the connection to the target (code %d)" % rep[1])
    atyp = rep[3]
    _recvn(s, 4 if atyp == 1 else 16 if atyp == 4 else _recvn(s, 1)[0])
    _recvn(s, 2)

def _http(s, pu, pw, dh, dp):
    req = "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n" % (dh, dp, dh, dp)
    if pu:
        req += "Proxy-Authorization: Basic " + base64.b64encode(("%s:%s" % (pu, pw or "")).encode()).decode() + "\r\n"
    s.sendall((req + "\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        c = s.recv(4096)
        if not c:
            raise OSError("the proxy closed the connection")
        buf += c
        if len(buf) > 65536:
            raise OSError("the proxy's answer is too large")
    line = buf.split(b"\r\n", 1)[0].decode("latin1")
    if " 200" not in line:
        raise OSError("the proxy refused CONNECT: " + line[:80])
    return buf.split(b"\r\n\r\n", 1)[1]

def main():
    dh, dp = sys.argv[1], int(sys.argv[2])
    scheme = (os.environ.get("TNL_PXY_SCHEME") or "socks5").lower()
    ph = os.environ.get("TNL_PXY_HOST") or ""
    pp = int(os.environ.get("TNL_PXY_PORT") or 0)
    pu = os.environ.get("TNL_PXY_USER") or None
    pw = os.environ.get("TNL_PXY_PASS") or None
    if not ph or not pp:
        raise OSError("no proxy host or port was given")
    s = socket.create_connection((ph, pp), 20)
    s.settimeout(20)
    if scheme.startswith("socks"):
        _socks5(s, pu, pw, dh, dp)
        leftover = b""
    else:
        leftover = _http(s, pu, pw, dh, dp)
    s.settimeout(None)
    fin = sys.stdin.buffer.fileno()
    fout = sys.stdout.buffer
    if leftover:
        fout.write(leftover)
        fout.flush()
    fds = [s, fin]
    while fds:
        r = select.select(fds, [], [])[0]
        if s in r:
            data = s.recv(65536)
            if not data:
                break
            fout.write(data)
            fout.flush()
        if fin in r:
            data = os.read(fin, 65536)
            if not data:
                fds.remove(fin)
                try:
                    s.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            else:
                s.sendall(data)
    try:
        s.close()
    except OSError:
        pass

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        sys.stderr.write("tnl-proxy: %s\n" % e)
        sys.exit(1)
'''

_proxy_relay_path = None
_proxy_relay_lock = threading.Lock()


def _ensure_proxy_relay():
    global _proxy_relay_path
    with _proxy_relay_lock:
        if _proxy_relay_path and os.path.exists(_proxy_relay_path):
            return _proxy_relay_path
        p = os.path.join(CENTRAL_DIR, "proxy_relay.py")
        save_bytes(p, _PROXY_RELAY_SRC.encode(), 0o600)
        _proxy_relay_path = p
        return p


def _ssh_argv(cfg, remote_cmd):
    opts = ["-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={SSH_KNOWN_HOSTS}",
            "-o", "ConnectTimeout=15", "-p", str(cfg["port"])]
    env = dict(os.environ)
    proxy = (cfg.get("proxy") or "").strip()
    if proxy:
        scheme, phost, pport, puser, ppass = proxy_parts(proxy)
        env["TNL_PXY_SCHEME"] = scheme
        env["TNL_PXY_HOST"] = phost or ""
        env["TNL_PXY_PORT"] = str(pport or "")
        env["TNL_PXY_USER"] = puser
        env["TNL_PXY_PASS"] = ppass
        opts += ["-o", f"ProxyCommand={sys.executable} {_ensure_proxy_relay()} %h %p"]
    target = f"{cfg['user']}@{cfg['host']}"
    if cfg.get("keyfile"):
        return ["ssh", "-i", cfg["keyfile"], "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"] + opts + [target, remote_cmd], env
    env["SSHPASS"] = cfg.get("password", "")
    return ["sshpass", "-e", "ssh"] + opts + [target, remote_cmd], env


def _forget_host(host, port=None):
    host = host.lower()
    names = [host] + (["[%s]:%d" % (host, int(port))] if port and int(port) != 22 else [])
    with _known_hosts_lock:
        for name in names:
            try:
                subprocess.run(["ssh-keygen", "-f", SSH_KNOWN_HOSTS, "-R", name], capture_output=True, timeout=10)
            except FileNotFoundError:
                raise Bad("ssh_keygen_missing", "ابزارِ ssh-keygen روی سرورِ مرکزی نیست",
                          "ssh-keygen is not on the central server") from None
            except subprocess.TimeoutExpired:
                pass
        try:
            os.remove(SSH_KNOWN_HOSTS + ".old")
        except OSError:
            pass


def _ssh_run(cfg, remote_cmd, timeout, stdin_text=None):
    argv, env = _ssh_argv(cfg, remote_cmd)
    try:
        p = subprocess.run(argv, env=env, input=stdin_text, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError as e:
        return 127, "", str(e)
    except subprocess.TimeoutExpired:
        return 124, "", "SSH timeout"


def _transfer_probe(cfg):
    prefix = "" if cfg["user"] == "root" else "sudo -n "
    command = ("if test -f /opt/tunnel/tnl-node.py; then python3 /opt/tunnel/tnl-node.py --show; "
               "elif test -e /opt/tunnel/node.conf; then exit 1; else echo TNL_AGENT_ABSENT; fi")
    rc, out, err = _ssh_run(cfg, prefix + "sh -c '" + command + "'", 30)
    if rc == 0 and out.strip() == "TNL_AGENT_ABSENT":
        return None
    token = re.search(r"^\s*token\s*:\s*(\S+)\s*$", out, re.M)
    port = re.search(r"^\s*port\s*:\s*(\d+)\s*$", out, re.M)
    if rc or not token or not port:
        reason = re.sub(r"(?im)^(\s*token\s*:\s*)\S+", r"\1***", err.strip())
        raise Bad("transfer_probe", reason or tx("پورت و توکن ایجنت دریافت نشد (کد خروج {0}).",
                                                 "the probe did not return an agent port and token (exit code {0})", rc))
    return _node_port(port.group(1)), _node_token(token.group(1))


def _transfer_known(source, name, host):
    nodes = load_nodes()
    known = next((n for n in nodes if n["host"].lower() == host.lower()), None)
    if known:
        if known["id"] == source or known["name"] != name:
            raise Bad("transfer_identity", "این نشانی برای نود مبدأ یا با نام دیگری در پنل ثبت شده است",
                      "this address belongs to the source or was registered under another name")
    else:
        _node_unique(nodes, name, host)
    return known


def _transfer_stage(jid, **fields):
    with _install_lock:
        _install_jobs[jid].setdefault("transfer", {}).update(fields)


def _transfer_identity(node):
    return (node["host"], node["port"], hashlib.sha256(node["token"].encode()).digest(),
            bool(node.get("proxy_on")), node.get("proxy_id") or "")


def _transfer_ready(jid, node, source, agent_state):
    _transfer_stage(jid, agent=agent_state)
    _install_step(jid, "register", "run")
    with _reg_lock:
        known = _transfer_known(source, node["name"], node["host"])
        if known:
            node["id"] = known["id"]
    ping = node_call(node, "ping", "GET", timeout=15)
    if not ping.get("ok"):
        raise _node_failed(node, ping)
    with _reg_lock:
        current = _transfer_known(source, node["name"], node["host"])
        if current != known or not get_node(source):
            raise Bad("transfer_changed", "ثبت نود مقصد تغییر کرد؛ مقصد را دوباره بررسی کن", "the destination registration changed")
        if any(n["id"] != node["id"] and secret_eq(n["token"], node["token"]) for n in load_nodes()):
            raise Bad("transfer_alias", "این سرور با نشانی دیگری در پنل ثبت شده است", "this agent is already registered at another address")
        updated = dict(current or {}, **node)
        if updated != current:
            with store_tx() as t:
                t.put(_NODES, updated)
            _addr_bump(node["id"])
    with _install_lock:
        _install_jobs[jid]["node_id"] = node["id"]
    _install_step(jid, "register", "ok")
    _install_step(jid, "inventory", "run")
    listing = node_call(node, "list", "GET", timeout=30)
    if not isinstance(listing.get("configs"), list):
        raise _node_failed(node, listing)
    configs = listing["configs"]
    names = {c.get("name") for c in configs}
    tids = {_sint(c.get("id")) for c in configs}
    existing = [{"name": c.get("name", "")} for c in configs if c.get("type") != "portfw"]
    rows = []
    for link in load_links():
        if source not in (link["a_node"], link["b_node"]):
            continue
        side = "b" if source == link["a_node"] else "a"
        blocked = ""
        if link[side + "_node"] == node["id"] or node["id"] in _edge_ids(link):
            blocked = tx("مقصد یکی از نودهای دیگر همین مسیر است.", "the destination is already part of this route")
        elif link["name"] in names or link["tunnel_id"] in tids:
            blocked = tx("نام یا شناسهٔ این تونل در مقصد استفاده شده است.", "the name or ID is in use at the destination")
        fields = ("tunnel_id", "type", "a_name", "b_name", "a_ip", "b_ip", "subnet", "server_side", "port",
                  "transport", "raw_profile", "raw_profile_down", "cipher", "ws_host", "ws_path", "cdn_carrier",
                  "fec", "fec_data", "fec_parity", "obfs", "gso", "cover", "ip_rotate", "a_ip_pool", "b_ip_pool",
                  "raw_port", "raw_sport", "a_workers", "b_workers", "cover_sni", "ws_tls", "raw_facade", "ws_edge_ips", "ws_rotate_secs")
        rows.append({"id": link["id"], "name": link["name"], "peer": (get_node(link[side + "_node"]) or {}).get("name", link[side + "_name"]),
                     "kind": link["type"], "blocked": blocked,
                     "details": dict({k: link[k] for k in fields if k in link}, enabled=link.get("enabled", True),
                                     overlay=list(_overlay_ips(link)))})
    _install_step(jid, "inventory", "ok")
    _install_step(jid, "core", "run")
    core = "present" if ping.get("core_sha") else "installing"
    _transfer_stage(jid, core=core, existing=existing, destination=node["id"])
    if core == "installing":
        r = _push_staged(node)
        if not r.get("ok"):
            raise _node_failed(node, r)
        if not node_call(node, "ping", "GET", timeout=15).get("core_sha"):
            raise Bad("transfer_core", "نصب هسته در مقصد تأیید نشد", "could not verify the core installation")
        _transfer_stage(jid, core="installed")
    _transfer_stage(jid, source=source, sourceTunnels=rows)
    with _install_lock:
        _install_jobs[jid]["destination_identity"] = _transfer_identity(node)
    _install_step(jid, "core", "ok")
    _refresh_bg([node["id"]])
    _install_finish(jid, True, tx("مقصد آماده است", "the destination is ready"))


def api_transfer_prepare(d):
    _require(d, ["source"])
    if not isinstance(d["source"], str) or not get_node(d["source"]):
        raise _no_node()
    plan = _install_plan(d, {})
    known = _transfer_known(d["source"], plan["name"], plan["host"])
    pon, pid = valid_proxy_ref(d if "proxy_on" in d else known or {})
    jid = _install_start(plan, pon, pid, lambda args: threading.Thread(
        target=_install_worker, args=(*args, d["source"]), daemon=True).start(), steps=_TRANSFER_STEPS)
    _operation_watch("transfer-" + jid, "nodes", "transfer", jid, _install_operation(jid, plan["name"], d["source"]))
    return {"ok": True, "job": jid}


def _install_resource(host):
    host = host.lower()
    return next((n["id"] for n in _NODES.snap.rows if n["host"].lower() == host), "host:" + host)


def _install_worker(jid, cfg, name, agent_port, pon, pid, source=None):
    target = _install_resource(cfg["host"])
    with _operations.slot(("transfer-" if source else "install-") + jid, [target, source] if source else [target]):
        _install_worker_inner(jid, cfg, name, agent_port, pon, pid, source)


def _install_worker_inner(jid, cfg, name, agent_port, pon, pid, source=None):
    def fail(key, msg, log=""):
        label = _install_step(jid, key, "err", msg, log)
        _install_finish(jid, False, tx("نصب در مرحلهٔ «{0}» متوقف شد", "the install stopped at step '{0}'", label))

    try:
        _install_step(jid, "ssh", "run")
        rc, out, err = _ssh_run(cfg, "echo TNL_SSH_OK", 30)
        if rc == 127:
            return fail("ssh", tx("ابزارِ SSH روی سرورِ مرکزی نیست", "the SSH tools are not on the central server"),
                        tx("برای احرازِ رمز، sshpass لازم است:  sudo apt install -y sshpass\n(یا از کلیدِ خصوصی استفاده کن)",
                           "password login needs sshpass:  sudo apt install -y sshpass\n(or use a private key)"))
        if rc != 0 and "Host key verification failed" in (err or ""):
            with _install_lock:
                _install_jobs[jid]["hostkey"] = True
            return fail("ssh", tx("کلیدِ SSHِ این سرور با کلیدی که پنل قبلاً از آن دیده فرق دارد",
                                  "this server's SSH host key differs from the one the panel saw before"), err.strip())
        if rc != 0 or "TNL_SSH_OK" not in out:
            return fail("ssh", tx("اتصالِ SSH ناموفق", "SSH connection failed"), (err or out).strip())
        _install_step(jid, "ssh", "ok", tx("{0}@{1}:{2} — وصل شد", "{0}@{1}:{2} — connected", cfg["user"], cfg["host"], cfg["port"]))

        _install_step(jid, "agent", "run")
        if source:
            _transfer_stage(jid, agent="checking", core="checking", agentMode=_delivery_mode("agent"), coreMode=_delivery_mode("core"))
            try:
                found = _transfer_probe(cfg)
            except Bad as e:
                return fail("agent", tx("بررسی ایجنت مقصد از راه SSH کامل نشد", "could not inspect the destination agent over SSH"), _why(e))
            if found:
                port, token = found
                _install_step(jid, "agent", "ok")
                _install_step(jid, "install", "ok", tx("ایجنت از قبل نصب است", "the agent is already installed"))
                node = {"id": secrets.token_hex(5), "name": name, "host": cfg["host"], "ssh_port": cfg["port"],
                        "port": port, "token": token, "proxy_on": pon, "proxy_id": pid}
                _transfer_ready(jid, node, source, "present")
                return
            _transfer_stage(jid, agent="installing")
        try:
            raw, ameta = _deliverable_agent(_delivery_mode("agent"))
        except OSError:
            return fail("agent", tx("ایجنتی روی پنل آماده نیست", "no agent is ready on the panel"),
                        tx("در «تنظیمات» ایجنت را از گیت‌هاب بگیر یا فایلش را بارگذاری کن، بعد دوباره امتحان کن.",
                           "in settings, fetch the agent from GitHub or upload its file, then try again."))
        except ValueError as e:
            return fail("agent", tx("ایجنتِ پنل برای این حالتِ تحویل آماده نیست", "the panel's agent is not ready for this delivery mode"),
                        _why(e))
        verify = f"echo '{ameta['sha256']}  /tmp/tnl-node.py' | sha256sum -c - >/dev/null; echo TNL_RECV_OK"
        if _delivery_mode("agent") == "github":
            url = _agent_release_url(ameta["version"])
            recv = (f"set -e; umask 077; (curl -fsSL {url} -o /tmp/tnl-node.py"
                    f" || wget -qO /tmp/tnl-node.py {url}); echo TNL_DL_OK; {verify}")
            stdin, how = None, tx("از گیت‌هاب", "from GitHub")
            dl_fail = tx("دریافتِ ایجنت روی نود ناموفق (curl/wget؟ دسترسیِ اینترنت؟)",
                         "the node could not download the agent (curl/wget? internet access?)")
        else:
            recv, stdin, how = (f"set -e; umask 077; base64 -d > /tmp/tnl-node.py; echo TNL_DL_OK; {verify}",
                                base64.b64encode(raw).decode(), tx("از پنل", "from the panel"))
            dl_fail = tx("نوشتنِ فایلِ ایجنتی که پنل از راهِ SSH فرستاد روی نود ناموفق (base64؟ /tmp؟)",
                         "the node could not write the agent file the panel sent over SSH (base64? /tmp?)")
        rc, out, err = _ssh_run(cfg, recv, 120, stdin_text=stdin)
        if "TNL_DL_OK" not in out:
            return fail("agent", dl_fail, (err or out).strip())
        if rc != 0 or "TNL_RECV_OK" not in out:
            return fail("agent", tx("فایلِ رسیده با ایجنتِ آمادهٔ پنل یکی نیست",
                                    "the file that arrived differs from the panel's ready agent"), (err or out).strip())
        _install_step(jid, "agent", "ok", tx("tnl-node.py {0} {1} رسید", "tnl-node.py {0} arrived {1}", ameta["version"], how))

        _install_step(jid, "install", "run", tx("نصبِ وابستگی‌ها ممکن است چند دقیقه طول بکشد…",
                                                 "installing the dependencies may take a few minutes…"))
        sudo = "" if cfg["user"] == "root" else "sudo -n "
        try:
            key = _panel_key_b64()
        except Exception as e:
            return fail("install", tx("کلیدِ امضای پنل ساخته نشد (openssl?)", "the panel's signing key was not created (openssl?)"),
                        str(e)[:200])
        rc, out, err = _ssh_run(cfg, f"{sudo}python3 /tmp/tnl-node.py --auto-install {agent_port} {key}", 900)
        combined = ((out or "") + "\n" + (err or "")).strip()
        if "TNL_INSTALL_FAIL=port" in out:
            return fail("install", tx("پورتِ ایجنت ({0}) روی نود دستِ برنامهٔ دیگری است؛ پورتِ دیگری بده",
                                      "the agent port ({0}) is used by another program on the node; pick another port",
                                      agent_port), combined)
        if rc != 0 or "TNL_INSTALL_OK" not in out:
            return fail("install", tx("نصب/راه‌اندازیِ سرویس ناموفق", "installing or starting the service failed"), combined)
        m = re.search(r"TNL_NODE_TOKEN=(\S+)", out)
        if not m:
            return fail("install", tx("توکن از خروجیِ نصب خوانده نشد", "the token could not be read from the install output"), combined)
        token = m.group(1)
        _install_step(jid, "install", "ok", tx("ایجنت نصب و اجرا شد", "the agent is installed and running"))

        node = {"id": secrets.token_hex(5), "name": name, "host": cfg["host"], "ssh_port": cfg["port"],
                "port": agent_port, "token": token, "proxy_on": pon, "proxy_id": pid}
        if source:
            _transfer_ready(jid, node, source, "installed")
            return
        _install_step(jid, "register", "run")
        with _reg_lock:
            nodes = load_nodes()
            if _name_taken(nodes, name):
                return fail("register", tx("نودی با نامِ «{0}» در این فاصله اضافه شد — نام باید یکتا باشد",
                                           "a node named '{0}' was added meanwhile — the name must be unique", name))
            if _host_taken(nodes, cfg["host"]):
                return fail("register", tx("نودی با آی‌پیِ «{0}» در این فاصله اضافه شد",
                                           "a node with IP '{0}' was added meanwhile", cfg["host"]))
            with store_tx() as t:
                t.put(_NODES, node)
        with _install_lock:
            _install_jobs[jid]["node_id"] = node["id"]
        _refresh_cache([node["id"]])
        online = False
        for _ in range(6):
            if node_call(node, "ping", "GET").get("ok"):
                online = True
                break
            time.sleep(2)
        N = get_node(node["id"])
        if online and N:
            _push_staged_on_add(N)
        _install_step(jid, "register", "ok" if online else "warn",
                      tx("نود وصل شد و آنلاین است", "the node is connected and online") if online else
                      tx("ثبت شد ولی هنوز پاسخ نمی‌دهد (پورتِ ایجنت را به سرورِ مرکزی باز کن)",
                         "registered but not answering yet (open the agent port to the central server)"))
        _install_finish(jid, True, tx("«{0}» نصب و وصل شد", "'{0}' is installed and connected", name) if online else
                        tx("«{0}» ثبت شد؛ در انتظارِ آنلاین‌شدن", "'{0}' is registered; waiting for it to come online", name))
    except Exception as e:
        fail(_install_running(jid), tx("خطای غیرمنتظره", "unexpected error"), _why(e))
    finally:
        _release_proxies("install:" + jid)
        kf = cfg.get("keyfile")
        if kf:
            try:
                os.remove(kf)
            except Exception:
                pass


def _install_plan(row, shared):
    _require(row, ["name", "ssh_host"])
    name, host = _node_name(row["name"]), _node_host(row["ssh_host"])
    ssh_port = _int_in(row.get("ssh_port") or shared.get("ssh_port") or 22, 1, 65535,
                       Bad("bad_ssh_port", "پورتِ SSH نامعتبر است", "invalid SSH port"))
    user = str(row.get("ssh_user") or shared.get("ssh_user") or "root").strip()
    if not re.match(r"^[A-Za-z0-9_.-]{1,32}$", user):
        raise Bad("bad_ssh_user", "کاربرِ SSH نامعتبر است", "invalid SSH user")
    agent_port = _int_in(row.get("agent_port") or shared.get("agent_port") or 8099, 1, 65535,
                         Bad("bad_agent_port", "پورتِ ایجنت نامعتبر است", "invalid agent port"))
    password = str(row.get("ssh_pass") or "")
    key = str(row.get("ssh_key") or "").strip()
    if not password and not key:
        password = str(shared.get("ssh_pass") or "")
        key = str(shared.get("ssh_key") or "").strip()
    if not password and not key:
        raise Bad("ssh_auth_missing", "رمزِ SSH یا کلیدِ خصوصی لازم است", "an SSH password or a private key is required")
    return {"name": name, "host": host, "port": ssh_port, "user": user, "agent_port": agent_port,
            "password": password, "key": key}


def _install_start(plan, pon, pid, launch, steps=_INSTALL_STEPS):
    jid = secrets.token_hex(6)
    if pon:
        _hold_proxy(pid, "install:" + jid)
    cfg = {}
    try:
        cfg = {"host": plan["host"], "port": plan["port"], "user": plan["user"], "password": plan["password"],
               "proxy": node_proxy({"proxy_on": pon, "proxy_id": pid})}
        key = plan["key"]
        if key:
            fd, kp = tempfile.mkstemp(prefix="tnlkey_")
            cfg["keyfile"] = kp
            with os.fdopen(fd, "wb") as f:
                f.write((key if key.endswith(chr(10)) else key + chr(10)).encode())
            os.chmod(kp, 0o600)
            cfg["password"] = ""
        now = int(time.time())
        with _install_lock:
            for k in [k for k, v in _install_jobs.items() if v["done"] and v.get("transfer_done", True) and now - v.get("ts", now) > 3600]:
                _install_jobs.pop(k, None)
            if any(not j["done"] and j["host"].lower() == plan["host"].lower() for j in _install_jobs.values()):
                raise Bad("install_running", "آماده‌سازی این سرور از قبل در حال انجام است", "this server is already being prepared")
            _install_jobs[jid] = {"job_id": jid, "steps": [{"key": k, "label": l, "state": "wait", "detail": "", "log": ""}
                                            for k, l in steps],
                                  "done": False, "ok": False, "banner": "", "node_id": None, "ts": now,
                                  "host": plan["host"], "port": plan["port"]}
        launch((jid, cfg, plan["name"], plan["agent_port"], pon, pid))
    except Exception:
        if cfg.get("keyfile"):
            os.unlink(cfg["keyfile"])
        with _install_lock:
            _install_jobs.pop(jid, None)
        _release_proxies("install:" + jid)
        raise
    return jid


def api_node_install(d):
    _gate_ready(True)
    plan = _install_plan(d, {})
    _node_unique(load_nodes(), plan["name"], plan["host"])
    pon, pid = valid_proxy_ref(d)
    jid = _install_start(plan, pon, pid,
                         lambda args: threading.Thread(target=_install_worker, args=args, daemon=True).start())
    _operation_watch("install-" + jid, "nodes", "install", jid, _install_operation(jid, plan["name"], ""))
    return {"ok": True, "job": jid}


def api_node_install_status(d):
    _require(d, ["job"])
    with _install_lock:
        j = _install_jobs.get(str(d["job"]))
        if not j:
            raise _no_job()
        events = j.get("events", ())
        if "after" in d:
            after = _int_in(d["after"], 0, len(events), Bad("transfer_cursor", "موقعیت پیگیری انتقال نامعتبر است", "invalid transfer cursor"))
            return {"results": dict(events[after:]), "after": len(events), "transfer_done": j.get("transfer_done", False)}
        status = {k: _copy(v) for k, v in j.items() if k not in ("destination_identity", "submission", "events")}
        if events:
            status["results"] = dict(events)
        return {**status, "ok": True, "success": j["ok"]}


def _no_batch():
    return Bad("batch_not_found", "این نصبِ گروهی دیگر در پنل نیست", "this bulk install is no longer on the panel")


def _batch_done(b):
    return not b["queue"] and not b["pumps"]


def _job_row(j):
    steps = j["steps"]
    node = {"node_id": j["node_id"]} if j.get("node_id") else {}
    if not j["done"]:
        i = next((i for i, s in enumerate(steps) if s["state"] == "run"), 0)
        return {**node, "state": "run", "at": i + 1, "step": steps[i]["label"]}
    if j["ok"]:
        s = steps[-1]
        return {**node, "state": "warn" if s["state"] == "warn" else "ok", "at": len(steps), "step": s["label"],
                "detail": s["detail"]}
    i = next((i for i, s in enumerate(steps) if s["state"] == "err"), 0)
    s = steps[i]
    return {**node, "state": "err", "at": i + 1, "step": s["label"], "detail": s["detail"], "log": s["log"],
            "hostkey": bool(j.get("hostkey"))}


def _batch_row(r):
    base = {"name": r["name"], "host": r["host"], "port": r["port"], "user": r["user"], "of": len(_INSTALL_STEPS),
            "state": "wait", "at": 0, "step": "", "detail": "", "log": "", "job": r["job"] or ""}
    if r["stop"]:
        return {**base, "state": "stop"}
    if r["error"] is not None:
        return {**base, "state": "err", "at": 1, "step": _INSTALL_STEPS[0][1], "detail": r["error"]}
    view = r["final"] or (_job_row(_install_jobs[r["job"]]) if r["job"] in _install_jobs else None)
    return {**base, **view} if view else base


def _batch_run(b, i, args):
    with _install_lock:
        b["rows"][i]["job"] = args[0]
    _install_worker_inner(*args)
    with _install_lock:
        j = _install_jobs.get(args[0])
        b["rows"][i]["final"] = _job_row(j) if j else None


def _batch_pump(b):
    while True:
        with _install_lock:
            if b["stopped"] or not b["queue"]:
                b["pumps"] -= 1
                last = not b["pumps"]
                if last:
                    b["plans"] = []
                break
            i = b["queue"].pop(0)
            plan, b["plans"][i] = b["plans"][i], None
        try:
            with _operations.slot("batch-" + b["id"], [_install_resource(plan["host"])]):
                with _install_lock:
                    if b["stopped"]:
                        b["rows"][i]["stop"] = True
                        continue
                _install_start(plan, b["pon"], b["pid"], lambda args, i=i: _batch_run(b, i, args))
        except Exception as e:
            with _install_lock:
                b["rows"][i]["error"] = _why(e)
    if last:
        _release_proxies("batch:" + b["id"])


def api_node_install_batch(d):
    _gate_ready(True)
    rows = d.get("rows")
    if not isinstance(rows, list) or not rows:
        raise Bad("rows_missing", "فهرستِ سرورها خالی است", "the server list is empty")
    pon, pid = valid_proxy_ref(d)
    nodes = load_nodes()
    plans, names, hosts = [], set(), set()
    for i, row in enumerate(rows, 1):
        try:
            if not isinstance(row, dict):
                raise Bad("bad_row", "هر ردیف باید یک شیء باشد", "each row must be an object")
            plan = _install_plan(row, d)
            _node_unique(nodes, plan["name"], plan["host"])
            for seen, key in ((names, plan["name"].lower()), (hosts, plan["host"].lower())):
                if key in seen:
                    raise Bad("batch_duplicate", "«{0}» در فهرست دو بار آمده", "'{0}' appears twice in the list", key)
                seen.add(key)
        except Bad as e:
            raise Bad(e.code, "ردیفِ {0}: {1}", "row {0}: {1}", i, _why(e)) from None
        plans.append((plan, row))
    now = int(time.time())
    b = {"id": secrets.token_hex(6), "ts": now, "stopped": False, "pon": pon, "pid": pid,
         "queue": list(range(len(plans))), "plans": [p for p, _ in plans],
         "pumps": min(_INSTALL_PARALLEL, len(plans)),
         "rows": [{"name": p["name"], "host": p["host"], "port": str(r.get("ssh_port") or ""),
                   "user": str(r.get("ssh_user") or ""), "job": None, "stop": False, "error": None, "final": None}
                  for p, r in plans]}
    if pon:
        _hold_proxy(pid, "batch:" + b["id"])
    try:
        with _install_lock:
            if any(not _batch_done(v) for v in _install_batches.values()):
                raise Bad("batch_running", "یک نصبِ گروهیِ دیگر در جریان است — صبر کن تمام شود یا متوقفش کن",
                          "another bulk install is running — wait for it to finish or stop it")
            for k in [k for k, v in _install_batches.items() if now - v["ts"] > 3600]:
                _install_batches.pop(k, None)
            _install_batches[b["id"]] = b
    except Exception:
        _release_proxies("batch:" + b["id"])
        raise
    _operation_watch("batch-" + b["id"], "nodes", "installBatch", b["id"], _batch_operation(b))
    for _ in range(b["pumps"]):
        threading.Thread(target=_batch_pump, args=(b,), daemon=True).start()
    with _install_lock:
        return _batch_view(b)


def _batch_view(b):
    return {"ok": True, "batch": b["id"], "done": _batch_done(b), "stopped": b["stopped"],
            "rows": [_batch_row(r) for r in b["rows"]]}


def api_install_batch(d):
    bid = str(d.get("batch") or "")
    with _install_lock:
        if bid:
            b = _install_batches.get(bid)
            if not b:
                raise _no_batch()
        else:
            live = [v for v in _install_batches.values() if not _batch_done(v)]
            if not live:
                return {"ok": True, "batch": ""}
            b = max(live, key=lambda v: v["ts"])
        return _batch_view(b)


def api_install_forget_key(d):
    _require(d, ["job"])
    with _install_lock:
        j = _install_jobs.get(str(d["job"]))
        if not j:
            raise _no_job()
        if not (j["done"] and not j["ok"] and j.get("hostkey")):
            raise Bad("no_hostkey_change", "این نصب به‌خاطرِ عوض‌شدنِ کلیدِ SSH متوقف نشده",
                      "this install did not stop on a changed SSH host key")
        host, port = j["host"], j["port"]
    _forget_host(host, port)
    return {"ok": True}


def api_install_batch_retry(d):
    _gate_ready(True)
    _require(d, ["batch", "row", "entry"])
    entry = d["entry"]
    if not isinstance(entry, dict):
        raise Bad("bad_row", "هر ردیف باید یک شیء باشد", "each row must be an object")
    plan = _install_plan(entry, d)
    _node_unique(load_nodes(), plan["name"], plan["host"])
    with _install_lock:
        b = _install_batches.get(str(d["batch"]))
        if not b:
            raise _no_batch()
        i = _int_in(d["row"], 0, len(b["rows"]) - 1, Bad("bad_row_index", "ردیفی با این شماره نیست", "there is no row with this number"))
        r = b["rows"][i]
        if (r["name"], r["host"]) != (plan["name"], plan["host"]):
            raise Bad("batch_row_mismatch", "این ردیف سرورِ دیگری است", "this row is a different server")
        if _batch_row(r)["state"] != "err":
            raise Bad("row_not_failed", "فقط ردیفِ ناموفق دوباره نصب می‌شود", "only a failed row can be installed again")
        if any(k != b["id"] and not _batch_done(v) for k, v in _install_batches.items()):
            raise Bad("batch_running", "یک نصبِ گروهیِ دیگر در جریان است — صبر کن تمام شود یا متوقفش کن",
                      "another bulk install is running — wait for it to finish or stop it")
        r["job"], r["final"], r["error"], r["stop"] = None, None, None, False
        if len(b["plans"]) < len(b["rows"]):
            b["plans"] = [None] * len(b["rows"])
        b["plans"][i] = plan
        b["queue"].append(i)
        b["stopped"] = False
        b["ts"] = int(time.time())
        spawn = not b["pumps"]
        if spawn:
            b["pumps"] = 1
        view = _batch_view(b)
    _operation_watch("batch-" + b["id"], "nodes", "installBatch", b["id"], _batch_operation(b))
    if spawn:
        threading.Thread(target=_batch_pump, args=(b,), daemon=True).start()
    return view


def api_install_batch_stop(d):
    _require(d, ["batch"])
    with _install_lock:
        b = _install_batches.get(d["batch"])
        if not b:
            raise _no_batch()
        b["stopped"] = True
        for i in b["queue"]:
            b["rows"][i]["stop"] = True
            b["plans"][i] = None
        b["queue"] = []
    return {"ok": True}


def api_node_edit(d):
    _require(d, ["id", "name", "host", "port"])
    name, host, port = _node_name(d["name"]), _node_host(d["host"]), _node_port(d["port"])
    token = _node_token(d.get("token"))
    with _reg_lock:
        pon, pid = valid_proxy_ref(d)
        nodes = load_nodes()
        n = next((x for x in nodes if x["id"] == d["id"]), None)
        if not n:
            raise _no_node()
        if _name_taken(nodes, name, exclude_id=d["id"]):
            raise Bad("node_name_taken", "نودِ دیگری با نامِ «{0}» وجود دارد — نام باید یکتا باشد",
                      "another node is named '{0}' — the name must be unique", name)
        if _host_taken(nodes, host, exclude_id=d["id"]):
            raise Bad("node_host_taken", "نودِ دیگری با آی‌پیِ «{0}» وجود دارد", "another node has IP '{0}'", host)
        n2 = _thaw(n)
        n2["name"], n2["host"], n2["port"] = name, host, port
        n2["proxy_on"], n2["proxy_id"] = pon, pid
        if token:
            n2["token"] = token
        with store_tx() as t:
            t.put(_NODES, n2)
            for L in load_links():
                ends = [k for k in ("a", "b") if L.get(k + "_node") == d["id"] and L.get(k + "_name") != name]
                if ends:
                    L2 = _thaw(L)
                    for k in ends:
                        L2[k + "_name"] = name
                    t.put(_LINKS, L2)
        _addr_bump(d["id"])
    if moved_addr(d["id"]) in ("%s:%d" % (host, port), "%s:0" % host):
        _moved_clear(d["id"])
    _refresh_bg([d["id"]])
    return {"ok": True, "checking": True}


def api_node_toggle(d):
    _require(d, ["id"])
    want = bool(d.get("disabled"))

    def flip(x):
        if want:
            x["disabled"] = True
        else:
            x.pop("disabled", None)
    with _reg_lock:
        if store_edit(_NODES, d["id"], flip) is None:
            raise _no_node()
    return {"ok": True, "disabled": want}


def _node_busy(nid):
    with _node_locks_guard:
        lk = _node_locks.get(str(nid))
    return bool(lk and lk.locked())


def api_node_del(d):
    _require(d, ["id"])
    if _node_busy(d["id"]):
        raise Bad("node_busy", "روی این نود همین الان تونلی ساخته یا عوض می‌شود — بگذار تمام شود، بعد نود را پاک کن",
                  "a tunnel of this node is being built or changed right now — let it finish, then delete the node")
    with _PairLock(d["id"]):
        try:
            return _node_del_impl(d)
        finally:
            _edge_dying.discard(d["id"])


def _node_del_impl(d):
    nid = d["id"]
    force = bool(d.get("force"))
    skip = bool(d.get("cdn_skip"))
    n = get_node(nid)
    if not n:
        raise _no_node()
    with _reg_lock:
        _edge_unused(n)
        _edge_dying.add(nid)
        links = load_links()
        mine = [L for L in links if L.get("a_node") == nid or L.get("b_node") == nid]
        mine_ids = {L["id"] for L in mine}
        edges = {x for L in mine for x in _edge_ids(L)} - {nid}
    with _CdnLinkLock(*mine_ids):
        states = {lid: (get_link(lid) or {}).get("cdn") or {} for lid in sorted(mine_ids)}
        left = [s["applied"] for c in states.values() for s in _cdn_states(c) if skip and s.get("applied")]
        jobs = [] if skip else [j for lid, c in states.items() for j in _cdn_teardown(lid, c, False)]
        jr = _CdnJournal()
        with _cdn_strip_hold(jobs, jr):
            if jobs:
                prov, why = _cdn_strip_all(jobs, jr)
                if why:
                    return {"ok": False, "offer": "cdn_skip", "code": "cdn_remove_failed",
                            "error": tx("پاک‌کردن از {0} انجام نشد: {1} — نود و تونل‌هایش دست نخوردند",
                                      "removing from {0} did not finish: {1} — the node and its tunnels were left as they are",
                                      CDN_NAMES[prov], why)}
            for a in left:
                _cdn_untouched(jr, a)
            stripped = {lid for lid, _st, _d in jobs}
            hosts = {}
            for lid, c in states.items():
                for s in _cdn_states(c):
                    hosts.update(_cdn_host_gone(s["host"], lid, lid in stripped))
            node_ok = _node_del_wipe(nid, n, force, mine, mine_ids, hosts)
    with _tomb_lock:
        _tomb[nid] = time.time() + 20
    for a in left:
        _cdn_left_by_operator(a)
    try:
        _forget_host(n["host"], n.get("ssh_port"))
    except Exception as e:
        log_warn("known_hosts", _why(e))
    with _pc_lock:
        _pc.pop(nid, None)
    _stats_drop(nid)
    for L in mine:
        _tf_forget(L["b_node"] if L["a_node"] == nid else L["a_node"], [L["name"]])
    tail = _edge_sync(*edges)
    return {"ok": True, "node_wiped": node_ok, **({"cdn": jr.items} if jr.items else {}),
            **({"msg": tx_join("", [tx("نود پاک شد", "the node was deleted"), tail])} if tail else {})}


def _node_del_wipe(nid, n, force, mine, mine_ids, hosts):
    if force and _known_offline(n):
        node_ok = False
    else:
        r = node_call(n, "wipe", "POST", {}, timeout=NODE_OP_TIMEOUT)
        node_ok = bool(r.get("ok"))
        if not node_ok:
            raise Bad("node_wipe_failed",
                      "پاک‌سازیِ سمتِ نود ناتمام ماند: {0} — اگر نود قطع است چند لحظه صبر کن تا وضعیتش قرمز شود بعد «پاک‌سازیِ اجباری» بزن.",
                      "the cleanup on the node did not finish: {0} — if the node is down, wait until it shows red, then use force",
                      r.get("error") or tx("خطا", "error"))
    _park_failed, _dropped = [], []

    def _del_peer_half(L):
        peer_id = L["b_node"] if L["a_node"] == nid else L["a_node"]
        pn = get_node(peer_id)
        if not pn:
            return
        rr = node_call(pn, "delete", "POST", {"name": L["name"]}, timeout=8)
        if rr.get("ok"):
            _dropped.append(L["name"])
        elif not _pending_add(peer_id, L["name"]):
            _park_failed.append(tx("«{0}» روی نودِ «{1}»", "'{0}' on node '{1}'", L["name"], pn["name"]))
    parallel_map(_del_peer_half, mine, workers=32)
    if _park_failed:
        raise Bad("pending_write_failed",
                  "نودِ «{0}» {1} و نیمهٔ {2} تونل از نودِ روبه‌رو برداشته شد، "
                  "ولی صفِ حذفِ معلق برای {3} نوشته نشد — برای همین رکوردِ نود و تونل‌ها دست‌نخورده ماند "
                  "تا تونلِ یتیم نماند. جای دیسکِ پنل را باز کن و دوباره بزن.",
                  "node '{0}' {1} and half of {2} tunnels were removed from the peer node, but the pending-delete "
                  "queue for {3} was not written — so the node and tunnel records were left as they are, to leave "
                  "no orphan tunnel. Free disk space on the panel and try again.",
                  n["name"], tx("پاک شد", "was wiped") if node_ok else tx("پاک نشد (قطع بود)", "was not wiped (it was down)"),
                  len(_dropped), _park_failed)
    with _reg_lock, _pending_lock, _moved_lock, store_tx() as t:
        for lid in mine_ids:
            t.drop(_LINKS, lid)
        t.drop(_NODES, nid)
        for host, val in hosts.items():
            t.cdn_host(host, val)
        t.pending(nid, ())
        t.moved(nid, None)
        t.raw(lambda p: _stats_forget(p, nid))
    return node_ok


def api_node_test(d):
    _require(d, ["id"])
    n = get_node(d["id"])
    if not n:
        raise _no_node()
    t0 = time.perf_counter()
    p = node_call(n, "ping", "GET")
    if not p.get("ok"):
        return {**_node_soft(p, "unreachable"), "info": p}
    return {"ok": True, "info": {**p, "rtt_ms": int((time.perf_counter() - t0) * 1000)}}


def api_node_adopt_ip(d):
    _require(d, ["id"])
    n = get_node(str(d["id"]))
    if not n:
        raise _no_node()
    new, newp = moved_to(n["id"]), moved_port(n["id"]) or int(n.get("port") or 0)
    if not new:
        raise Bad("no_new_address", "آدرسِ تازه‌ای برای این نود ثبت نشده", "no new address is recorded for this node")
    probe = dict(n)
    probe["host"], probe["port"] = new, newp
    if not node_call(probe, "ping", "GET", timeout=8).get("ok"):
        pxp = get_proxy(str(n.get("proxy_id") or "")) if n.get("proxy_on") else None
        px = _px_get(pxp) if pxp else {}
        if px and not px.get("ok"):
            raise Bad("node_proxy_down", "پروکسیِ این نود قطع است، پس هیچ آدرسی از آن رد نمی‌شود — اول پروکسی را درست کن",
                      "this node's proxy is down, so no address gets through it — fix the proxy first")
        raise Bad("new_address_silent", "نشانیِ {0}:{1} همین حالا جواب نمی‌دهد — چیزی عوض نشد",
                  "address {0}:{1} does not answer right now — nothing changed", new, newp)
    with _reg_lock:
        nodes = load_nodes()
        t = next((x for x in nodes if x["id"] == n["id"]), None)
        if not t:
            raise _no_node()
        if _host_taken(nodes, new, exclude_id=n["id"]):
            raise Bad("node_host_taken", "نودِ دیگری از قبل روی «{0}» ثبت است — دو نود با یک نشانی "
                      "بعداً قابلِ ویرایش نیستند؛ اول آن یکی را درست کن",
                      "another node is already registered on '{0}' — two nodes with one address cannot be "
                      "edited later; fix that one first", new)
        store_edit(_NODES, n["id"], lambda x: x.update(host=new, port=newp))
        _addr_bump(n["id"])
    _moved_clear(n["id"])
    _refresh_cache([n["id"]])
    return {"ok": True, "host": new, "port": newp}


def api_node_kernel_tune(d):
    _require(d, ["id"])
    n = get_node(d["id"])
    if not n:
        raise _no_node()
    action = str(d.get("action") or "status")
    if action not in ("apply", "revert", "status"):
        raise Bad("bad_action", "عملیاتِ نامعتبر", "invalid action")
    p = node_call(n, "kernel-tune", "POST", {"action": action}, timeout=15)
    if not p.get("ok"):
        return _node_soft(p, "unreachable")
    ov = p.get("overridden")
    changed = [{k: str(x.get(k) or "") for k in ("key", "want", "now")}
               for x in (ov if isinstance(ov, list) else []) if isinstance(x, dict) and x.get("key")]
    return {"ok": True, "active": bool(p.get("active")), "cc": str(p.get("cc") or ""),
            "qdisc": str(p.get("qdisc") or ""), "bbr_available": bool(p.get("bbr_available")),
            "overridden": changed}


def api_node_stats(d):
    _require(d, ["id"])
    if not get_node(d["id"]):
        raise _no_node()
    p = _cached_ping(d["id"])
    if not p.get("ok"):
        return {"online": False, "error": p.get("error", "unreachable")}
    return {"online": True, "stats": p.get("stats") or {},
            "tunnels": p.get("tunnels"), "portfw": p.get("portfw"), "hostname": p.get("hostname")}


def api_node_traffic(d):
    _require(d, ["id"])
    n = get_node(d["id"])
    if not n:
        raise _no_node()
    online = bool(_cached_ping(n["id"]).get("ok"))
    ifs = _tf_read(n["id"])
    node = ifs.get("_node", {})
    tunnels = []
    for L in load_links():
        if n["id"] in (L.get("a_node"), L.get("b_node")):
            t = ifs.get(L.get("name"))
            if t:
                tunnels.append({"name": L.get("name"), **_tf_fields(t)})
    portfw = []
    lst = _cached_list(n["id"])
    for c in (lst.get("configs") or []):
        if c.get("type") != "portfw":
            continue
        t = ifs.get("pf:" + str(c.get("name") or ""))
        if t:
            portfw.append({"name": c.get("name"), **_tf_fields(t)})
    return {"online": online,
            "node": {"rx_bps": node.get("rx_bps", 0.0), "tx_bps": node.get("tx_bps", 0.0),
                     "rx_total": node.get("crx", 0), "tx_total": node.get("ctx", 0)},
            "tunnels": tunnels, "portfw": portfw}


def api_traffic_history(d):
    rng = str(d.get("range") or "")
    if rng not in BW_RANGES:
        raise Bad("bad_range", "بازهٔ نمودار باید یکی از {0} باشد — {1} پذیرفته نیست",
                  "the chart range must be one of {0} — {1} is not accepted",
                  tx_join("، ", list(BW_RANGES), ", "), rng)
    if d.get("id"):
        n = get_node(d["id"])
        if not n:
            raise _no_node()
        nids = [n["id"]]
    else:
        nids = [n["id"] for n in load_nodes()]
    return _bw_series(nids, rng, time.time())


def _store_agent_src(src, msgs, extra_meta=None, want_ver=None):
    raw = src.encode()
    if len(raw) > 262144:
        raise Bad("agent_too_big", msgs["too_big"])
    try:
        compile(src, "tnl-node.py", "exec")
    except SyntaxError as e:
        raise Bad("agent_bad_python", tx("{0}{1}", "{0}{1}", msgs["bad_py"], str(e)))
    if '"agent": "tnl-node"' not in src:
        raise Bad("not_an_agent", msgs["not_agent"])
    m = _AGENT_VER_RE.search(src)
    if not m or (want_ver and m.group(1) != want_ver):
        raise Bad("agent_version_missing", msgs["no_ver"])
    ver, sha = m.group(1), hashlib.sha256(raw).hexdigest()
    meta = {"version": ver, "sha256": sha, "size": len(raw), "uploaded_ts": int(time.time())}
    if extra_meta:
        meta.update(extra_meta)
    with _agent_lock:
        save_bytes(AGENT_FILE, raw)
        save_json(AGENT_META, meta)
    return {"ok": True, "version": ver, "sha256": sha[:12]}


def api_agent_upload(d):
    _require(d, ["code"])
    src = d["code"]
    if not isinstance(src, str) or not src.strip():
        raise Bad("empty_code", "کد خالی است", "the code is empty")
    return _store_agent_src(src, {
        "too_big": tx("فایل بیش از حد بزرگ است", "the file is too large"),
        "bad_py": tx("کد پایتون نامعتبر: ", "invalid Python code: "),
        "not_agent": tx("این فایل ایجنتِ نود نیست", "this file is not the node agent"),
        "no_ver": tx("خطِ AGENT_VERSION (dev یا vX.Y.Z) در این فایل نیست", "the file has no AGENT_VERSION line (dev or vX.Y.Z)"),
    })


def api_agent_fetch_git(d):
    tag = ""
    try:
        tag = str(json.loads(_gh_get(_NODE_REL_LATEST, 30, {"Accept": "application/vnd.github+json"}))
                  .get("tag_name") or "")
        url = _agent_release_url(tag)
        want = _sha_file(url + ".sha256")
        raw = _gh_get(url, 30)
    except Exception as e:
        if isinstance(e, urllib.error.HTTPError) and e.code == 404:
            if tag:
                raise Bad("agent_release_missing", "ریلیزِ {0} فایلِ ایجنت را ندارد", "release {0} has no agent file", tag)
            raise Bad("agent_release_missing", "ایجنت هنوز هیچ ریلیزی روی گیت‌هاب ندارد", "the agent has no release on GitHub yet")
        raise Bad("github_failed", "دریافت از گیت‌هاب ناموفق: {0}", "download from GitHub failed: {0}", _gh_why(e))
    if hashlib.sha256(raw).hexdigest() != want:
        raise Bad("checksum_mismatch", "فایلِ ریلیزِ {0} با چک‌سامِ خودش نمی‌خواند",
                  "the release file of {0} does not match its checksum", tag)
    try:
        src = raw.decode()
    except UnicodeDecodeError:
        raise Bad("agent_not_utf8", "فایلِ ریلیزِ {0} متنِ UTF-8 نیست", "the release file of {0} is not UTF-8 text", tag)
    return _store_agent_src(src, {
        "too_big": tx("فایلِ دریافتی بیش از حد بزرگ است", "the downloaded file is too large"),
        "bad_py": tx("کدِ دریافتی نامعتبر: ", "the downloaded code is invalid: "),
        "not_agent": tx("فایلِ دریافتی ایجنتِ نود نیست", "the downloaded file is not the node agent"),
        "no_ver": tx("نسخهٔ داخلِ فایلِ ریلیز با تگِ {0} یکی نیست", "the version inside the release file differs from tag {0}", tag),
    }, {"source": "git"}, want_ver=tag)


def api_agent_info(d):
    try:
        with open(AGENT_META) as f:
            meta = json.load(f)
    except Exception:
        meta = {"none": True}
    return {**meta, "delivery": _delivery_mode("agent")}


def _staged_agent():
    with _agent_lock:
        with open(AGENT_FILE, "rb") as f:
            raw = f.read()
        meta = read_json(AGENT_META)
    return raw, meta


def _delivery_mode(kind):
    return get_settings()[kind + "_delivery"]


_route_src_cache = {}
ROUTE_SRC_TTL = 60


def _route_src(host):
    now = time.time()
    hit = _route_src_cache.get(host)
    if hit and now - hit[0] < ROUTE_SRC_TTL:
        return hit[1]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 9))
        ip = s.getsockname()[0]
    except OSError:
        ip = ""
    finally:
        s.close()
    _route_src_cache[host] = (now, ip)
    return ip


def _panel_host_for(node):
    return central_host() if node_proxy(node) else _route_src(str(node.get("host") or ""))


def _panel_origin_for(node):
    if not _CENTRAL_PORT:
        return ""
    ip = _panel_host_for(node)
    return f"{'https' if _CENTRAL_TLS else 'http'}://{ip}:{_CENTRAL_PORT}" if is_ipv4(ip) else ""


DL_TICKET_TTL = 3600


def _range_start(hdr, size):
    h = str(hdr or "").strip().lower()
    if not h:
        return 0
    m = re.fullmatch(r"bytes=(\d+)-(\d*)", h)
    if not m:
        return None
    start = int(m.group(1))
    if start >= size:
        return None
    if m.group(2) and int(m.group(2)) < start:
        return None
    return start


def _dl_ticket_msg(q):
    return "&".join("%s=%s" % (k, q[k]) for k in sorted(q) if k != "sig")


def _panel_dl_url(node, kind, arch=""):
    origin = _panel_origin_for(node)
    if not origin:
        return ""
    tok = str(node.get("token") or "")
    q = {"fp": hashlib.sha256(tok.encode()).hexdigest(), "k": kind,
         "exp": str(int(time.time()) + DL_TICKET_TTL)}
    if arch:
        q["arch"] = arch
    q["sig"] = base64.urlsafe_b64encode(
        hmac.new(tok.encode(), _dl_ticket_msg(q).encode(), hashlib.sha256).digest()).decode()
    return origin + "/api/dl?" + urllib.parse.urlencode(q)


def _dl_ticket_node(q):
    fp, sig = str(q.get("fp") or ""), str(q.get("sig") or "")
    if len(fp) != 64 or not sig:
        return None
    try:
        if int(q.get("exp") or 0) < time.time():
            return None
        got = base64.urlsafe_b64decode(sig)
    except Exception:
        return None
    msg = _dl_ticket_msg(q).encode()
    for n in load_nodes():
        tok = str(n.get("token") or "")
        if not tok or not secret_eq(hashlib.sha256(tok.encode()).hexdigest(), fp):
            continue
        return n if hmac.compare_digest(hmac.new(tok.encode(), msg, hashlib.sha256).digest(), got) else None
    return None


_NO_ORIGIN = tx("پنل هنوز آدرسِ خودش را نمی‌داند، پس نمی‌تواند نشانیِ دانلود بدهد — "
                "«ارسال» را روی «پنل آپلود کند» یا «نود از گیت‌هاب» بگذار",
                "the panel does not know its own address yet, so it cannot hand out a download link — "
                "set the delivery mode to push or GitHub")


def _agent_meta_or_empty():
    try:
        return _staged_agent()[1]
    except Exception:
        return {}


def _agent_delivery_check(meta, mode):
    if mode == "github" and meta.get("source") != "git":
        raise Bad("agent_not_on_github", "این ایجنت از فایل بارگذاری شده و روی گیت‌هاب نیست — یا «دریافت از گیت‌هاب» را بزن، "
                  "یا «ارسال» را در ردیفِ ایجنت عوض کن",
                  "this agent was uploaded from a file and is not on GitHub — fetch it from GitHub or change the agent delivery mode")


def _agent_update_body(node, raw, meta, grant):
    mode = _delivery_mode("agent")
    _agent_delivery_check(meta, mode)
    if mode == "push":
        return {"code": raw.decode(), **grant}
    if mode == "github":
        return {"url": _agent_release_url(meta["version"]), **grant}
    url = _panel_dl_url(node, "ag")
    if not url:
        raise Bad("no_panel_origin", _NO_ORIGIN)
    return {"url": url, **grant}


def _core_delivery_check(mode, custom):
    if mode == "github" and custom:
        raise Bad("core_not_on_github", "این باینری روی پنل بارگذاری شده و روی گیت‌هاب نیست — "
                  "«ارسال» را در ردیفِ هسته روی «پنل آپلود کند» یا «نود از پنل» بگذار",
                  "this binary was uploaded to the panel and is not on GitHub — set the core delivery mode to push or panel")


def _core_install_body(node, b64, ver, grant, arch, custom=False):
    mode = _delivery_mode("core")
    _core_delivery_check(mode, custom)
    if mode == "github":
        return {"url": _release_asset_url(ver, arch), **grant}
    if mode == "push":
        return {"data": b64, **grant}
    url = _panel_dl_url(node, "cb" if custom else "co", "" if custom else arch)
    if not url:
        raise Bad("no_panel_origin", _NO_ORIGIN)
    return {"url": url, **grant}


def _elf_arch(raw):
    return {0x3E: "amd64", 0xB7: "arm64"}.get(int.from_bytes(raw[18:20], "little"), "") if raw[:4] == b"\x7fELF" else ""


def _agent_ready():
    mode = _delivery_mode("agent")
    try:
        meta = _staged_agent()[1]
    except Exception:
        return mode == "github"
    try:
        _agent_delivery_check(meta, mode)
    except Bad:
        return False
    return True


def _readiness():
    agent = _agent_ready()
    info = _staged_info()
    gh = _delivery_mode("core") == "github"
    if gh:
        missing = [a for a in CORE_ARCHES if a not in ((info or {}).get("arches") or [])]
    else:
        ver = (info or {}).get("version") or ""
        missing = [a for a in CORE_ARCHES if not (ver and os.path.isfile(_stage_path(ver, a)))]
    custom = not gh and bool(_core_blob_info())
    core = (bool(info) and not missing) or custom
    return {"agent": agent, "core": core, "core_missing": [] if core else missing,
            "core_version": (info or {}).get("version", "") or ("custom" if custom else ""),
            "ok": agent and core}


def api_readiness(d):
    return _readiness()


def _gate_ready(need_agent):
    r = _readiness()
    miss = []
    if need_agent and not r["agent"]:
        miss.append(tx("ایجنتِ نود", "the node agent"))
    if not r["core"]:
        miss.append(tx("هستهٔ داده برای معماریِ {0}", "the data core for {0}", r["core_missing"]) if r["core_version"]
                    else tx("هستهٔ داده", "the data core"))
    if miss:
        raise Bad("not_ready", "این کار به چیزی نیاز دارد که هنوز روی پنل آماده نیست: {0} — در «تنظیمات» آن را بگیر و دوباره امتحان کن",
                  "this needs something that is not ready on the panel yet: {0} — get it in settings and try again",
                  tx_join(" و ", miss, " and "))


def _dl_artifact(kind, arch):
    if kind == "ag":
        return _staged_agent()[0]
    if kind == "co":
        b = _staged_bytes(arch)
        return b[0] if b else None
    if kind == "cb":
        b = _core_blob_bytes()
        return b[0] if b else None
    return None


def _body_cache(build):
    cache = {}

    def enc(node, _ctx=None):
        body = build(node)
        key = body.get("url") or body["manifest"]
        if key not in cache:
            cache[key] = json.dumps(body).encode()
        return cache[key]

    return enc


_push_lock = threading.Lock()
_push_jobs = {}
_push_batch = set()
_push_final = None
PUSH_CAP = 256
PUSH_KEEP = 3600
PUSH_TRACK_MIN = 256 * 1024
_dl_watch = {}
_dl_watch_lock = threading.Lock()


PUSH_BUSY_STATES = ("wait", "run")


def _busy_nodes(kind):
    return {nid for v in _push_jobs.values() if not v["done"] and v["kind"] == kind
            for nid, s in v["nodes"].items() if s["state"] in PUSH_BUSY_STATES}


def _push_job_new(kind, nodes):
    jid = secrets.token_hex(6)
    now = int(time.time())
    with _push_lock:
        for k in [k for k, v in _push_jobs.items()
                  if v["done"] and now - v.get("ts", now) > PUSH_KEEP]:
            _push_jobs.pop(k, None)
            _push_batch.discard(k)
        busy = _busy_nodes(kind)
        nodes = [x for x in nodes if x["id"] not in busy]
        if not nodes:
            raise Bad("update_running", "همین به‌روزرسانی روی این نود در جریان است — تا تمام‌شدنش صبر کن",
                      "this update is already running on this node — wait until it finishes")
        global _push_final
        if not _push_live():
            _push_batch.clear()
            _push_final = None
        _push_batch.add(jid)
        _push_jobs[jid] = {"claimed": set(), "kind": kind, "order": [n["id"] for n in nodes], "done": False, "ts": now,
                           "cancel": False, "paused": False,
                           "nodes": {n["id"]: {"name": n["name"], "state": "wait", "pct": 0,
                                               "step": "", "si": 0, "sn": 0, "remote": False,
                                               "err": "", "detail": ""} for n in nodes}}
    return jid


def _push_start(kind, nodes, plan):
    jid = _push_job_new(kind, nodes)
    _operation_watch("push-" + jid, "nodes", "updateAgent" if kind == "agent" else "updateCore", jid, _push_operation(jid))
    threading.Thread(target=_push_worker, args=(jid, nodes, plan), daemon=True).start()
    return jid


PUSH_ALL = "*"


def _push_live():
    return [jid for jid, j in sorted(_push_jobs.items(), key=lambda kv: kv[1].get("ts", 0))
            if not j["done"]]


def _push_merge_locked(jids):
    order, nodes, kinds = [], {}, set()
    cancel = paused = True
    for jid in jids:
        j = _push_jobs[jid]
        kinds.add(j["kind"])
        cancel = cancel and bool(j.get("cancel"))
        paused = paused and bool(j.get("paused"))
        for nid in j["order"]:
            row = dict(j["nodes"][nid])
            cur = nodes.get(nid)
            if cur is None:
                order.append(nid)
                nodes[nid] = row
            elif cur["state"] not in PUSH_BUSY_STATES and row["state"] in PUSH_BUSY_STATES:
                nodes[nid] = row
    return {"ok": True, "job": PUSH_ALL, "kind": kinds.pop() if len(kinds) == 1 else "mixed",
            "done": all(_push_jobs[jid]["done"] for jid in jids),
            "cancel": cancel, "paused": paused, "order": order, "nodes": nodes}


def _push_seal_locked():
    global _push_final
    _push_final = _push_merge_locked(sorted(_push_batch, key=lambda k: _push_jobs[k].get("ts", 0)))


def _push_merged():
    with _push_lock:
        live = _push_live()
        if not live:
            return dict(_push_final) if _push_final else None
        jids = [k for k in _push_batch if k in _push_jobs] or live
        return _push_merge_locked(sorted(jids, key=lambda k: _push_jobs[k].get("ts", 0)))


def _push_set(jid, nid, **kw):
    with _push_lock:
        j = _push_jobs.get(jid)
        if j and nid in j["nodes"]:
            j["nodes"][nid].update(kw)


def _skip_waiting(j):
    for nid in j["order"]:
        if j["nodes"][nid]["state"] == "wait":
            j["nodes"][nid].update(state="skip", pct=0)


def _push_cancelled(jid):
    with _push_lock:
        j = _push_jobs.get(jid)
        return bool(j and j.get("cancel"))


class _BuildCtx:
    def __init__(self, jid, nid, at, i):
        self.jid, self.nid, self._at, self._i = jid, nid, at, i

    def step(self, name):
        _push_set(self.jid, self.nid, step=name)

    def progress(self, sent, total):
        _push_set(self.jid, self.nid,
                  pct=self._at(self._i, (sent / total) * 0.95 if total and sent < total else 0.96))

    def cancelled(self):
        return _push_cancelled(self.jid)


def _push_one(jid, nid, plan):
    n = len(plan)

    def at(i, frac):
        return int(max(0.0, min(1.0, (i + frac) / n)) * 100)

    try:
        keyed = False
        for i, (code, endpoint, build, timeout, gate) in enumerate(plan):
            if _push_cancelled(jid):
                _push_set(jid, nid, state="skip", step=code)
                return
            fresh = get_node(nid)
            if not fresh:
                _push_set(jid, nid, state="err", err="node_gone")
                return
            if i and _push_paused(jid):
                _push_set(jid, nid, state="run", step="paused", si=i + 1, sn=n, pct=at(i, 0), remote=False)
                while _push_paused(jid):
                    if _push_cancelled(jid):
                        _push_set(jid, nid, state="skip", step=code)
                        return
                    time.sleep(0.2)
            _push_set(jid, nid, state="run", step=code, si=i + 1, sn=n, pct=at(i, 0), remote=False)
            if not keyed:
                k = _ensure_update_key(fresh)
                if not k.get("ok"):
                    _push_set(jid, nid, state="err", step=code, err=k["code"], detail=k["error"], pct=0)
                    return
                keyed = True
            try:
                body = build(fresh, _BuildCtx(jid, nid, at, i))
            except _Cancelled:
                _push_set(jid, nid, state="skip", step=code, pct=0)
                return
            except ValueError as e:
                _push_set(jid, nid, state="err", err=e.code if isinstance(e, Bad) else "unbuildable", detail=_why(e))
                return
            _push_set(jid, nid, step=code, pct=at(i, 0))

            def moved(sent, total, _nid=nid, _i=i):
                if sent >= total:
                    _push_set(jid, _nid, pct=at(_i, 0.95), remote=True)
                else:
                    _push_set(jid, _nid, pct=at(_i, (sent / total) * 0.95), remote=False)

            def prog(sent, total, _nid=nid):
                if total >= PUSH_TRACK_MIN:
                    moved(sent, total)
                elif sent >= total:
                    _push_set(jid, _nid, remote=True)

            with _dl_watch_lock:
                _dl_watch[nid] = moved
            try:
                r = node_push(fresh, endpoint, body, on_progress=prog, timeout=timeout,
                              should_abort=lambda: _push_cancelled(jid))
            finally:
                with _dl_watch_lock:
                    if _dl_watch.get(nid) is moved:
                        del _dl_watch[nid]
            if r.get("cancelled"):
                _push_set(jid, nid, state="skip", step=code,
                          detail=tx("درخواست کامل به نود رسیده بود — ممکن است همین مرحله را انجام داده باشد",
                                    "the whole request had reached the node — it may have done this step")
                                 if r.get("delivered") else "")
                return
            if not r.get("ok"):
                _push_set(jid, nid, state="err", step=code,
                          err=str(r.get("code") or ("offline" if r.get("offline") else "failed")),
                          detail=r.get("error") or "")
                return
            if gate and gate(r):
                _push_set(jid, nid, state="same", step=code, pct=100)
                return
            _push_set(jid, nid, pct=at(i + 1, 0), remote=False, restarted=r.get("restarted"),
                      failed=len(r.get("failed") or []))
        _push_set(jid, nid, state="ok", pct=100, remote=False)
    except Exception as e:
        _push_set(jid, nid, state="err", err="panel", detail=tx_cut(_why(e), 120))


def _push_paused(jid):
    with _push_lock:
        j = _push_jobs.get(jid)
        return bool(j and j.get("paused") and not j.get("cancel"))


def _push_next(jid):
    with _push_lock:
        j = _push_jobs.get(jid)
        if not j:
            return None
        if j.get("cancel"):
            return None
        if j.get("paused"):
            return "wait" if any(v["state"] == "wait" for v in j["nodes"].values()) else None
        for nid in j["order"]:
            if j["nodes"][nid]["state"] == "wait" and nid not in j["claimed"]:
                j["claimed"].add(nid)
                return nid
    return None


def _push_worker(jid, nodes, payload):
    def loop():
        while True:
            nid = _push_next(jid)
            if nid is None:
                return
            if nid != "wait":
                with _operations.slot("push-" + jid, [nid]):
                    with _push_lock:
                        job = _push_jobs[jid]
                        job["claimed"].discard(nid)
                        if job.get("cancel") or job.get("paused"):
                            continue
                        job["nodes"][nid].update(state="run", step=payload[0][0], si=1, sn=len(payload))
                    _push_one(jid, nid, payload)
                continue
            time.sleep(0.3)

    try:
        n = min(PUSH_CAP, max(1, len(nodes)))
        workers = [threading.Thread(target=loop, daemon=True) for _ in range(n)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
    finally:
        with _push_lock:
            j = _push_jobs.get(jid)
            if j:
                j["done"] = True
            if not _push_live() and _push_batch:
                _push_seal_locked()


def api_push_status(d):
    jid = str(d.get("job") or "")
    if not jid or jid == PUSH_ALL:
        return _push_merged() or {"ok": True, "job": "", "idle": True, "done": True}
    with _push_lock:
        j = _push_jobs.get(jid)
        if not j:
            raise _no_job()
        return {"ok": True, "job": jid, "kind": j["kind"], "done": j["done"],
                "cancel": bool(j.get("cancel")), "paused": bool(j.get("paused")), "order": list(j["order"]),
                "nodes": {k: dict(v) for k, v in j["nodes"].items()}}


def api_push_cancel(d):
    jid = str(d.get("job") or "") or PUSH_ALL
    with _push_lock:
        targets = _push_live() if jid == PUSH_ALL else [jid]
        js = [_push_jobs[k] for k in targets if k in _push_jobs]
        if not js:
            raise _no_job()
        live = [j for j in js if not j["done"]]
        if not live:
            return {"ok": True}
        for j in live:
            j["cancel"] = True
            _skip_waiting(j)
    return {"ok": True, "job": jid}


def api_push_pause(d):
    jid = str(d.get("job") or "") or PUSH_ALL
    want = bool(d.get("paused", True))
    with _push_lock:
        targets = _push_live() if jid == PUSH_ALL else [jid]
        js = [_push_jobs[k] for k in targets if k in _push_jobs]
        if not js:
            raise _no_job()
        live = [j for j in js if not j["done"] and not j.get("cancel")]
        if not live:
            return {"ok": True, "done": True}
        for j in live:
            j["paused"] = want
    return {"ok": True, "job": jid, "paused": want}


def _update_targets(d):
    _require(d, ["ids"])
    if not isinstance(d.get("ids"), list):
        raise Bad("bad_ids", "فهرستِ شناسه‌ها نامعتبر است", "the id list is invalid")
    nodes = [n for n in (get_node(i) for i in dict.fromkeys(d["ids"])) if n]
    if not nodes:
        raise Bad("no_nodes", "نودی انتخاب نشده", "no node selected")
    return nodes


def _core_current(ping, sha):
    got = str(ping.get("core_sha") or "")
    return bool(got) and sha.startswith(got)


def _update_start(kind, nodes, plan):
    return {"ok": True, "job": _push_start(kind, nodes, plan)}


def _deliverable_agent(mode):
    have = _agent_meta_or_empty()
    if mode == "github" and (not have or have.get("source") == "git"):
        try:
            api_agent_fetch_git({})
        except Exception:
            if not have:
                raise
    raw, meta = _staged_agent()
    _agent_delivery_check(meta, mode)
    return raw, meta


def api_update_agent(d):
    nodes = _update_targets(d)
    try:
        raw, meta = _deliverable_agent(_delivery_mode("agent"))
    except OSError:
        raise Bad("no_agent", "ابتدا یک ایجنت بارگذاری کنید", "load an agent first")
    grant = _grant("agent", "any", meta["version"], meta["sha256"])
    enc = _body_cache(lambda n: _agent_update_body(n, raw, meta, grant))
    plan = [("check", "ping", lambda _n, _c=None: {}, 15,
             lambda r, _w=meta["sha256"]: str(r.get("sha256") or "") == _w),
            ("deliver", "update", enc, NODE_UPLOAD_TIMEOUT, None)]
    return _update_start("agent", nodes, plan)


def api_update_core(d):
    nodes = _update_targets(d)
    version = str(d.get("version") or "").strip()
    if version == "custom":
        blob = _core_blob_bytes()
        if not blob:
            raise _no_custom_core()
        _core_delivery_check(_delivery_mode("core"), True)
        raw, sha = blob
        arch = _elf_arch(raw)
        b64 = base64.b64encode(raw).decode()
        grant = _grant("core", arch, "custom", sha)
        put = _body_cache(lambda n: _core_install_body(n, b64, "custom", grant, "", custom=True))
        plan = [("check", "ping", lambda n, _c=None: _custom_arch_check(_node_arch_known(n), arch) or {}, 15,
                 lambda r, _s=sha: _core_current(r, _s)),
                ("deliver", "core-put", put, 300, None),
                ("install", "core-apply", lambda _n, _c=None, _g=grant: _g, 300, None)]
        return _update_start("core", nodes, plan)

    gh = _delivery_mode("core") == "github"
    if not version and not _staged_info():
        raise Bad("no_core", "هیچ هسته‌ای روی پنل آماده نیست — اول یک نسخه انتخاب کن",
                  "no core is ready on the panel — pick a version first")

    parts = {}
    staged = {"done": not version or _staged_holds(version, not gh), "err": ""}
    staging = threading.Lock()

    def ensure(ctx=None):
        if staged["done"]:
            return
        mine = staging.acquire(blocking=False)
        if not mine:
            if ctx:
                ctx.step("stagewait")
            staging.acquire()
        try:
            if staged["err"]:
                raise Bad("core_fetch_failed", staged["err"])
            if staged["done"]:
                return
            if ctx and not gh:
                ctx.step("stage")
            try:
                if gh:
                    _stage_core_meta(version)
                else:
                    _stage_core(version, on_progress=(ctx.progress if ctx else None),
                                should_abort=(ctx.cancelled if ctx else None))
            except _Cancelled:
                raise
            except Exception as e:
                staged["err"] = _gh_fetch_failed(version, e)
                raise Bad("core_fetch_failed", staged["err"])
            staged["done"] = True
        finally:
            staging.release()

    def check_body(_n, ctx=None):
        ensure(ctx)
        return {}

    def prep(n):
        arch = _node_arch_known(n)
        if arch not in parts:
            if gh:
                ver, sha = _staged_release(arch)
                b64 = ""
            else:
                b = _staged_bytes(arch)
                if not b:
                    raise Bad("no_core", "هیچ هسته‌ای روی پنل آماده نیست — اول یک نسخه دانلود کن", "no core is ready on the panel — download a version first")
                raw, sha, ver = b
                b64 = base64.b64encode(raw).decode()
            parts[arch] = (b64, ver, _grant("core", arch, ver, sha), arch)
        return parts[arch]

    def put_body(n):
        b64, ver, grant, arch = prep(n)
        return _core_install_body(n, b64, ver, grant, arch)

    put = _body_cache(put_body)

    def apply_body(n, _ctx=None):
        return prep(n)[2]

    def current(r):
        arch = str(r.get("arch") or "")
        if arch not in CORE_ARCHES:
            return False
        if gh:
            ensure()
            ver = str((_staged_info() or {}).get("version") or "")
            return bool(ver) and str(r.get("core_ver") or "") == ver
        want = str(((_staged_info() or {}).get("sha") or {}).get(arch) or "")
        return bool(want) and _core_current(r, want)

    plan = [("check", "ping", check_body, 15, current),
            ("deliver", "core-put", put, 300, None),
            ("install", "core-apply", apply_body, 300, None)]
    return _update_start("core", nodes, plan)


_CORE_RELEASES_API = "https://api.github.com/repos/Angize/TUNNEL-MANAGER-CORE/releases"
_core_versions_cache = {"data": None}
_core_versions_lock = threading.Lock()


def _fetch_core_versions():
    raw = _gh_get(_CORE_RELEASES_API, 30, {"Accept": "application/vnd.github+json"})
    vers = []
    for rel in json.loads(raw.decode()):
        tag = rel.get("tag_name")
        if not tag or rel.get("draft") or not _CORE_TAG_RE.match(tag):
            continue
        vers.append({"id": tag, "label": rel.get("name") or tag, "prerelease": bool(rel.get("prerelease"))})
    return vers


def _refresh_core_versions():
    vers = _fetch_core_versions()
    with _core_versions_lock:
        _core_versions_cache["data"] = vers
    return vers


def api_core_versions(d):
    vers = list(_core_versions_cache["data"] or [])
    out = list(vers)
    if out:
        out[0] = {**out[0], "label": tx("{0} (تازه‌ترین)", "{0} (latest)", out[0].get("label") or out[0]["id"]), "latest": True}
    info = _core_blob_info()
    if info:
        tail = "".join(" · " + str(info[k]) for k in ("arch", "name") if info.get(k))
        out.append({"id": "custom", "label": tx("باینریِ آپلودشده{0}", "uploaded binary{0}", tail),
                    "custom": True, "sha256": info.get("sha256", "")[:12], "size": info.get("size"),
                    "arch": info.get("arch", "")})
    rd = _readiness()
    return {"versions": out, "staged": _staged_info(), "delivery": _delivery_mode("core"),
            "ready": rd["core"], "missing": rd["core_missing"]}


def api_core_delete_blob(d):
    with _core_blob_lock:
        gone = False
        for path in (CORE_BLOB, CORE_BLOB_META):
            try:
                os.remove(path)
                gone = True
            except FileNotFoundError:
                pass
    if not gone:
        raise _no_custom_core()
    return {"ok": True}


def api_core_check(d):
    before = list(_core_versions_cache["data"] or [])
    prev_top = (before[0].get("id") if before else "")
    try:
        vers = _refresh_core_versions()
    except Exception as e:
        return {"ok": False, "code": "github_failed",
                "error": tx("دریافت از گیت‌هاب ناموفق: {0}", "download from GitHub failed: {0}", _gh_why(e))}
    top = (vers[0].get("id") if vers else "")
    return {"ok": True, "count": len(vers), "latest": top, "newer": bool(top and top != prev_top),
            "first_check": not before, "staged": (_staged_info() or {}).get("version", "")}


def _custom_arch_check(have, arch):
    if have != arch:
        raise Bad("core_bad_arch", "باینریِ آپلودشده برای {0} است ولی این نود {1} است — برایش باینریِ {1} آپلود کن یا نسخه‌ای از گیت‌هاب بفرست",
                  "the uploaded binary is for {0} but this node is {1} — upload a {1} binary for it or send a GitHub version", arch, have)


def _core_blob_bytes():
    info = _core_blob_info()
    if not info:
        return None
    with _core_blob_lock:
        with open(CORE_BLOB, "rb") as f:
            return f.read(), info["sha256"]


def _core_blob_info():
    try:
        with open(CORE_BLOB_META) as f:
            m = json.load(f)
        if os.path.isfile(CORE_BLOB):
            return m
    except Exception:
        pass
    return None


CORE_UPLOAD_MB = 15
CORE_UPLOAD_MAX = CORE_UPLOAD_MB * 1024 * 1024


def api_core_upload(d):
    _require(d, ["data"])
    try:
        raw = base64.b64decode(d["data"], validate=True)
    except Exception:
        raise Bad("bad_base64", "فایل base64 نامعتبر است", "the file is not valid base64")
    if len(raw) < 100000:
        raise Bad("core_too_small", "فایل خیلی کوچک است — این باینریِ هسته نیست", "the file is too small — this is not a core binary")
    if len(raw) > CORE_UPLOAD_MAX:
        raise Bad("core_too_big", "فایل بیش از حد بزرگ است — حداکثر {0} مگابایت", "the file is too large — at most {0} MB",
                  CORE_UPLOAD_MB)
    if raw[:4] != b"\x7fELF":
        raise Bad("not_elf", "این یک باینریِ ELF لینوکسی نیست", "this is not a Linux ELF binary")
    arch = _elf_arch(raw)
    if not arch:
        raise Bad("not_core_arch", "این باینری نه amd64 است نه arm64", "this binary is neither amd64 nor arm64")
    sha = hashlib.sha256(raw).hexdigest()
    name = str(d.get("name") or "core.bin")[:80]
    with _core_blob_lock:
        save_bytes(CORE_BLOB, raw)
        save_json(CORE_BLOB_META, {"sha256": sha, "size": len(raw), "name": name, "arch": arch, "uploaded_ts": int(time.time())})
    return {"ok": True, "sha256": sha[:12], "size": len(raw), "name": name, "arch": arch}


_CORE_REL_DL = "https://github.com/Angize/TUNNEL-MANAGER-CORE/releases"
_CORE_TAG_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9._-]{1,40}$")
CORE_ARCHES = ("amd64", "arm64")
CORE_STAGE_DIR = os.path.join(CENTRAL_DIR, "core-stage")
CORE_STAGE_META = os.path.join(CENTRAL_DIR, "core-stage.meta.json")
_core_stage_lock = threading.Lock()


def _resolve_core_version(version):
    version = (version or "latest").strip() or "latest"
    if version != "latest":
        if version == "." or not _CORE_TAG_RE.match(version):
            raise Bad("bad_core_version", "نسخهٔ هسته نامعتبر است — تا 40 کاراکتر، فقط حروف/عدد و «._-» و بدونِ «..»",
                      "invalid core version — up to 40 characters, only letters, digits and ._- and no '..'")
        return version
    vers = _core_versions_cache["data"]
    if not vers:
        try:
            vers = _refresh_core_versions()
        except Exception:
            vers = []
    return vers[0]["id"] if vers else "latest"


class _Cancelled(Exception):
    pass


def _read_body(r, clen, on_progress, should_abort):
    try:
        total = int(clen or 0)
    except (TypeError, ValueError):
        total = 0
    out, got = [], 0
    while True:
        if should_abort and should_abort():
            raise _Cancelled()
        chunk = r.read(262144)
        if not chunk:
            break
        out.append(chunk)
        got += len(chunk)
        if on_progress:
            on_progress(got, total)
    return b"".join(out)


def _dl_proxy():
    st = get_settings()
    if not st.get("dl_proxy_on"):
        return ""
    p = get_proxy(str(st.get("dl_proxy_id") or ""))
    return proxy_url(p) if p else ""


def _proxy_get(proxy, url, timeout, headers, hops=6, on_progress=None, should_abort=None):
    for _ in range(hops):
        u = urllib.parse.urlparse(url)
        if u.scheme != "https":
            raise OSError(tx("از راهِ پروکسی فقط نشانیِ https دریافت می‌شود", "only https addresses are fetched through the proxy"))
        host, port = u.hostname, u.port or 443
        sock, conn = _proxy_socket(proxy, host, port, timeout), None
        try:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout)
            conn.sock, sock = sock, None
            conn.request("GET", (u.path or "/") + (("?" + u.query) if u.query else ""),
                         headers={**headers, "Connection": "close"})
            r = conn.getresponse()
            if r.status in (301, 302, 303, 307, 308):
                loc = r.getheader("Location") or ""
                r.read()
                if not loc:
                    raise OSError(tx("گیت‌هاب به نشانیِ نامعلومی هدایت کرد", "GitHub redirected to an unknown address"))
                url = urllib.parse.urljoin(url, loc)
                continue
            if r.status != 200:
                raise urllib.error.HTTPError(url, r.status, r.reason or "", r.headers, None)
            return _read_body(r, r.getheader("Content-Length"), on_progress, should_abort)
        finally:
            for c in (sock, conn):
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass
    raise OSError(tx("گیت‌هاب بیش از حد پشتِ‌سرِهم هدایت کرد", "GitHub redirected too many times in a row"))


def _gh_fetch_failed(version, e):
    return tx("نسخهٔ «{0}» از گیت‌هاب گرفته نشد: {1}", "version '{0}' could not be fetched from GitHub: {1}", version, _gh_why(e))


def _gh_why(e):
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 404:
            return tx("این نسخه یا فایل روی گیت‌هاب نیست (HTTP 404)", "this version or file is not on GitHub (HTTP 404)")
        if e.code in (403, 429):
            return tx("گیت‌هاب درخواست را محدود کرد (HTTP {0}) — کمی بعد دوباره امتحان کن",
                      "GitHub rate-limited the request (HTTP {0}) — try again a little later", e.code)
        return tx("گیت‌هاب خطای HTTP {0} داد", "GitHub returned HTTP {0}", e.code)
    w = _net_why(e)
    s = str(w).strip()
    return tx_cut(Tx(s, str(_en(w)).strip()), 120) if s else type(e).__name__


def _gh_get(url, timeout, headers=None, on_progress=None, should_abort=None):
    hdrs = {"User-Agent": "tnl-central", **(headers or {})}
    proxy = _dl_proxy()
    if proxy:
        return _proxy_get(proxy, url, timeout, hdrs, on_progress=on_progress, should_abort=should_abort)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return _read_body(r, r.headers.get("Content-Length"), on_progress, should_abort)


def _check_arch(arch):
    if arch not in CORE_ARCHES:
        raise Bad("bad_arch", "معماریِ نامعتبر — فقط amd64 یا arm64 مجاز است", "invalid architecture — only amd64 or arm64")


def _release_asset_url(version, arch):
    asset = f"tnl-core-linux-{arch}"
    return (f"{_CORE_REL_DL}/latest/download/{asset}" if version == "latest"
            else f"{_CORE_REL_DL}/download/{version}/{asset}")


def _sha_file(url, should_abort=None):
    sha = (_gh_get(url, 30, should_abort=should_abort).decode("ascii", "replace").split() or [""])[0].lower()
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        raise RuntimeError(tx("چک‌سامِ فایل در انتشارِ گیت‌هاب نیست", "the GitHub release has no checksum for the file"))
    return sha


def _fetch_release(version, arch, on_progress=None, should_abort=None):
    base = _release_asset_url(version, arch)
    sha = _sha_file(base + ".sha256", should_abort)
    raw = _gh_get(base, 180, on_progress=on_progress, should_abort=should_abort)
    if hashlib.sha256(raw).hexdigest() != sha:
        raise RuntimeError(tx("چک‌سامِ فایلِ دریافت‌شده با انتشارِ گیت‌هاب نمی‌خواند",
                              "the checksum of the downloaded file does not match the GitHub release"))
    return raw, sha


def _stage_path(version, arch):
    return os.path.join(CORE_STAGE_DIR, "tnl-core-%s-%s" % (re.sub(r"[^A-Za-z0-9._-]", "_", str(version)), arch))


def _staged_holds(version, need_bytes):
    info = _staged_info()
    if not info:
        return False
    try:
        want = _resolve_core_version(version)
    except ValueError:
        return False
    if str(info.get("version") or "") != want:
        return False
    arches = info.get("arches") or []
    if not arches:
        return False
    if not need_bytes:
        return True
    if info.get("meta_only"):
        return False
    return all(os.path.isfile(_stage_path(info.get("version"), a)) for a in arches)


def _staged_info():
    try:
        with open(CORE_STAGE_META) as f:
            info = json.load(f)
        return info if info.get("version") else None
    except Exception:
        return None


STAGE_SCALE = 1000000


def _stage_core(version, on_progress=None, should_abort=None):
    rel = _resolve_core_version(version)
    os.makedirs(CORE_STAGE_DIR, exist_ok=True)
    got, shas, sizes = [], {}, {}
    whole = len(CORE_ARCHES) * STAGE_SCALE
    with _core_stage_lock:
        for k, arch in enumerate(CORE_ARCHES):
            def part(sent, total, _k=k):
                if on_progress:
                    on_progress(_k * STAGE_SCALE + (int(STAGE_SCALE * sent / total) if total else 0), whole)
            try:
                raw, sha = _fetch_release(rel, arch, on_progress=part, should_abort=should_abort)
            except _Cancelled:
                raise
            except Exception:
                if arch == "amd64":
                    raise
                continue
            save_bytes(_stage_path(rel, arch), raw)
            got.append(arch)
            shas[arch] = sha
            sizes[arch] = len(raw)
        save_json(CORE_STAGE_META, {"version": rel, "arches": got, "sha": shas, "size": sizes, "ts": int(time.time())})
        _stage_purge(rel)
    return {"version": rel, "arches": got, "missing": [a for a in CORE_ARCHES if a not in got]}


def _stage_core_meta(version):
    rel = _resolve_core_version(version)
    sha = {}
    for arch in CORE_ARCHES:
        try:
            sha[arch] = _sha_file(_release_asset_url(rel, arch) + ".sha256")
        except Exception:
            if arch == "amd64":
                raise
    got = list(sha)
    with _core_stage_lock:
        save_json(CORE_STAGE_META, {"version": rel, "arches": got, "sha": sha, "size": {},
                                    "ts": int(time.time()), "meta_only": True})
    return {"version": rel, "arches": got, "missing": [a for a in CORE_ARCHES if a not in got]}


def _staged_release(arch):
    info = _staged_info() or {}
    ver, sha = str(info.get("version") or ""), str((info.get("sha") or {}).get(arch) or "")
    if not ver:
        raise Bad("no_version", "هیچ نسخه‌ای انتخاب نشده — اول یک نسخه انتخاب کن", "no version is picked — pick a version first")
    if not sha:
        raise Bad("no_core_sha", "چک‌سامِ «{0}» برای {1} روی پنل نیست — نسخه را دوباره انتخاب کن",
                  "the panel has no checksum of '{0}' for {1} — pick the version again", ver, arch)
    return ver, sha


def _stage_purge(version):
    keep = {os.path.basename(_stage_path(version, a)) for a in CORE_ARCHES}
    try:
        stale = [nm for nm in os.listdir(CORE_STAGE_DIR) if nm not in keep]
    except OSError:
        return
    for nm in stale:
        try:
            os.remove(os.path.join(CORE_STAGE_DIR, nm))
        except OSError:
            pass


def _staged_bytes(arch):
    _check_arch(arch)
    info = _staged_info()
    if not info:
        return None
    ver = info["version"]
    want = str((info.get("sha") or {}).get(arch) or "")
    p = _stage_path(ver, arch)
    try:
        with open(p, "rb") as f:
            raw = f.read()
    except OSError:
        raw = b""
    sha = hashlib.sha256(raw).hexdigest()
    if raw and (not want or sha == want):
        return raw, sha, ver
    try:
        raw, sha = _fetch_release(ver, arch)
    except Exception:
        return None
    save_bytes(p, raw)
    return raw, sha, ver


def _node_arch(node):
    a = str(_cached_ping(node.get("id") or "").get("arch") or "").strip()
    if a in CORE_ARCHES:
        return a
    a = str(node_call(node, "ping", "GET", timeout=10).get("arch") or "").strip()
    return a if a in CORE_ARCHES else ""


def _node_arch_known(node):
    arch = _node_arch(node)
    if not arch:
        raise Bad("node_arch_unknown", "معماریِ نود مشخص نشد — نود باید یک‌بار پاسخ بدهد تا باینریِ درست فرستاده شود", "the node's architecture is unknown — the node must answer once so the right binary is sent")
    return arch


def _push_staged(node):
    custom, raw, b64 = False, b"", ""
    try:
        arch = _node_arch_known(node)
        if _delivery_mode("core") == "github":
            ver, sha = _staged_release(arch)
        else:
            b = _staged_bytes(arch)
            if b:
                raw, sha, ver = b
            else:
                blob = _core_blob_bytes()
                if not blob:
                    return {"ok": False, "error": tx("هیچ هسته‌ای روی پنل آماده نیست — اول یک نسخه دانلود کن", "no core is ready on the panel — download a version first")}
                (raw, sha), ver, custom = blob, "custom", True
                _custom_arch_check(arch, _elf_arch(raw))
            b64 = base64.b64encode(raw).decode()
        grant = _grant("core", arch, ver, sha)
        body = _core_install_body(node, b64, ver, grant, arch, custom)
    except ValueError as e:
        return {"ok": False, "error": _why(e)}
    k = _ensure_update_key(node)
    if not k.get("ok"):
        return k
    r = node_call(node, "core-put", "POST", body, timeout=NODE_UPLOAD_TIMEOUT)
    if not r.get("ok") or r.get("code") == "same":
        return r
    return node_call(node, "core-apply", "POST", grant, timeout=NODE_UPLOAD_TIMEOUT)


def _push_staged_on_add(node):
    try:
        r = _push_staged(node) if _readiness()["core"] else _ensure_update_key(node)
    except Exception:
        return
    if r.get("code") == "no_update_key":
        log_event("warn", "update-key", tx("نودِ «{0}» کلیدِ امضا ندارد", "node '{0}' has no signing key", node.get("name", "?")),
                  r["error"])


def _node_tunnel(node, body):
    r = node_call(node, "tunnel", "POST", body, timeout=NODE_OP_TIMEOUT)
    if not r.get("ok") and r.get("code") == "no_core":
        pr = _push_staged(node)
        if not pr.get("ok"):
            r["error"] = tx("هسته روی نودِ «{0}» نصب نیست و رساندنِ آن هم نشد: {1}",
                            "the core is not installed on node '{0}' and delivering it failed too: {1}",
                            node.get("name", "?"), pr.get("error") or pr.get("code") or "?")
            return r
        r = node_call(node, "tunnel", "POST", body, timeout=NODE_OP_TIMEOUT)
    return r


_stage_job = {"id": "", "version": "", "sent": 0, "total": 0, "done": True, "cancel": False,
              "code": "", "error": "", "arches": [], "missing": []}
_stage_job_lock = threading.Lock()


def _stage_job_view(job=None):
    with _stage_job_lock:
        j = dict(_stage_job if job is None else job)
    pct = int(100 * j["sent"] / j["total"]) if j["total"] else 0
    return {"ok": True, "job": j["id"], "version": j["version"], "done": j["done"], "cancel": j["cancel"], "started": j.get("started", False),
            **({"code": j["code"], "error": j["error"]} if j["code"] else {}),
            "arches": j["arches"], "missing": j["missing"], "pct": max(0, min(100, pct))}


def _stage_run(version, job):
    def note(sent, total):
        with _stage_job_lock:
            job["sent"], job["total"] = sent, total

    def stop():
        with _stage_job_lock:
            return job["cancel"]

    try:
        if stop():
            raise _Cancelled()
        info = _stage_core(version, on_progress=note, should_abort=stop)
        with _stage_job_lock:
            job.update(version=info["version"], arches=info["arches"],
                              missing=info["missing"], sent=1, total=1)
    except _Cancelled:
        with _stage_job_lock:
            job.update(code="cancelled", error=tx("لغو شد", "cancelled"))
    except Exception as e:
        with _stage_job_lock:
            job.update(code="download_failed", error=_gh_why(e))
    finally:
        with _stage_job_lock:
            job["done"] = True


def api_core_stage(d):
    global _stage_job
    version = str(d.get("version") or "latest").strip() or "latest"
    if version == "custom":
        raise Bad("custom_not_stageable", "باینریِ آپلودشده از گیت‌هاب گرفته یا انتخاب نمی‌شود — همان را با «نصب روی همه» در ردیفِ هسته، یا دکمهٔ «هسته» در ردیفِ هر نود نصب کن",
                  "the uploaded binary is not fetched or picked from GitHub — install it with update-core (version custom)")
    if version != "latest":
        _resolve_core_version(version)
    if _delivery_mode("core") == "github":
        try:
            info = _stage_core_meta(version)
        except Bad:
            raise
        except Exception as e:
            raise Bad("core_fetch_failed", _gh_fetch_failed(version, e)) from None
        return {"ok": True, "meta_only": True, "done": True, **info}
    with _stage_job_lock:
        if not _stage_job["done"]:
            raise Bad("download_running", "یک دانلود همین حالا در جریان است — صبر کن یا لغوش کن",
                      "a download is already running — wait or cancel it")
        jid = secrets.token_hex(6)
        job = dict(id=jid, version=version, sent=0, total=0, done=False, started=False,
                   cancel=False, code="", error="", arches=[], missing=[])
        _stage_job = job
    _operation_watch("stage-" + jid, "nodes", "stage", jid, _stage_operation(job))
    def stage():
        with _operations.slot("stage-" + jid, ["panel-stage"]):
            with _stage_job_lock:
                job["started"] = True
            _stage_run(version, job)
            _operation_sample("stage-" + jid)

    threading.Thread(target=stage, daemon=True).start()
    return {"ok": True, "meta_only": False, "done": False, "job": jid}


def api_core_stage_status(d):
    return _stage_job_view()


def api_core_stage_cancel(d):
    with _stage_job_lock:
        if _stage_job["done"] or d.get("job") and d["job"] != _stage_job["id"]:
            return {"ok": True, "done": True}
        _stage_job["cancel"] = True
    return {"ok": True, "done": False}


def _overlay_ips(L):
    try:
        net = ipaddress.ip_network(str(L.get("subnet") or ""), strict=False)
    except ValueError:
        return
    ttype, srv = L.get("type"), L.get("server_side")
    for is_a in (True, False):
        yield str(net.network_address + overlay_host(ttype, srv, is_a))


def _link_haystack(L, nodes):
    for f in (L["a_name"], L["b_name"], L.get("name"), L.get("type"),
              L.get("tunnel_id"), L.get("subnet")):
        if f not in (None, ""):
            yield str(f).lower()
    for ip in _overlay_ips(L):
        yield ip
    for s in ("a", "b"):
        for f in [L.get(s + "_ip"), L.get(s + "_raw_down_ip"), nodes.get(L.get(s + "_node"), {}).get("host"),
                  *(L.get(s + "_ip_pool") or [])]:
            if f:
                yield str(f).lower()


def api_fleet(d):
    q = _list_query(d)
    nodes = {n["id"]: n for n in load_nodes()}
    kind = d.get("kind")
    links = []
    for L in load_links():
        if kind == "core" and L.get("type") != "core":
            continue
        if kind == "tunnels" and L.get("type") == "core":
            continue
        links.append({**L, "a_name": nodes.get(L.get("a_node"), {}).get("name", L.get("a_name", "")),
                      "b_name": nodes.get(L.get("b_node"), {}).get("name", L.get("b_name", ""))})
    if q:
        links = [L for L in links if _q_match(q, _link_haystack(L, nodes))]
    need = {L[k] for L in links for k in ("a_node", "b_node")}
    _ensure_cached([nodes[i] for i in need if i in nodes])
    tfn, tfl = {}, {}
    for L in links:
        side = _view_side(L)
        nid = L["b_node"] if side == "b" else L["a_node"]
        if nid not in tfn:
            tfn[nid] = _tf_read(nid)
        s = tfn[nid].get(L["name"])
        if s:
            tfl[L["id"]] = _tf_fields(s)
    out = []
    for L in links:
        la, lb = _cached_list(L["a_node"]), _cached_list(L["b_node"])
        ah = (la.get("health") or {}).get(L["name"]) if la.get("configs") is not None else None
        bh = (lb.get("health") or {}).get(L["name"]) if lb.get("configs") is not None else None
        pa, pb = _cached_ping(L["a_node"]), _cached_ping(L["b_node"])
        a_ips, b_ips = _flat_ips(pa), _flat_ips(pb)
        side = _view_side(L)
        pub = {k: v for k, v in L.items() if k != "psk"}
        rec = {**pub, "a_online": _node_answered(L["a_node"]), "b_online": _node_answered(L["b_node"]),
               "a_health": ah, "b_health": bh, "a_ips": a_ips, "b_ips": b_ips,
               "view_side": side, "view_name": (L["b_name"] if side == "b" else L["a_name"]),
               "drift": link_drift(L["id"]), "tag": int(L.get("tag") or 0),
               **tfl.get(L["id"], {})}
        if L.get("edges"):
            rec["edges"] = [{"node": e["node"], "ips": e.get("ips") or []} for e in L["edges"]]
            rec["edge_at"] = [{"name": EN["name"], "addrs": e["front"]} for EN, e in
                              ((get_node(e["node"]), e) for e in L["edges"]) if EN]
            rec["edge_stale"] = rec["drift"] and not _edge_current(L)
        if L.get("type") == "core":
            _ct = [t for t in ((L["a_name"], la.get("ct") or {}), (L["b_name"], lb.get("ct") or {}))
                   if t[1].get("max")]
            if _ct:
                _nm, _w = max(_ct, key=lambda t: t[1]["count"] / float(t[1]["max"]))
                rec["ct"] = {"count": int(_w["count"]), "max": int(_w["max"]),
                             "pct": int(round(100.0 * _w["count"] / _w["max"])), "node": _nm}
            _cl = lb if _srv_is_a(L) else la
            _sp = (_cl.get("sports") or {}).get(L["name"])
            if _sp:
                rec["sport_live"] = int(_sp)
            _srv = la if _srv_is_a(L) else lb
            _rc = (_cl.get("rots") or {}).get(L["name"]) or {}
            _rs = (_srv.get("rots") or {}).get(L["name"]) or {}
            if _rc or _rs:
                rec["rot_live"] = {"cli": int((_rc.get("sport") or 0)), "srv": int((_rs.get("sport") or 0)),
                                   "dport": int(_rc.get("dport") or 0),
                                   "dports": int(_rc.get("dports") or 0),
                                   "every": int((_rc or _rs).get("every") or 0),
                                   "lo": int((_rc or _rs).get("lo") or 0),
                                   "hi": int((_rc or _rs).get("hi") or 0),
                                   "drawn": int((_rc or _rs).get("drawn") or 0)}
        if L.get("edges") and L["transport"] != "ws":
            rec["edge_live"] = str(((lb if _srv_is_a(L) else la).get("pools") or {}).get(L["name"], {}).get("dst") or "").split(":")[0]
        if L.get("type") == "core" and L.get("ip_rotate"):
            srvA = _srv_is_a(L)
            cl = lb if srvA else la
            pd = (cl.get("pools") or {}).get(L["name"]) or {}
            dact = str(pd.get("dst") or "").split(":")[0]
            sact = str(pd.get("src") or "").split(":")[0]
            a_act, b_act = (dact, sact) if srvA else (sact, dact)
            rec["a_ip_rot"] = len(_live_pool(L.get("a_ip_pool"), a_ips)) >= 2
            rec["b_ip_rot"] = len(_live_pool(L.get("b_ip_pool"), b_ips)) >= 2
            if a_act:
                rec["a_ip_active"] = a_act
            if b_act:
                rec["b_ip_active"] = b_act
        out.append(rec)
    return {"links": out, "total": len(links)}


def _view_side(L):
    if L.get("view_side") in ("a", "b"):
        return L["view_side"]
    return ("a" if L.get("server_side") == "b" else "b") if L.get("type") == "core" else "a"


def api_link_view(d):
    _require(d, ["id"])
    with _reg_lock:
        L = get_link(d["id"])
        if L is None:
            raise _no_tunnel()
        side = "a" if _view_side(L) == "b" else "b"
        store_edit(_LINKS, L["id"], lambda x: x.update(view_side=side))
    return {"ok": True, "view_side": side}


def api_traffic_reset(d):
    d = d or {}
    if d.get("fleet") is True:
        if any(d.get(k) for k in ("id", "node", "name")):
            raise Bad("ambiguous_target", "برای ریست فلیت فقط همان هدف را بفرستید", "specify only the fleet target")
        _tf_reset_fleet()
        return {"ok": True}
    if d.get("id"):
        L = get_link(d["id"])
        if not L:
            raise _no_tunnel()
        _tf_reset(L["a_node"], [L["name"]])
        _tf_reset(L["b_node"], [L["name"]])
        return {"ok": True}
    if d.get("node"):
        n = get_node(d["node"])
        if not n:
            raise _no_node()
        _tf_reset(n["id"], ["pf:" + _pf_name(d["name"])] if d.get("name") else ["_node"])
        return {"ok": True}
    raise Bad("missing_target", "شناسهٔ تونل یا نود فرستاده نشد", "no tunnel or node id was sent")


def _link_nodes(d):
    L = get_link(d.get("id"))
    return (L["a_node"], L["b_node"]) if L else (None, None)


def _port_bindings(ttype, port, transport, server_side, A, B, a_ip=None, b_ip=None, a_pool=None, b_pool=None):
    p = int(port or 0)
    if not p:
        return []
    if ttype == "core":
        server_a = (server_side or "a") == "a"
        srv = A if server_a else B
        srv_ip = a_ip if server_a else b_ip
        srv_pool = (a_pool if server_a else b_pool) or []
        t = (transport or "udp").lower()
        if t == "raw":
            return []
        proto = "tcp" if t in ("tcp", "ws") else "udp"
        pool_ips = [ip for ip in srv_pool if ip] if t in ("udp", "tcp") else []
        if pool_ips:
            return [(srv, ip, p, proto) for ip in pool_ips]
        return [(srv, srv_ip, p, proto)]
    if ttype in ("fou", "l2tpv3", "vxlan"):
        return [(A, None, p, "udp"), (B, None, p, "udp")]
    return []


def _shared_ports(ttype, exclude_id=None):
    if ttype != "vxlan":
        return frozenset()
    held = set()
    for L in load_links():
        if L.get("type") != "vxlan" or L.get("id") == exclude_id or L.get("enabled") is False:
            continue
        p = int(L["port"])
        held.update({(L.get("a_node"), "", p, "udp"), (L.get("b_node"), "", p, "udp")})
    return frozenset(held)


def _guard_port_conflicts(bindings, exclude=frozenset(), mine=""):
    for node, ip, port, proto in bindings:
        if (node["id"], ip or "", int(port), proto) in exclude:
            continue
        r = node_call(node, "portcheck", "POST", {"port": port, "proto": proto, "ip": ip or "", "own": mine}, timeout=10)
        if not r.get("ok"):
            continue
        if r.get("busy"):
            owner = str(r.get("tunnel") or "")
            who = tx("هستهٔ تونلِ «{0}»", "the core of tunnel '{0}'", owner) if owner else str(r.get("who") or "").strip()
            tail = tx(" — {0}", " — {0}", who) if who else ""
            onip = tx(" (روی {0})", " (on {0})", ip) if ip else ""
            raise Bad("port_busy", "پورتِ {0}/{1} روی نودِ «{2}»{3} اشغال است{4}؛ یک پورتِ دیگر انتخاب کن",
                      "port {0}/{1} on node '{2}'{3} is in use{4}; pick another port",
                      port, proto.upper(), node["name"], onip, tail)


def _core_bind_keys(bindings):
    return {(n["id"], ip or "", int(p), pr) for n, ip, p, pr in bindings}


def _own_ports(L, A, B):
    return frozenset(_core_bind_keys(_port_bindings(
        L.get("type"), L.get("port"), L.get("transport"), L.get("server_side"), A, B,
        L.get("a_ip"), L.get("b_ip"), L.get("a_ip_pool"), L.get("b_ip_pool"))))


def _guard_server_ports(ttype, src, server_side, A, B, a_ip, b_ip, L=None, own=frozenset()):
    binds = _port_bindings(ttype, src.get("port"), src.get("transport"), server_side, A, B, a_ip, b_ip,
                           src.get("a_ip_pool"), src.get("b_ip_pool"))
    lid = L.get("id") if L else None
    for n, _ip, p, proto in binds:
        e = _edge_of(n)
        if proto == "tcp" and e.get("on") and int(p) == _edge_port(e):
            raise Bad("edge_port_taken",
                      "پورتِ {0}/TCP روی نودِ «{1}» مالِ لبهٔ اختصاصیِ همین نود است — پورتِ دیگری بگذار",
                      "port {0}/TCP on node '{1}' belongs to this node's private-CDN edge — use another port", p, n["name"])
    if ttype == "core":
        clash = _core_l4_conflict(binds, exclude_id=lid)
        if clash:
            raise Bad("server_port_taken", "همین آی‌پی و پورتِ سرور از قبل مالِ تونلِ «{0}» است. پورتِ دیگری بگذار — "
                      "روی یک آی‌پی و پورت فقط UDP کنارِ TCP یا CDN جا می‌شود (RAW پورت نمی‌گیرد)؛ TCP و CDN هر دو TCP‌اند.",
                      "this server IP and port already belong to tunnel '{0}'. Use another port — one IP and port "
                      "fits only UDP next to TCP or CDN (RAW takes no port); TCP and CDN are both TCP.", clash.get("name"))
    _guard_port_conflicts(binds, exclude=own | _shared_ports(ttype, lid), mine=L.get("name", "") if L else "")




def _core_link_binds(L):
    LA, LB = get_node(L.get("a_node")), get_node(L.get("b_node"))
    if not LA or not LB:
        return set()
    return _core_bind_keys(_port_bindings("core", L.get("port"), L.get("transport"), L.get("server_side"),
                                          LA, LB, L.get("a_ip"), L.get("b_ip"),
                                          L.get("a_ip_pool"), L.get("b_ip_pool")))


def _core_others(exclude_id):
    return (L for L in load_links() if L.get("type") == "core" and L.get("id") != exclude_id)


def _core_l4_conflict(new_binds, exclude_id=None):
    keys = _core_bind_keys(new_binds)
    if not keys:
        return None
    return next((L for L in _core_others(exclude_id) if keys & _core_link_binds(L)), None)


def _ports_held_on(node_id, ip, exclude_id):
    held = {p: L.get("name") for L in _core_others(exclude_id)
            for n, i, p, proto in _core_link_binds(L) if n == node_id and proto == "tcp" and ip in (None, i)}
    for c in _pf_node_configs(node_id)[0]:
        if _sint(c.get("listen_port")) and (ip is None or (c.get("listen_ip") or "") in ("", ip)):
            held.setdefault(_sint(c.get("listen_port")), c.get("name") or "")
    return held




def _workers_field(d, fec_on, cur):
    out, asked_any = {}, False
    for key in ("a_workers", "b_workers"):
        asked = key in d
        asked_any = asked_any or asked
        if asked:
            n = _int_or(d[key], Bad("bad_workers", "تعدادِ صفِ موازی باید عدد صحیح باشد", "parallel queues must be a whole number"))
            if not 1 <= n <= CORE_MAX_WORKERS:
                raise Bad("bad_workers", "تعدادِ صفِ موازی باید بینِ 1 تا {0} باشد",
                          "the number of parallel queues must be from 1 to {0}", CORE_MAX_WORKERS)
        else:
            n = int(cur.get(key) or 1)
        if n > 1:
            out[key] = n
    if not out:
        return {}
    if fec_on:
        if asked_any:
            raise Bad("workers_not_allowed", "«صف‌های موازی» با FEC جور نیست؛ FEC یک صفِ مرتب لازم دارد و هسته همان یک صف را برمی‌دارد",
                      "parallel queues do not run with FEC; FEC needs one ordered queue, so the core keeps one")
        return {}
    return out


def _fec_fields(d, transport, cur):
    out = {}
    if transport not in DATAGRAM_TRANSPORTS:
        if d.get("fec") or "fec_data" in d or "fec_parity" in d:
            raise Bad("bad_fec", "تنظیمات FEC فقط برای UDP و RAW قابل استفاده‌اند.",
                      "FEC settings are only available for UDP and RAW")
        return out
    fec = bool(d.get("fec")) if ("fec" in d) else bool(cur.get("fec"))
    if not fec:
        return out
    out["fec"] = True
    fec_bad = Bad("bad_fec", "مقادیرِ FEC نامعتبر است (داده و پریتی هر کدام ≥1، مجموع ≤255)",
                  "invalid FEC values (data and parity each ≥1, sum ≤255)")
    fd = _int_or(d.get("fec_data") or cur.get("fec_data") or 16, fec_bad)
    fp = _int_or(d.get("fec_parity") or cur.get("fec_parity") or 4, fec_bad)
    if fd < 1 or fp < 1 or fd + fp > 255:
        raise fec_bad
    if fd > 64:
        raise Bad("bad_fec", "دادهٔ FEC حداکثر 64 است — فرستنده کلِ بلوک را پیش از ارسال نگه می‌دارد، پس بلوکِ بزرگ‌تر فقط تأخیر و حافظه اضافه می‌کند؛ توانِ ترمیم را پریتی تعیین می‌کند نه اندازهٔ بلوک",
                  "FEC data is at most 64 — the sender holds a whole block before any of it leaves, so a bigger block "
                  "only adds latency and memory; what a block can repair is decided by the parity, not by its size")
    out["fec_data"] = fd
    out["fec_parity"] = fp
    return out


def _desync_fields(d, shape, cur, is_http):
    out = {}
    transport = shape[0]
    if transport not in DESYNC_TRANSPORTS:
        return out
    if transport == "ws" and is_http:
        return out
    on = bool(d.get("fake_desync")) if ("fake_desync" in d) else bool(cur.get("fake_desync"))
    if not on:
        return out
    out["fake_desync"] = True
    ttl = _int_in(d.get("fake_ttl") or cur.get("fake_ttl") or 4, 1, DESYNC_INJECT_TTL_MAX,
                  Bad("bad_fake_ttl", "TTL طعمه باید بین 1 تا {0} باشد", "the decoy TTL must be from 1 to {0}", DESYNC_INJECT_TTL_MAX))
    if _shape_consumes("fake_ttl", *shape):
        out["fake_ttl"] = ttl
    cnt = _int_in(d.get("fake_count") or cur.get("fake_count") or 2, 1, FAKE_COUNT_MAX,
                  Bad("bad_fake_count", "تعدادِ طعمه باید بین 1 تا {0} باشد", "the decoy count must be from 1 to {0}", FAKE_COUNT_MAX))
    out["fake_count"] = cnt
    mode = str(d.get("fake_mode") or cur.get("fake_mode") or "ttl").strip().lower()
    if mode not in ("ttl", "badsum", "both"):
        raise Bad("bad_fake_mode", "حالتِ طعمه نامعتبر است", "invalid decoy mode")
    if mode == "both" and cnt == 1:
        raise Bad("bad_fake_mode", "حالتِ «هر دو» به حداقل 2 طعمه نیاز دارد (یک طعمه نمی‌تواند هم‌زمان TTL‌پایین و چک‌سام‌خراب باشد)",
                  "mode 'both' needs at least 2 decoys (one decoy cannot be low-TTL and bad-checksum at once)")
    if transport == "raw" and mode in ("badsum", "both") and shape[1] not in RAW_SUM_PROFILES:
        raise Bad("fake_mode_no_sum",
                  "پروفایلِ «{0}» چک‌سام ندارد، پس طعمهٔ «چک‌سام‌خراب» یک بستهٔ سالم می‌شود که به سرور می‌رسد — "
                  "حالتِ طعمه را «TTL» بگذار یا پروفایلی با چک‌سام (udp، tcp، sctp، icmp) انتخاب کن",
                  "the '{0}' profile has no checksum, so a bad-checksum decoy is a valid packet that reaches the server — "
                  "use decoy mode ttl or a profile with a checksum (udp, tcp, sctp, icmp)", shape[1].upper())
    out["fake_mode"] = mode
    return out


_ECH_RE = re.compile(r'ech="?([A-Za-z0-9+/=]+)"?')
_GENERIC_RE = re.compile(r'\\#\s+\d+\s+([0-9A-Fa-f][0-9A-Fa-f\s]+)')


def _ech_from_svcb(raw):
    try:
        i = 2
        while i < len(raw) and raw[i] != 0:
            i += 1 + raw[i]
        i += 1
        while i + 4 <= len(raw):
            key = int.from_bytes(raw[i:i + 2], "big"); i += 2
            ln = int.from_bytes(raw[i:i + 2], "big"); i += 2
            val = raw[i:i + ln]; i += ln
            if key == 5:
                return base64.b64encode(val).decode()
    except Exception:
        pass
    return ""


def _ech_from_text(s):
    m = _ECH_RE.search(s)
    if m:
        return m.group(1)
    g = _GENERIC_RE.search(s)
    if g:
        try:
            return _ech_from_svcb(bytes.fromhex(re.sub(r"\s", "", g.group(1))))
        except Exception:
            pass
    return ""


def _ech_from_doh_answers(data):
    for ans in data.get("Answer", []):
        if ans.get("type") in (65, "65", "HTTPS"):
            v = _ech_from_text(str(ans.get("data", "")))
            if v:
                return v
    return ""


def _fetch_ech(host, proxy):
    host = str(host or "").strip()
    if not host or not re.match(r"^[A-Za-z0-9.-]{1,253}$", host):
        return ""

    def via_dig():
        try:
            p = subprocess.run(["dig", "+short", "HTTPS", host], capture_output=True, timeout=6)
        except Exception:
            return False, ""
        if p.returncode != 0:
            return False, ""
        return True, _ech_from_text(p.stdout.decode("utf-8", "replace"))

    def via_doh(base):
        try:
            req = urllib.request.Request("%s?name=%s&type=HTTPS" % (base, host),
                                         headers={"accept": "application/dns-json", "user-agent": "tnl-central"})
            with urllib.request.urlopen(req, timeout=5) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
        except Exception:
            return False, ""
        return True, _ech_from_doh_answers(data)

    def via_doh_proxy(dhost, dpath):
        sock = None
        try:
            sock = _proxy_socket(proxy, dhost, 443, 7)
            tls = ssl.create_default_context().wrap_socket(sock, server_hostname=dhost)
            sock = None
            conn = http.client.HTTPConnection(dhost, 443, timeout=7)
            conn.sock = tls
            conn.request("GET", "%s?name=%s&type=HTTPS" % (dpath, host),
                         headers={"accept": "application/dns-json", "user-agent": "tnl-central"})
            data = json.loads(conn.getresponse().read().decode("utf-8", "replace"))
            conn.close()
            return True, _ech_from_doh_answers(data)
        except Exception:
            return False, ""
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    doh = ["https://cloudflare-dns.com/dns-query", "https://1.1.1.1/dns-query",
           "https://dns.google/resolve", "https://8.8.8.8/resolve"]
    if proxy:
        tasks = [lambda: via_doh_proxy("cloudflare-dns.com", "/dns-query"),
                 lambda: via_doh_proxy("dns.google", "/resolve")]
    else:
        tasks = [via_dig] + [(lambda b=b: via_doh(b)) for b in doh]
    answered = False
    for attempt in range(3):
        ex = ThreadPoolExecutor(max_workers=len(tasks))
        futs = [ex.submit(t) for t in tasks]
        found = ""
        try:
            for f in as_completed(futs, timeout=8):
                try:
                    ok, v = f.result()
                except Exception:
                    ok, v = False, ""
                answered = answered or ok
                if v:
                    found = v
                    break
        except Exception:
            pass
        ex.shutdown(wait=False)
        if found:
            return found
        if attempt < 2:
            time.sleep(0.8)
    return "" if answered else None


def _fetch_ech_map(hosts, proxy):
    uniq = list(dict.fromkeys(h for h in hosts if h))
    if not uniq:
        return {}
    out = {}
    with ThreadPoolExecutor(max_workers=min(16, len(uniq))) as ex:
        futs = {ex.submit(_fetch_ech, h, proxy): h for h in uniq}
        for f in as_completed(futs):
            try:
                out[futs[f]] = f.result()
            except Exception:
                out[futs[f]] = None
    return out


def _ech_px(src):
    if not src.get("ech_proxy"):
        return ""
    p = get_proxy(str(src.get("ech_proxy_id") or ""))
    if not p:
        raise Bad("ech_proxy_missing", "پروکسیِ ECH این تونل دیگر وجود ندارد — یکی بساز و در ویرایشِ تونل انتخابش کن",
                  "this tunnel's ECH proxy no longer exists — create one and pick it when editing the tunnel")
    return proxy_url(p)


def _ech_proxy_fields(d, cur, out):
    on = bool(d.get("ech_proxy") if "ech_proxy" in d else cur.get("ech_proxy"))
    if not on:
        return ""
    pid = str((d.get("ech_proxy_id") if "ech_proxy_id" in d else cur.get("ech_proxy_id")) or "").strip()
    p = get_proxy(pid)
    if not p:
        raise Bad("ech_proxy_missing", "پروکسیِ ECH انتخاب نشده — از بخشِ «پروکسی‌ها» یکی بساز و انتخابش کن",
                  "no ECH proxy picked — create one under proxies and pick it")
    out["ech_proxy"] = True
    out["ech_proxy_id"] = pid
    return proxy_url(p)


def _cdn_carrier(d, cur):
    v = str((d.get("cdn_carrier") if "cdn_carrier" in d else (cur or {}).get("cdn_carrier")) or "ws").strip().lower()
    if v not in ("ws", "http", "grpc"):
        raise Bad("bad_cdn_carrier", "حاملِ CDN نامعتبر است", "invalid CDN carrier")
    return v


def _sni_split_fields(d, cur, ech):
    on = d.get("sni_split") if ("sni_split" in d) else cur.get("sni_split")
    if not on:
        return {}
    sp = _int_in((d.get("split_pos") if "split_pos" in d else cur.get("split_pos")) or 0, 0, SPLIT_POS_MAX,
                 Bad("bad_split_pos", "split_pos باید بین 0 تا {0} باشد (0 = خودکار، وسطِ دامنه)",
                     "split_pos must be from 0 to {0} (0 = automatic, middle of the domain)", SPLIT_POS_MAX))
    if ech and not sp:
        raise Bad("split_needs_pos", "با ECH روشن نامِ دامنه در ClientHello رمز است، پس نقطهٔ برشِ خودکار پیدا نمی‌شود و هیچ چیزی تکه نمی‌شود — یا «نقطهٔ برش» را دستی بگذار یا تقسیمِ SNI را خاموش کن",
                  "with ECH on, the domain in the ClientHello is encrypted, so no automatic split point is found and "
                  "nothing is split — set split_pos by hand or turn SNI splitting off")
    out = {"sni_split": True}
    if sp:
        out["split_pos"] = sp
    mode = str((d.get("sni_mode") if "sni_mode" in d else cur.get("sni_mode")) or "split").strip().lower()
    if mode not in ("split", "disorder", "fake"):
        raise Bad("bad_sni_mode", "حالتِ SNI نامعتبر است (split / disorder / fake)", "invalid SNI mode (split / disorder / fake)")
    if mode != "split":
        out["sni_mode"] = mode
    if mode == "disorder":
        st = _int_in((d.get("split_ttl") if "split_ttl" in d else cur.get("split_ttl")) or 0, 0, SPLIT_TTL_MAX,
                     Bad("bad_split_ttl", "split_ttl باید بین 0 تا {0} باشد (0 = پیش‌فرض)؛ بالاتر از آن سگمنتِ سرْ به سرور می‌رسد و disorder بی‌اثر می‌شود",
                         "split_ttl must be from 0 to {0} (0 = default); above that the head segment reaches the server "
                         "and disorder has no effect", SPLIT_TTL_MAX))
        if st:
            out["split_ttl"] = st
    return out


_EDGE_PLAIN_PORTS = (80, 8080, 8880, 2052, 2082, 2086, 2095)
_EDGE_TLS_PORTS = (443, 2053, 2083, 2087, 2096, 8443)


def _edge_port_ok(port, tls):
    allowed = _EDGE_TLS_PORTS if tls else _EDGE_PLAIN_PORTS
    if port in allowed:
        return
    if tls:
        raise Bad("bad_edge_port",
                  "wss (TLS به CDN) روشن است، پس پورتِ لبه باید یکی از پورت‌های HTTPS باشد: {0} — "
                  "پورتِ {1} قبول نیست. (یا wss را خاموش کن و پورتِ HTTP بگذار.)",
                  "wss (TLS to the CDN) is on, so the edge port must be one of the HTTPS ports: {0} — "
                  "port {1} is not accepted. (Or turn wss off and use an HTTP port.)", list(allowed), port)
    raise Bad("bad_edge_port",
              "wss خاموش است، پس پورتِ لبه باید یکی از پورت‌های HTTP باشد: {0} — "
              "پورتِ {1} قبول نیست. (یا wss را روشن کن و 443 بگذار.)",
              "wss is off, so the edge port must be one of the HTTP ports: {0} — "
              "port {1} is not accepted. (Or turn wss on and use 443.)", list(allowed), port)


def _cdn_shape_fields(d, cur, route, transport):
    carrier = route.get("cdn_carrier") or "ws"
    path = f"{route.get('cdn_uplink', 'stream')}/{route.get('cdn_downlink', 'stream')}"
    if route.get("cdn_download_mode") == "chunked":
        path = "direct/chunked"
    allowed = HTTP_FLOW_MODES[carrier][path] if transport == "ws" else {}
    for k in HTTP_SHAPE:
        if k in d and k not in allowed:
            raise Bad("inactive_http_field", f"تنظیم «{k}» برای این حامل و مسیر قابل استفاده نیست.")
    out = {}
    for k, dflt in allowed.items():
        lo, hi, _ = HTTP_SHAPE[k]
        raw = d.get(k) if k in d else cur.get(k)
        if raw in (None, ""):
            out[k] = dflt
            continue
        try:
            if isinstance(raw, bool) or isinstance(raw, float) and not raw.is_integer():
                raise ValueError
            v = int(raw)
        except (TypeError, ValueError):
            raise Bad("bad_number", "مقدارِ «{0}» باید عدد باشد", "'{0}' must be a number", k)
        if v < lo or v > hi:
            raise Bad("out_of_range", "«{0}» باید بین {1} و {2} باشد", "'{0}' must be from {1} to {2}", k, lo, hi)
        out[k] = v
    return out


def _ossl(args, inp=None):
    return subprocess.run(["openssl"] + args, input=inp, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True).stdout


def _gen_ech_key(public):
    priv_pem = _ossl(["genpkey", "-algorithm", "X25519"])
    priv_der = _ossl(["pkey", "-inform", "PEM", "-outform", "DER"], inp=priv_pem)
    pub_der = _ossl(["pkey", "-inform", "PEM", "-pubout", "-outform", "DER"], inp=priv_pem)
    priv_raw, pub_raw = priv_der[-32:], pub_der[-32:]
    c = bytearray()
    c.append(hashlib.sha256(pub_raw).digest()[0])
    c += b"\x00\x20"
    c += len(pub_raw).to_bytes(2, "big") + pub_raw
    suites = b"\x00\x01\x00\x01\x00\x01\x00\x02"
    c += len(suites).to_bytes(2, "big") + suites
    c.append(64)
    pn = public.encode()
    c.append(len(pn))
    c += pn
    c += b"\x00\x00"
    config = b"\xfe\x0d" + len(c).to_bytes(2, "big") + bytes(c)
    ech_list = len(config).to_bytes(2, "big") + config
    return {"public": public, "srv_ech_key": priv_raw.hex(),
            "srv_ech_conf": base64.b64encode(config).decode(),
            "ws_ech": base64.b64encode(ech_list).decode()}


def _gen_name_cert(inner):
    with tempfile.TemporaryDirectory() as drt:
        kp, cp = os.path.join(drt, "k.pem"), os.path.join(drt, "c.pem")
        _ossl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
               "-keyout", kp, "-out", cp, "-days", "3650", "-nodes",
               "-subj", "/CN=" + inner,
               "-addext", "subjectAltName=DNS:" + inner,
               "-addext", "basicConstraints=critical,CA:TRUE"])
        with open(cp) as f:
            cert_pem = f.read()
        with open(kp) as f:
            key_pem = f.read()
    return {"cert": cert_pem, "key": key_pem}


def _gen_self_ech(public, inner):
    nc = _gen_name_cert(inner)
    return dict(_gen_ech_key(public), inner=inner, srv_cert=nc["cert"], srv_key=nc["key"], ws_ca=nc["cert"])


_WS_PATH_RE = re.compile(r"^(?=.{1,256}$)(?!.*//)(?!.*/\.{1,2}(?:/|$))/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*$")


def _ws_path_into(out, d, cur):
    path = str((d["ws_path"] if "ws_path" in d else cur.get("ws_path")) or "").strip()
    if path:
        if not _WS_PATH_RE.match(path):
            raise Bad("bad_ws_path", "مسیرِ WebSocket (ws_path) نامعتبر است — باید با / شروع شود و // یا بخشِ «.» و «..» نداشته باشد",
                      "invalid WebSocket path (ws_path) — it must start with / and contain no // and no . or .. segment")
        out["ws_path"] = path


def _own_tls_into(out, d, cur, cdn):
    _ws_path_into(out, d, cur)
    out["ws_tls"] = True
    if cdn != "ws":
        out["cdn_carrier"] = cdn


def _self_ech_fields(d, cur, out):
    host = str((d["ws_host"] if "ws_host" in d else cur.get("ws_host")) or "").strip().lower()
    if not re.match(_DOMAIN_RE, host):
        raise Bad("self_ech_needs_inner",
                  "ECHِ خودمیزبان به یک «نامِ داخلی» (ws_host) نیاز دارد — همان نامی که روی گواهیِ سرورِ خودت می‌نشیند و در "
                  "ClientHello رمز می‌شود و از چشمِ DPI پنهان می‌ماند؛ یک دامنهٔ معتبر بگذار",
                  "self-hosted ECH needs an inner name (ws_host) — the name on your own server cert, encrypted inside the "
                  "ClientHello and hidden from the DPI; set a valid domain")
    public = str((d["ech_public"] if "ech_public" in d else cur.get("ech_public")) or "").strip().lower()
    if not public:
        raise Bad("self_ech_needs_public",
                  "ECHِ خودمیزبان به یک «نامِ بیرونیِ طعمه» نیاز دارد — دامنه‌ای که در روشناییِ روز روی سیم می‌رود "
                  "(مثلاً www.google.com) و فیلترش برای DPI آسیبِ جانبی دارد",
                  "self-hosted ECH needs a public decoy name — the domain that travels in the clear (e.g. www.google.com) "
                  "whose filtering would hurt the censor")
    if not re.match(_DOMAIN_RE, public):
        raise Bad("bad_ech_public", "نامِ بیرونیِ ECH (دامنهٔ طعمه) نامعتبر است", "invalid ECH public name (decoy domain)")
    if public == host:
        raise Bad("ech_public_eq_inner",
                  "نامِ طعمه و نامِ داخلی نباید یکی باشند — طعمه چیزی است که همه روی سیم می‌بینند، نامِ داخلی چیزی که پنهان می‌ماند",
                  "the decoy and the inner name must differ — the decoy is what everyone sees on the wire, the inner name is what stays hidden")
    if (d.get("ech") if "ech" in d else cur.get("ech")):
        raise Bad("self_ech_vs_cf",
                  "ECHِ خودمیزبان و ECHِ کلاودفلر با هم روشن نمی‌شوند — یکی را انتخاب کن؛ خودمیزبان یعنی TLS روی سرورِ خودت بسته می‌شود نه روی لبهٔ CDN",
                  "self-hosted ECH and Cloudflare ECH can't both be on — pick one; self-hosted ends TLS on your own server, not a CDN edge")
    if (d.get("ws_pool") if "ws_pool" in d else cur.get("ws_pool")):
        raise Bad("self_ech_vs_pool",
                  "ECHِ خودمیزبان با استخرِ لبه جمع نمی‌شود — مستقیم به سرورِ خودت وصل می‌شود، استخری از لبه‌های CDN در کار نیست",
                  "self-hosted ECH doesn't combine with an edge pool — it dials your own server directly, there is no CDN edge pool")
    if str((d["edge_ip"] if "edge_ip" in d else cur.get("edge_ip")) or "").strip():
        raise Bad("self_ech_vs_edge",
                  "ECHِ خودمیزبان آی‌پیِ لبهٔ CDN نمی‌خواهد — کلاینت مستقیم به آی‌پیِ سرور دیال می‌کند؛ «آی‌پیِ لبه» را خالی بگذار",
                  "self-hosted ECH wants no CDN edge IP — the client dials the server IP directly; leave the edge IP empty")
    cdn = _cdn_carrier(d, cur)
    if cdn == "grpc":
        raise Bad("self_ech_no_grpc",
                  "ECHِ خودمیزبان فعلاً فقط ws و http را پوشش می‌دهد؛ grpc (HTTP/2) هنوز روی سرورِ خودمان TLS+ECH را نمی‌بندد",
                  "self-hosted ECH covers only the ws and http carriers for now; grpc (HTTP/2) is not terminated on our own server yet")
    out["ws_host"] = host
    _own_tls_into(out, d, cur, cdn)
    mat = cur.get("self_ech_mat") or {}
    if mat.get("public") != public or mat.get("inner") != host:
        mat = _gen_self_ech(public, host)
    out["self_ech"] = True
    out["ech_public"] = public
    out["self_ech_mat"] = mat
    return out


EDGE_MAX = 2
RAW_PORT_DEFAULT = 443
RAW_SPORT_DEFAULT = 51820
RAW_BAND_DEFAULT = (10000, 59999)
PORT_TRIES_DEFAULT = 2
NATIVE_PROTOS = {"gre": 47, "sit": 41, "ipip": 4, "ipsec": 50}


def _edges_asked(d, cur):
    raw = d["edges"] if "edges" in d else (cur or {}).get("edges")
    if not raw:
        return []
    bad = Bad("bad_edges", "فهرستِ لبه‌ها نامعتبر است — حداکثر {0} لبه، هر کدام با نود و آی‌پی‌های IPv4",
              "the edge list is invalid — at most {0} edges, each with a node and IPv4 addresses", EDGE_MAX)
    if not isinstance(raw, list) or len(raw) > EDGE_MAX:
        raise bad
    out = []
    for e in raw:
        if not isinstance(e, dict) or not str(e.get("node") or "").strip():
            raise bad
        ips = e.get("ips") or []
        if not isinstance(ips, list) or not all(is_ipv4(str(ip)) for ip in ips):
            raise bad
        out.append({"node": str(e["node"]).strip(), "ips": list(dict.fromkeys(str(ip) for ip in ips))})
    if len({e["node"] for e in out}) != len(out):
        raise Bad("edge_twice", "لبهٔ دوم باید نودِ دیگری باشد، نه همان لبهٔ اول",
                  "the second edge must be another node, not the first one again")
    return out


def _edge_live(nid):
    N = get_node(nid)
    if not N or nid in _edge_dying:
        raise Bad("edge_node_missing",
                  "نودِ لبهٔ اختصاصیِ این تونل در پنل نیست — لبهٔ دیگری انتخاب کن یا لبه را از تونل بردار",
                  "this tunnel's private-CDN edge node is not in the panel — pick another edge or take the edge off the tunnel")
    if not _edge_of(N).get("on"):
        raise Bad("edge_off", "نودِ «{0}» لبهٔ روشن نیست — اول در «تنظیمات › CDN › CDNِ اختصاصی» روشنش کن",
                  "node '{0}' is not a live edge — turn it on under Settings › CDN › private CDN first", N["name"])
    return N


def _edge_ws_guards(d, cur):
    if (d.get("self_ech") if "self_ech" in d else cur.get("self_ech")):
        raise Bad("edge_vs_self_ech",
                  "لبهٔ اختصاصی و ECHِ خودمیزبان با هم روشن نمی‌شوند — یکی را انتخاب کن",
                  "a private-CDN edge and self-hosted ECH can't both be on — pick one")
    if (d.get("ws_pool") if "ws_pool" in d else cur.get("ws_pool")):
        raise Bad("edge_vs_pool",
                  "لبهٔ اختصاصی با استخرِ لبه جمع نمی‌شود — کلاینت فقط به همان لبه‌ها دیال می‌کند",
                  "a private-CDN edge doesn't combine with an edge pool — the client dials those edges only")
    if (d.get("ech") if "ech" in d else cur.get("ech")):
        raise Bad("edge_vs_cf_ech",
                  "لبهٔ اختصاصی ECHِ خودش را دارد؛ ECHِ کلودفلر را خاموش کن",
                  "a private-CDN edge brings its own ECH; turn Cloudflare ECH off")
    if str((d["edge_ip"] if "edge_ip" in d else cur.get("edge_ip")) or "").strip():
        raise Bad("edge_vs_edge_ip",
                  "با لبهٔ اختصاصی «آی‌پیِ لبه» را خالی بگذار — پنل خودش آی‌پی و پورتِ نودِ لبه را می‌گذارد",
                  "with a private-CDN edge leave the edge IP empty — the panel sets the edge node's IP and port itself")


def _edge_ws_name(e, have):
    old = have.get(e["node"])
    if old and old.get("inner"):
        return dict(e, inner=old["inner"], cert=old["cert"], key=old["key"])
    inner = "t%s.internal" % secrets.token_hex(6)
    return dict(e, inner=inner, **_gen_name_cert(inner))


def _edge_fields(d, cur, out, transport):
    edges = _edges_asked(d, cur)
    if not edges:
        return out
    if transport == "ws":
        _edge_ws_guards(d, cur)
        have = {e["node"]: e for e in cur.get("edges") or []}
        edges = [_edge_ws_name(e, have) for e in edges]
    out["edges"] = edges
    out["edge_rotate"] = _rotate_secs(_rotate_default(d, cur, "edge_rotate"),
                                      28800, tx("فاصلهٔ چرخشِ لبه", "edge rotation interval"))
    if transport == "ws":
        out["ws_host"] = edges[0]["inner"]
        _own_tls_into(out, d, cur, _cdn_carrier(d, cur))
    return out


def _edge_target(e, transport, srv_ip, cli_ip, port):
    ends = {"server": _cdn_public_ip(srv_ip), "client": cli_ip}
    if transport == "ws":
        ends["backend"] = "%s:%d" % (ends["server"], int(port))
    elif not _global_v4(cli_ip):
        raise Bad("edge_client_private",
                  "آی‌پیِ کلاینت ({0}) عمومی نیست و لبه نمی‌داند جواب را به کجا بفرستد — یک آی‌پیِ عمومی برای کلاینت انتخاب کن",
                  "the client IP ({0}) is not public, so the edge cannot tell where to send replies — pick a public client IP",
                  cli_ip or "?")
    return dict(ends, **_edge_fresh(transport, e, get_node(e["node"])))


def _edge_backend(extra, srv_ip, cli_ip):
    for e in extra.get("edges") or []:
        e.update(_edge_target(e, extra["transport"], srv_ip, cli_ip, extra.get("port")))


def _edge_wires(L, e=None):
    t = L.get("transport")
    if not t:
        wire = [NATIVE_PROTOS[L["type"]], 0] if L["type"] in NATIVE_PROTOS else [17, int(L["port"])]
        return wire, wire
    if t == "ws":
        return [6, int(e["front"][0].rpartition(":")[2]) if e else int(L["port"])], [6, int(L["port"])]
    if t != "raw":
        wire = [6 if t == "tcp" else 17, int(L["port"])]
        return wire, wire
    up, down = _raw_pair_of({}, L)
    port = RAW_FACADE_PORT[up] if L.get("raw_facade") else int(L.get("raw_port") or RAW_PORT_DEFAULT)

    def wire(profile, fixed):
        proto = (int(L.get("raw_proto") or 0) if profile == "bare" else 0) or CORE_RAW_PROFILE_PROTOS[profile]
        return [proto, port if fixed and profile in PORTED_RAW_PROFILES else 0]

    moving = bool(L.get("raw_sport_rotate"))
    return wire(up, not moving), wire(down, not moving and not L.get("raw_sport_random"))


def _edge_ends(L, side):
    return (L.get(side + "_ip_pool") if L.get("ip_rotate") else None) or [L[side + "_ip"]]


def _edge_keys(L):
    if any(L.get(k) for k in _RAW_DOWN_IPS):
        srv, cli = ("a", "b") if _srv_is_a(L) else ("b", "a")
        up, down = _edge_wires(L)
        return [(L[srv + "_ip"], L[cli + "_ip"], *up, "direct"),
                (L.get(cli + "_raw_down_ip") or L[cli + "_ip"],
                 L.get(srv + "_raw_down_ip") or L[srv + "_ip"], *down, "direct")]
    if not L.get("edges"):
        a, b = _edge_ends(L, "a"), _edge_ends(L, "b")
        clis, srvs = (b, a) if _srv_is_a(L) else (a, b)
        up, down = _edge_wires(L)
        return [k for srv in srvs for cli in clis
                for k in ((srv, cli, up[0], up[1], "direct"), (cli, srv, down[0], down[1], "direct"))]
    keys = []
    for e in L["edges"]:
        up, down = _edge_wires(L, e)
        ws = L["transport"] == "ws"
        for ip in (f.partition(":")[0] for f in e["front"]):
            keys.append((ip, e["client"], up[0], up[1], "front" if ws else e["server"]))
            keys.append((ip, e["server"], down[0], down[1], "front" if ws else e["client"]))
    return keys


def _edge_key_hit(a, b):
    return a[:3] == b[:3] and (not a[3] or not b[3] or a[3] == b[3]) and a[4] != b[4]


def _guard_edge_wires(src, lid, holder):
    mine = _edge_keys(src)
    with _reg_lock:
        stored = [(L.get("name"), _edge_keys(L)) for L in load_links() if L.get("id") != lid]
        for name, theirs in stored + list(_edge_wire_holds.values()):
            hit = next((a for a in mine for b in theirs if _edge_key_hit(a, b)), None)
            if hit:
                raise Bad("edge_wire_taken",
                          "روی آی‌پیِ لبهٔ {0} تونلِ «{1}» هم با پروتکلِ {2} از همین نود می‌گذرد و به مقصدِ دیگری می‌رود — لبه نمی‌تواند این دو را از هم جدا کند؛ آی‌پیِ لبه، پروفایل یا پورت را عوض کن",
                          "on edge IP {0} tunnel '{1}' also passes with protocol {2} from this node to another target — the edge "
                          "cannot tell them apart; change the edge IP, the profile or the port", hit[0], name, hit[2])
        _edge_wire_holds[holder] = (src.get("name"), mine)


_edge_holds = {}
_edge_wire_holds = {}
_edge_dying = set()


def _edge_saving(N):
    return Bad("edge_saving", "همین حالا تنظیماتِ لبهٔ «{0}» در حالِ ذخیره است — چند ثانیه بعد دوباره بزن",
               "the settings of edge '{0}' are being saved right now — try again in a few seconds", N["name"])


def _hold_edge(nid, holder):
    with _reg_lock:
        N = _edge_live(nid)
        if ("save", nid) in _edge_holds.get(nid, ()):
            raise _edge_saving(N)
        _edge_holds.setdefault(nid, set()).add(holder)


def _hold_edges(extra, holder):
    for e in extra.get("edges") or []:
        _hold_edge(e["node"], holder)


def _release_edges(holder):
    with _reg_lock:
        _edge_wire_holds.pop(holder, None)
        for nid in [nid for nid, holders in _edge_holds.items() if holder in holders]:
            _edge_holds[nid].discard(holder)
            if not _edge_holds[nid]:
                del _edge_holds[nid]


def _edge_not_end(extra, A, B):
    if {A["id"], B["id"]} & set(_edge_ids(extra)):
        raise Bad("edge_is_end",
                  "لبهٔ اختصاصی باید نودِ سومی باشد، نه یکی از دو سرِ همین تونل",
                  "the private-CDN edge must be a third node, not one of this tunnel's two ends")


def _direct_only(src):
    return src.get("cdn_uplink") == src.get("cdn_downlink") == "direct"


def _ws_fields(d, cur, ech_later):
    out = {}
    out["ws_port_roll"] = bool(d["ws_port_roll"] if "ws_port_roll" in d else cur.get("ws_port_roll"))
    _edge_fields(d, cur, out, "ws")
    if out.get("edges"):
        return out
    if (d.get("self_ech") if "self_ech" in d else cur.get("self_ech")):
        return _self_ech_fields(d, cur, out)
    direct_only = _direct_only({**cur, **d})
    if (d.get("ws_pool") if "ws_pool" in d else cur.get("ws_pool")):
        out.update(_ws_pool_fields(d, cur, direct_only))
        return out
    host = str((d["ws_host"] if "ws_host" in d else cur.get("ws_host")) or "").strip()
    if host and not re.match(r"^[A-Za-z0-9.-]{1,253}$", host):
        raise Bad("bad_ws_host", "دامنهٔ WebSocket (ws_host) نامعتبر است", "invalid WebSocket domain (ws_host)")
    if host:
        out["ws_host"] = host
    _ws_path_into(out, d, cur)
    tls = d.get("ws_tls") if ("ws_tls" in d) else cur.get("ws_tls")
    if bool(tls):
        if not host and not direct_only:
            raise Bad("wss_needs_host", "برای wss (TLS به CDN) باید دامنه (ws_host) را وارد کنی",
                      "wss (TLS to the CDN) needs a domain (ws_host)")
        out["ws_tls"] = True
    edge = str((d["edge_ip"] if "edge_ip" in d else cur.get("edge_ip")) or "").strip()
    if edge:
        eh, sep, ep = edge.rpartition(":")
        if not sep:
            eh = edge
        if not re.match(r"^[A-Za-z0-9.\-]{1,253}$", eh) or (sep and not ep.isdigit()):
            raise Bad("bad_edge_ip", "آدرسِ لبهٔ CDN (edge_ip) نامعتبر است — آی‌پی یا آی‌پی:پورت بنویس",
                      "invalid CDN edge address (edge_ip) — write an IP or IP:port")
        if sep:
            _edge_port_ok(int(ep), bool(out.get("ws_tls")))
        out["edge_ip"] = edge
    if out.get("ws_tls") and not edge and not direct_only:
        raise Bad("wss_needs_edge", "wss یعنی TLS روی لبهٔ CDN باز می‌شود، ولی «آی‌پیِ لبهٔ CDN» خالی است — "
                  "کلاینت مستقیم به خودِ سرور دیال می‌کند و هستهٔ سرور هیچ‌جا TLS را باز نمی‌کند، "
                  "پس تونل هرگز بالا نمی‌آید. آی‌پیِ لبه را بگذار یا wss را خاموش کن",
                  "wss means TLS ends at the CDN edge, but the edge IP is empty — the client dials the server "
                  "directly and the server core never ends TLS, so the tunnel never comes up. Set the edge IP or turn wss off")
    ech = d.get("ech") if ("ech" in d) else cur.get("ech")
    if ech:
        if not out.get("ws_tls"):
            raise Bad("ech_needs_wss", "ECH به wss نیاز دارد — اول wss (TLS به CDN) را روشن کن",
                      "ECH needs wss — turn wss (TLS to the CDN) on first")
        px = _ech_proxy_fields(d, cur, out)
        out["ech"] = True
        if not ech_later and not direct_only:
            cfg = _fetch_ech(host, px)
            known = _ech_known(cur)
            if not cfg and host.lower() not in known:
                raise Bad("ech_key_missing", "کلیدِ ECH برای «{0}» به دست نیامد — {1}", "no ECH key was found for '{0}' — {1}",
                          host, _ech_why(cfg))
            out["ws_ech"] = _ech_or_stored(host, cfg, known.get(host.lower()))
    cdn = _cdn_carrier(d, cur)
    if cdn != "ws":
        if cdn == "grpc" and not out.get("ws_tls"):
            raise Bad("grpc_needs_wss", "حاملِ grpc به wss نیاز دارد (برای HTTP/2 به لبه) — اول wss را روشن کن",
                      "the grpc carrier needs wss (for HTTP/2 to the edge) — turn wss on first")
        out["cdn_carrier"] = cdn
    ss = _sni_split_fields(d, cur, bool(out.get("ech")))
    if ss:
        if not out.get("ws_tls"):
            raise Bad("split_needs_wss", "تقسیمِ SNI به wss نیاز دارد — اول wss (TLS به CDN) را روشن کن",
                      "SNI splitting needs wss — turn wss (TLS to the CDN) on first")
        out.update(ss)
    return out


_IP4_RE = r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"
_DOMAIN_RE = r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+([A-Za-z]{2,}|xn--[A-Za-z0-9-]*[A-Za-z0-9])$"


def _rotate_default(d, cur, key):
    if key in d and d.get(key) is not None:
        return d[key]
    v = cur.get(key)
    return 600 if v is None else v


def _ws_pool_fields(d, cur, direct_only):
    def _list(key):
        return (d[key] if key in d else cur.get(key)) or []

    def _ip(x):
        h = x.rpartition(":")[0] if ":" in x else x
        p = x.rpartition(":")[2] if ":" in x else "443"
        if not re.match(_IP4_RE, h) or not (p.isdigit() and 1 <= int(p) <= 65535):
            raise Bad("bad_edge_ip", "آی‌پیِ لبهٔ نامعتبر (باید IPv4:port باشد؛ دامنه مجاز نیست — استخر مستقیم به آی‌پی وصل می‌شود): {0}",
                      "invalid edge IP (must be IPv4:port; no domain — the pool dials the IP directly): {0}", x)
        _edge_port_ok(int(p), True)
        return "%s:%s" % (h, p)

    def _ips(key):
        return list(dict.fromkeys(_ip(x) for x in (str(x).strip() for x in _list(key)) if x))

    def _hosts(key):
        seen, res = set(), []
        for x in _list(key):
            if isinstance(x, dict):
                x = x.get("host", "")
            x = str(x).strip().lower()
            if not x or x in seen:
                continue
            if not re.match(_DOMAIN_RE, x):
                raise Bad("bad_sni", "دامنهٔ (SNI) نامعتبر (باید یک دامنهٔ معتبر باشد): {0}",
                          "invalid domain (SNI) (must be a valid domain): {0}", x)
            seen.add(x)
            res.append(x)
        return res

    clean_ips, clean_hosts = _ips("ws_edge_ips"), _hosts("ws_edge_snis")
    if not clean_ips:
        raise Bad("pool_needs_ip", "استخر به حداقل یک آی‌پیِ لبه نیاز دارد", "the pool needs at least one edge IP")
    if not clean_hosts:
        raise Bad("pool_needs_sni", "استخر به حداقل یک دامنهٔ (SNI) نیاز دارد", "the pool needs at least one domain (SNI)")
    if len(clean_ips) < 2 and len(clean_hosts) < 2:
        raise Bad("pool_no_axis", "استخرِ لبه باید دستِ‌کم روی یک محور بچرخد — یا 2 آی‌پیِ لبه یا 2 دامنه",
                  "the edge pool must rotate on at least one axis — 2 edge IPs or 2 domains")
    if len(clean_ips) > 64 or len(clean_hosts) > 64:
        raise Bad("pool_too_big", "استخر خیلی بزرگ است (حداکثر 64)", "the pool is too large (at most 64)")
    raw_groups = (d["ws_edge_ip_groups"] if "ws_edge_ip_groups" in d else cur.get("ws_edge_ip_groups")) or {}
    if not isinstance(raw_groups, dict):
        raise Bad("bad_pool_groups", "ws_edge_ip_groups باید یک شیء باشد (آی‌پیِ لبه ← cf یا ar)",
                  "ws_edge_ip_groups must be an object (edge IP → cf or ar)")
    reg = _cdn_hosts()
    prov_of = {h: (reg.get(h) or {}).get("provider", "") for h in clean_hosts}
    ip_groups = _pool_groups({_ip(str(k).strip()): str(v or "") for k, v in raw_groups.items()}, clean_ips, prov_of)
    path = {}
    _ws_path_into(path, d, cur)
    ech_requested = bool(d.get("ech") if "ech" in d else cur.get("ech"))
    ech_on = ech_requested and not direct_only
    if ech_on:
        for prov in prov_of.values():
            if prov not in ("", "cf"):
                raise _cdn_no_ech(prov)
    _epx_store = {}
    _epx = _ech_proxy_fields(d, cur, _epx_store) if ech_on else ""
    ech_map = _fetch_ech_map(clean_hosts, _epx) if ech_on else {}
    known = _ech_known(cur)
    for h in clean_hosts:
        if ech_on and not ech_map.get(h) and h not in known:
            raise Bad("ech_key_missing", "کلیدِ ECH برای «{0}» به دست نیامد — {1}. استخر با ECH روشن ساخته نمی‌شود.",
                      "no ECH key was found for '{0}' — {1}. The pool is not built with ECH on.", h, _ech_why(ech_map.get(h)))
    snis = []
    for h in clean_hosts:
        ec = _ech_or_stored(h, ech_map.get(h), known.get(h)) if ech_on else ""
        snis.append({"host": h, "ech": ec, **({"group": prov_of[h]} if ip_groups else {})})
    res = {
        "ws_pool": True,
        "ws_tls": True,
        "ech": ech_requested,
        "cdn_carrier": _cdn_carrier(d, cur),
        "ws_edge_ips": clean_ips,
        **({"ws_edge_ip_groups": ip_groups} if ip_groups else {}),
        "ws_edge_snis": snis,
        "ws_rotate_secs": _rotate_secs(_rotate_default(d, cur, "ws_rotate_secs"), 28800, tx("فاصلهٔ چرخشِ لبه", "edge rotation interval")),
        "ws_pool_auto": bool(d["ws_pool_auto"] if "ws_pool_auto" in d else cur.get("ws_pool_auto", True)),
        **path,
    }
    res.update(_sni_split_fields(d, cur, ech_on))
    res.update(_epx_store)
    return res


def _pool_groups(raw, ips, prov_of):
    provs = sorted({p for p in prov_of.values() if p})
    if len(provs) < 2:
        return {}
    manual = next((h for h, p in prov_of.items() if not p), "")
    if manual:
        raise Bad("pool_mixed_manual", "این استخر دامنهٔ کلودفلر و ابرآروان را با هم دارد؛ «{0}» را پنل نساخته و معلوم نیست با آی‌پی‌های کدام CDN جفت شود — از «ساخت در CDN» بسازش یا از استخر بردارش",
                  "this pool has Cloudflare and ArvanCloud domains together; the panel did not make '{0}', so it is unknown which CDN's edge IPs it pairs with — make it under 'make in CDN' or take it out of the pool",
                  manual)
    groups = {ip: raw.get(ip, "") for ip in ips}
    loose = next((ip for ip, g in groups.items() if g not in provs), "")
    if loose:
        raise Bad("pool_ip_group", "در استخرِ دو CDN معلوم نیست آی‌پیِ لبهٔ {0} مالِ کلودفلر است یا ابرآروان — آن را در یکی از دو فهرست بگذار",
                  "in a two-CDN pool it is unknown whether edge IP {0} belongs to Cloudflare or ArvanCloud — put it in one of the two lists",
                  loose)
    empty = next((p for p in provs if p not in groups.values()), "")
    if empty:
        raise Bad("pool_group_no_ip", "دامنه‌های {0} در این استخر هیچ آی‌پیِ لبه‌ای ندارند — دستِ‌کم یک آی‌پیِ لبهٔ {0} اضافه کن",
                  "the {0} domains of this pool have no edge IP — add at least one {0} edge IP", CDN_NAMES[empty])
    return groups


def _create_family(d, ttype):
    if ttype != "core":
        return ttype
    transport = str(d.get("transport") or "udp").strip().lower()
    return _cdn_carrier(d, None) if transport == "ws" else transport


TID_HOLD = 1800
_tid_lock = threading.Lock()
_tid_busy = {}


def _tid_held():
    now = time.monotonic()
    with _tid_lock:
        for k in [k for k, v in _tid_busy.items() if v[1] <= now]:
            _tid_busy.pop(k, None)
        return set(_tid_busy)


def _tid_reserve(tid, owner):
    now = time.monotonic()
    with _tid_lock:
        cur = _tid_busy.get(tid)
        if cur and cur[1] > now:
            return False
        _tid_busy[tid] = (owner, now + TID_HOLD)
        return True


def _tid_free(owner):
    with _tid_lock:
        for k in [k for k, v in _tid_busy.items() if v[0] == owner]:
            _tid_busy.pop(k, None)


def api_create_tunnel(d):
    d = d or {}
    A, B = get_node(d.get("a_node")), get_node(d.get("b_node"))
    ttype = str(d.get("type") or "")

    def build(h):
        try:
            with _PairLock(d.get("a_node"), d.get("b_node")):
                return _create_tunnel_impl(d, h)
        finally:
            _tid_free(h["key"])
            _name_free(h["key"])
            _release_proxies(h["key"])
            _release_edges(h["key"])

    return act_start("new:" + secrets.token_hex(4), build,
                     target="%s ↔ %s" % ((A or {}).get("name", "?"), (B or {}).get("name", "?")),
                     page="core" if ttype == "core" else "tunnels",
                     ttype=_create_family(d, ttype), more={"name": "", "link": ""},
                     resources=[n["id"] for n in (A, B) if n], action="createLink")


RAW_DPORTS_MAX = 16
RAW_BAND_MIN_LO = 1024
RAW_BAND_MIN_SPAN = 100
RAW_SPROT_MAX = 60
PORT_TRIES_MAX = 60


RAW_FACADE_PORT = {"udp": 53, "tcp": 80}
_SHAPE_RAW_PORTED = ("raw_port", "raw_sport", "raw_sport_rotate", "conntrack_bypass")
_SHAPE_RAW_UP_PORTED = ("raw_sport_random", "raw_dports")
_SHAPE_TCP_ONLY = ("cover", "cover_sni")
_SHAPE_WS_ONLY = ("ws_host", "ws_path", "ws_tls", "cdn_carrier", "ech", "ws_ech", "ech_proxy",
                  "ech_proxy_id", "edge_ip", "ws_pool", "ws_edge_ips", "ws_edge_ip_groups", "ws_edge_snis", "ws_pool_auto",
                  "ws_rotate_secs", "ws_port_roll", "sni_split", "split_pos", "sni_mode", "split_ttl",
                  "self_ech", "ech_public", "self_ech_mat",
                  "http_up_workers", "http_up_batch_kb", "http_up_rate", "http_streams", "http_direct_return", "http_direct_upload", "cdn_download_mode", "cdn_uplink", "cdn_downlink")
_SHAPE_DATAGRAM = ("fec", "fec_data", "fec_parity")
_SHAPE_DESYNC = ("fake_desync", "fake_count", "fake_mode")


def _shape_consumes(key, transport, profile, srand, moving, dsmode, down):
    pair = (profile, down)
    ported = transport == "raw" and any(p in PORTED_RAW_PROFILES for p in pair)
    if key == "fake_ttl":
        return transport in DESYNC_TRANSPORTS and not (transport == "raw" and dsmode == "badsum")
    if key in _SHAPE_RAW_PORTED:
        return ported
    if key in _SHAPE_RAW_UP_PORTED:
        return transport == "raw" and profile in PORTED_RAW_PROFILES
    if key == "raw_proto":
        return transport == "raw" and "bare" in pair
    if key in ("raw_profile", "raw_profile_down") or key in _RAW_DOWN_IPS:
        return transport == "raw"
    if key == "raw_gre_ptype":
        return transport == "raw" and profile == "gre"
    if key == "raw_gre_ptype_down":
        return transport == "raw" and down == "gre"
    if key == "raw_facade":
        return transport == "raw" and profile == down and profile in RAW_FACADE_PORT
    if key in _SHAPE_TCP_ONLY:
        return transport == "tcp"
    if key in _SHAPE_WS_ONLY:
        return transport == "ws"
    if key in _SHAPE_DATAGRAM:
        return transport in DATAGRAM_TRANSPORTS
    if key in _SHAPE_DESYNC:
        return transport in DESYNC_TRANSPORTS
    if key in ("sport_lo", "sport_hi"):
        return (ported and moving) if transport == "raw" else transport in PORT_RUNG_TRANSPORTS
    if key == "port_tries":
        return (ported and srand) if transport == "raw" else transport in PORT_RUNG_TRANSPORTS
    if key in _ROTATION_KEYS:
        return transport in DIRECT_TRANSPORTS
    return True


def _shape_of(d, cur):
    transport = str(d.get("transport") or cur.get("transport") or "udp").strip().lower()
    profile, down = _raw_pair_of(d, cur)
    ported = profile in PORTED_RAW_PROFILES or down in PORTED_RAW_PROFILES
    if "raw_sport_random" in d:
        srand = bool(d["raw_sport_random"])
    else:
        srand = bool(cur.get("raw_sport_random")) and profile in PORTED_RAW_PROFILES
    if "raw_sport_rotate" in d:
        rot = bool(d["raw_sport_rotate"])
    else:
        rot = bool(cur.get("raw_sport_rotate")) and ported
    dsmode = str((d.get("fake_mode") if "fake_mode" in d else cur.get("fake_mode")) or "ttl").strip().lower()
    return transport, profile, srand, srand or rot, dsmode, down


def _raw_pair_of(d, cur):
    profile = str(d.get("raw_profile") or cur.get("raw_profile") or "bare").strip().lower()
    down = d["raw_profile_down"] if "raw_profile_down" in d else cur.get("raw_profile_down")
    return profile, str(down or profile).strip().lower()


def _carried(cur, shape):
    return {k: v for k, v in cur.items() if _shape_consumes(k, *shape)}


def _needs_tunnel_port(ttype, d, cur):
    if ttype in ("l2tpv3", "fou"):
        return True
    return ttype == "core" and _shape_of(d, cur)[0] != "raw"


def _gre_ptype_fields(d, cur, profile, down):
    ce = {}
    for key, sent, way in (("raw_gre_ptype", profile, "آپلود"), ("raw_gre_ptype_down", down, "دانلود")):
        ptype = _int_in((d[key] if key in d else cur.get(key)) or 0, 0, 0xFFFF,
                        Bad("bad_gre_ptype", "ptype باید عددی بینِ 0 تا 65535 باشد", "{0} must be a number from 0 to 65535", key))
        if ptype and sent != "gre":
            raise Bad("gre_ptype_needs_gre", "ptypeِ {0} فقط وقتی معنا دارد که پروفایلِ {0} gre باشد",
                      "{1} needs the gre profile in its direction", way, key)
        if ptype:
            ce[key] = ptype
    return ce


def _core_extra(d, cur, a_ip, b_ip, a_ips, b_ips, new=False, ech_later=False):
    shape = _shape_of(d, cur)
    transport, profile, _, _, _, down = shape
    cur = _carried(cur, shape)
    ce = {}
    cipher = str(d.get("cipher") or cur.get("cipher") or "auto").strip().lower()
    if cipher not in CORE_CIPHERS:
        raise Bad("bad_cipher", "روشِ رمزنگاری نامعتبر است", "invalid cipher")
    ce["cipher"] = cipher
    if cipher != "none":
        ce["psk"] = cur.get("psk") or secrets.token_hex(32)
    if transport not in CORE_TRANSPORTS:
        raise Bad("bad_transport", "حاملِ اتصال نامعتبر است", "invalid carrier")
    ce["transport"] = transport
    if transport == "raw":
        if cipher == "none":
            raise Bad("raw_needs_cipher", "حاملِ raw به رمزنگاری نیاز دارد (رمز را «بدونِ رمز» نگذار)",
                      "the raw carrier needs encryption (do not set the cipher to none)")
        if profile not in CORE_RAW_PROFILES or down not in CORE_RAW_PROFILES:
            raise Bad("bad_raw_profile", "پروفایلِ raw نامعتبر است", "invalid raw profile")
        ce["raw_profile"] = profile
        if down != profile:
            ce["raw_profile_down"] = down
        ce.update(_gre_ptype_fields(d, cur, profile, down))
        ported = profile in PORTED_RAW_PROFILES or down in PORTED_RAW_PROFILES
        pair_name = profile if down == profile else profile + "/" + down
        try:
            _rp = int((d["raw_proto"] if "raw_proto" in d else cur.get("raw_proto")) or 0)
        except (TypeError, ValueError):
            _rp = 0
        if "bare" in (profile, down) and _rp:
            _check_raw_proto(_rp)
            ce["raw_proto"] = _rp
        try:
            _rport = int((d["raw_port"] if "raw_port" in d else cur.get("raw_port")) or 0)
        except (TypeError, ValueError):
            _rport = 0
        if _rport and ported:
            if not 1 <= _rport <= 65535:
                raise Bad("bad_raw_port", "پورتِ حامل باید بینِ 1 تا 65535 باشد", "the carrier port must be from 1 to 65535")
            ce["raw_port"] = _rport
        elif _rport and "raw_port" in d:
            raise Bad("raw_port_not_allowed", "«پورتِ حامل» فقط برای پروفایلِ udp و tcp و sctp است؛ «{0}» هیچ پورتی جعل نمی‌کند",
                      "raw_port is only for the udp, tcp and sctp profiles; '{0}' fakes no port", pair_name)
        _srand_req, _rsport_req = "raw_sport_random" in d, "raw_sport" in d
        _srand = bool(d["raw_sport_random"] if _srand_req else cur.get("raw_sport_random"))
        try:
            _rsport = int((d["raw_sport"] if _rsport_req else cur.get("raw_sport")) or 0)
        except (TypeError, ValueError):
            _rsport = 0
        if _srand and _rsport and _srand_req and _rsport_req:
            raise Bad("sport_conflict", "«پورتِ مبدأ» یا ثابت است یا چرخان — هر دو با هم نمی‌شود",
                      "the source port is either fixed or random — not both")
        if _rsport_req and _rsport and not _srand_req:
            _srand = False
        if _srand_req and _srand and not _rsport_req:
            _rsport = 0
        if _srand and profile not in PORTED_RAW_PROFILES:
            raise Bad("raw_sport_not_allowed", "«پورتِ مبدأِ چرخان» پورتِ مبدأِ بسته‌های کلاینت را عوض می‌کند، پس پروفایلِ آپلود باید udp یا tcp یا sctp باشد؛ «{0}» هیچ پورتی جعل نمی‌کند",
                      "raw_sport_random re-draws the client's source port, so the upload profile must be udp, tcp or sctp; '{0}' fakes no port", profile)
        if ported:
            if _srand:
                ce["raw_sport_random"] = True
            elif _rsport:
                if not 1 <= _rsport <= 65535:
                    raise Bad("bad_raw_sport", "پورتِ مبدأ باید بینِ 1 تا 65535 باشد", "the source port must be from 1 to 65535")
                ce["raw_sport"] = _rsport
        else:
            if _rsport and _rsport_req:
                raise Bad("raw_sport_not_allowed", "«پورتِ مبدأ» فقط برای پروفایلِ udp و tcp و sctp است؛ «{0}» هیچ پورتی جعل نمی‌کند",
                          "raw_sport is only for the udp, tcp and sctp profiles; '{0}' fakes no port", pair_name)
        try:
            _rrot = int((d["raw_sport_rotate"] if "raw_sport_rotate" in d else cur.get("raw_sport_rotate")) or 0)
        except (TypeError, ValueError):
            _rrot = 0
        if ported:
            if _rrot:
                if not 1 <= _rrot <= RAW_SPROT_MAX:
                    raise Bad("bad_sport_rotate", "«چرخشِ پورتِ مبدأ» باید بینِ 1 تا {0} باشد (هر چند پکت یک پورتِ تازه؛ زیرِ سقفِ per-tuple میدل‌باکس)",
                              "raw_sport_rotate must be from 1 to {0} (a fresh port every few packets; under the middlebox per-tuple cap)",
                              RAW_SPROT_MAX)
                if _srand or _rsport:
                    raise Bad("sport_conflict", "«چرخشِ پورتِ مبدأ» پورت را مدام عوض می‌کند، پس با «پورتِ مبدأِ ثابت» یا «رندومِ واکنشی» جمع نمی‌شود",
                              "raw_sport_rotate keeps changing the port, so it does not combine with a fixed or random source port")
                ce["raw_sport_rotate"] = _rrot
                try:
                    _rdp = int((d["raw_dports"] if "raw_dports" in d else cur.get("raw_dports")) or 0)
                except (TypeError, ValueError):
                    _rdp = 0
                if _rdp:
                    if profile not in PORTED_RAW_PROFILES:
                        raise Bad("dports_need_upload", "«چند پورتِ مقصد» پورتِ مقصدِ بسته‌های کلاینت را پخش می‌کند، پس پروفایلِ آپلود باید udp یا tcp یا sctp باشد؛ «{0}» هیچ پورتی جعل نمی‌کند",
                                  "raw_dports spreads the client's destination port, so the upload profile must be udp, tcp or sctp; '{0}' fakes no port", profile)
                    if not 1 <= _rdp <= RAW_DPORTS_MAX:
                        raise Bad("bad_raw_dports", "«چند پورتِ مقصد» باید بینِ 1 تا {0} باشد",
                                  "raw_dports must be from 1 to {0}", RAW_DPORTS_MAX)
                    ce["raw_dports"] = _rdp
            elif _sint(d.get("raw_dports")):
                raise Bad("dports_need_rotate", "«چند پورتِ مقصد» بدونِ «چرخشِ پورتِ مبدأ» بی‌اثر است — با مبدأِ ثابت هر پکت باز هم در همان سطلِ میدل‌باکس می‌افتد. اول چرخش را روشن کن",
                          "raw_dports has no effect without raw_sport_rotate — with a fixed source every packet still lands "
                          "in the same middlebox bucket. Turn rotation on first")
        elif _rrot and "raw_sport_rotate" in d:
            raise Bad("raw_sport_not_allowed", "«چرخشِ پورتِ مبدأ» فقط برای پروفایلِ udp و tcp و sctp است؛ «{0}» هیچ پورتی جعل نمی‌کند",
                      "raw_sport_rotate is only for the udp, tcp and sctp profiles; '{0}' fakes no port", pair_name)
        if "conntrack_bypass" in d:
            _ctb = bool(d["conntrack_bypass"])
        else:
            had = (cur.get("raw_profile"), cur.get("raw_profile_down") or cur.get("raw_profile"))
            _ctb = bool(cur.get("conntrack_bypass")) or any(
                p in CTB_DEFAULT_PROFILES and p not in had for p in (profile, down))
        if _ctb:
            if not ported:
                raise Bad("conntrack_not_allowed", "«رد شدن از conntrack» فقط برای پروفایلِ udp و tcp و sctp معنا دارد؛ «{0}» به‌ازای هر پکت جریانِ تازه نمی‌سازد",
                          "conntrack_bypass only makes sense for the udp, tcp and sctp profiles; '{0}' does not open a new flow per packet",
                          pair_name)
            ce["conntrack_bypass"] = True
        _fac = bool(d["raw_facade"]) if "raw_facade" in d else bool(cur.get("raw_facade"))
        if _fac:
            if profile != down or profile not in RAW_FACADE_PORT:
                raise Bad("facade_bad_profile",
                          "«استتار» در هر دو جهت udp را شبیهِ DNS و tcp را شبیهِ HTTP می‌کند، پس آپلود و دانلود باید هر دو udp یا هر دو tcp باشند؛ «{0}» این‌طور نیست",
                          "the facade dresses udp as DNS and tcp as HTTP in both directions, so upload and download must both be udp or both tcp; '{0}' is not", pair_name)
            if ce.get("raw_port") or ce.get("raw_dports"):
                raise Bad("facade_port",
                          "«استتار» پورتِ مقصد را خودش می‌گذارد (udp روی 53، tcp روی 80)، پس «پورتِ حامل» و «چند پورتِ مقصد» با آن خالی بمانند",
                          "the facade sets the destination port itself (udp on 53, tcp on 80), so leave raw_port and raw_dports empty with it")
            ce["raw_facade"] = True
    if transport == "ws":
        ce.update(_ws_fields(d, cur, ech_later))
        split_ok = ce.get("ws_tls") and not (ce.get("self_ech") or ce.get("edges"))
        paths = tuple(d.get(k, cur.get(k) if split_ok else None) for k in ("cdn_uplink", "cdn_downlink"))
        has_paths = any(path is not None for path in paths)
        if has_paths and any(path not in ("direct", "stream", "chunked") for path in paths):
            raise Bad("bad_cdn_paths", "مسیر آپلود و دانلود را مشخص کنید.")
        shared = paths != ("stream", "stream") if has_paths else d.get("http_direct_return", split_ok and cur.get("http_direct_return"))
        if shared:
            if not split_ok or cipher == "none":
                raise Bad("bad_http_direct_return", "مسیر مستقیم به رمزنگاری تونل و اتصال امن به لبهٔ CDN نیاز دارد.")
            ce["http_direct_return"] = True
            if has_paths:
                ce["cdn_uplink"], ce["cdn_downlink"] = paths
            elif d.get("http_direct_upload", cur.get("http_direct_upload")):
                ce["http_direct_upload"] = True
                mode = d.get("cdn_download_mode", cur.get("cdn_download_mode"))
                if mode is None:
                    mode = "chunked" if ce.get("cdn_carrier") == "http" else "stream"
                if mode not in ("stream", "chunked"):
                    raise Bad("bad_cdn_download_mode", "روش دانلود از شبکهٔ توزیع محتوا نامعتبر است.")
                ce["cdn_download_mode"] = mode
    else:
        _edge_fields(d, cur, ce, transport)
    ce.update(_cdn_shape_fields(d, cur, ce, transport))
    ce.update(_fec_fields(d, transport, cur))
    ce.update(_workers_field(d, bool(ce.get("fec")), cur))
    ce.update(_desync_fields(d, shape, cur, ce.get("cdn_carrier", "ws") != "ws"))
    if (bool(d.get("obfs")) if "obfs" in d else (cipher != "none" if new else bool(cur.get("obfs")))):
        if cipher == "none":
            raise Bad("obfs_needs_cipher", "استتار به رمزنگاری نیاز دارد (رمز را «بدونِ رمز» نگذار)",
                      "obfuscation needs encryption (do not set the cipher to none)")
        ce["obfs"] = True
    cover = (bool(d.get("cover")) if "cover" in d else bool(cur.get("cover"))) and transport == "tcp"
    if cover and cipher == "none":
        raise Bad("cover_needs_cipher", "پوششِ TLS به رمزنگاری نیاز دارد (رمز را «بدونِ رمز» نگذار)",
                  "the TLS cover needs encryption (do not set the cipher to none)")
    cover_sni = str((d["cover_sni"] if "cover_sni" in d else cur.get("cover_sni")) or "").strip()
    if cover_sni and not re.match(r"^[A-Za-z0-9.-]{1,253}$", cover_sni):
        raise Bad("bad_cover_sni", "دامنهٔ نمایشی (SNI) نامعتبر است", "invalid cover domain (SNI)")
    if cover and not cover_sni:
        raise Bad("cover_needs_sni", "برای پوششِ TLS باید دامنهٔ نمایشی (SNI) را وارد کنی", "the TLS cover needs a cover domain (SNI)")
    if cover:
        ce["cover"] = True
        ce["cover_sni"] = cover_sni
    try:
        _blo = int((d["sport_lo"] if "sport_lo" in d else cur.get("sport_lo")) or 0)
        _bhi = int((d["sport_hi"] if "sport_hi" in d else cur.get("sport_hi")) or 0)
    except (TypeError, ValueError):
        _blo = _bhi = 0
    if (_blo or _bhi) and not _shape_consumes("sport_lo", *shape):
        _blo = _bhi = 0
    if _blo or _bhi:
        if not (RAW_BAND_MIN_LO <= _blo <= _bhi <= 65535):
            raise Bad("bad_sport_band", "«بازهٔ پورتِ مبدأ» باید دو پورتِ بینِ {0} تا 65535 باشد و ابتدایش از انتهایش کوچک‌تر — زیرِ {0} پورتِ ممتاز است و هیچ حاملی دلیلی برای ادعای آن ندارد",
                      "the source port band must be two ports from {0} to 65535, low before high — below {0} ports are "
                      "privileged and no carrier has a reason to claim them", RAW_BAND_MIN_LO)
        if _bhi - _blo + 1 < RAW_BAND_MIN_SPAN:
            raise Bad("bad_sport_band", "«بازهٔ پورتِ مبدأ» دستِ‌کم باید {0} پورت پهنا داشته باشد؛ باریک‌تر از آن یعنی پورتِ ثابت با چند قدمِ اضافه",
                      "the source port band must be at least {0} ports wide; narrower is a fixed port with extra steps",
                      RAW_BAND_MIN_SPAN)
        ce["sport_lo"], ce["sport_hi"] = _blo, _bhi
    try:
        _ptries = int((d["port_tries"] if "port_tries" in d else cur.get("port_tries")) or 0)
    except (TypeError, ValueError):
        _ptries = 0
    if _ptries and (not _shape_consumes("port_tries", *shape) or (transport == "ws" and not ce.get("ws_port_roll"))):
        _ptries = 0
    if _ptries:
        if not 1 <= _ptries <= PORT_TRIES_MAX:
            raise Bad("bad_port_tries", "تعدادِ قرعهٔ پورتِ مبدأ باید بینِ 1 تا {0} باشد",
                      "port_tries must be from 1 to {0}", PORT_TRIES_MAX)
        ce["port_tries"] = _ptries
    if (bool(d.get("gso")) if "gso" in d else (new or bool(cur.get("gso")))):
        ce["gso"] = True
    if transport in DIRECT_TRANSPORTS and bool(d["ip_rotate"] if "ip_rotate" in d else cur.get("ip_rotate")):
        if ce.get("edges"):
            raise Bad("edge_vs_rotate",
                      "با لبهٔ اختصاصی کلاینت بینِ آی‌پی‌های لبه می‌چرخد؛ «چرخشِ آی‌پی» را خاموش کن",
                      "with a private-CDN edge the client rotates across the edge IPs; turn IP rotation off")
        ap = _pool_with(a_ip, d["a_ip_pool"] if "a_ip_pool" in d else cur.get("a_ip_pool"), a_ips)
        bp = _pool_with(b_ip, d["b_ip_pool"] if "b_ip_pool" in d else cur.get("b_ip_pool"), b_ips)
        if len(ap) >= 2 or len(bp) >= 2:
            ce["ip_rotate"] = True
            ce["a_ip_pool"], ce["b_ip_pool"] = ap, bp
            ce["rotate_secs"] = _rotate_secs(_rotate_default(d, cur, "rotate_secs"),
                                             86400, tx("فاصلهٔ چرخش", "rotation interval"))
    if transport == "raw":
        for key, base, ips in zip(_RAW_DOWN_IPS, (a_ip, b_ip), (a_ips, b_ips)):
            ip = d.get(key, cur.get(key)) or ""
            if ip and ip != base:
                if not isinstance(ip, str) or not is_ipv4(ip) or ip not in ips:
                    raise Bad("bad_raw_down_ip", "آی‌پی دانلود روی نود انتخاب‌شده پیدا نشد.")
                if ce.get("edges") or ce.get("ip_rotate"):
                    raise Bad("raw_down_fixed", "برای انتخاب آی‌پی ثابت هر جهت، چرخش آی‌پی و مسیر لبه را خاموش کن.")
                ce[key] = ip
        if (ce.get("a_raw_down_ip") or a_ip) == (ce.get("b_raw_down_ip") or b_ip):
            raise Bad("bad_raw_down_ip", "مبدأ و مقصد دانلود باید دو آی‌پی متفاوت باشند.")
    server_side = d.get("server_side") if d.get("server_side") in ("a", "b") else (cur.get("server_side") or "a")
    return ce, server_side


CREATE_STEPS = 4
_STEP_READ = tx("خواندنِ وضعیتِ دو نود", "reading both nodes")


def _step_build(N):
    return tx("ساخت روی نودِ «{0}»", "building on node '{0}'", N["name"])


def _node_failed(N, r, tail=""):
    return Bad("node_failed", "نودِ «{0}»: {1}{2}", "node '{0}': {1}{2}", N["name"], r.get("error"), tail)


def _tunnel_type(d):
    if d["type"] not in TYPES:
        raise Bad("bad_type", "نوعِ تونل نامعتبر است", "invalid tunnel type")
    return d["type"]


def _distinct_ends(A, B):
    if A["id"] == B["id"]:
        raise Bad("same_node", "دو سرِ تونل باید دو نودِ متفاوت باشند", "the two ends of a tunnel must be two different nodes")


def _want_ip(d, key, N, ips):
    want = str(d.get(key) or "").strip()
    if want and want not in ips:
        raise Bad("ip_not_on_node", "آی‌پیِ «{0}» روی نودِ «{1}» نیست", "IP '{0}' is not on node '{1}'", want, N["name"])
    return want


def _pick_ip(want, stored, ips):
    return want or (stored if stored in ips else (ips[0] if ips else None))


def _subnet_prefix(d):
    s = str(d.get("subnet") or "").strip()
    if s and "/" not in s:
        raise Bad("subnet_needs_prefix", "سابنت باید پیشوند داشته باشد — مثلاً 192.168.9.0/24",
                  "the subnet needs a prefix — for example 192.168.9.0/24")


def _create_tunnel_impl(d, h):
    act_step(h, _STEP_READ, 0, CREATE_STEPS)
    _require(d, ["a_node", "b_node", "type"])
    A, B = get_node(d["a_node"]), get_node(d["b_node"])
    if not A or not B:
        raise _no_node()
    _distinct_ends(A, B)
    ttype = _tunnel_type(d)
    if ttype == "core":
        _gate_ready(False)
    pa, pb = _ping_both(A, B)
    a_ips = _flat_ips(pa)
    b_ips = _flat_ips(pb)
    want_a, want_b = _want_ip(d, "a_ip", A, a_ips), _want_ip(d, "b_ip", B, b_ips)
    a_ip = want_a or (a_ips[0] if a_ips else None)
    b_ip = want_b or (b_ips[0] if b_ips else None)
    _guard_ends(A, B, a_ip, b_ip, ttype)
    la = node_call(A, "list", "GET", timeout=30)
    lb = node_call(B, "list", "GET", timeout=30)
    if la.get("configs") is None or lb.get("configs") is None:
        raise Bad("node_list_failed", "فهرستِ تونل‌های یک نود خوانده نشد (مشغول یا قطع) — برای جلوگیری از تداخلِ شناسه متوقف شد",
                  "a node's tunnel list could not be read (busy or down) — stopped to avoid an id clash")
    used = {int(x["tunnel_id"]) for x in load_links() if str(x.get("tunnel_id", "")).isdigit()}
    for L in (la, lb):
        for c in L.get("configs", []):
            try:
                used.add(int(c.get("id")))
            except Exception:
                pass
    used |= _tid_held()
    _cap = (TID_MAX if ttype == "sit" or str(d.get("subnet") or "").strip()
            else subnet_cap(d.get("subnet_base")))
    id_bad = Bad("tunnel_id_range", "شناسهٔ تونل خارج از محدوده است ({0} تا {1})",
                 "the tunnel id is out of range ({0} to {1})", TID_MIN, _cap)
    explicit = _int_or(d.get("id") or 0, id_bad)
    if explicit and not TID_MIN <= explicit <= _cap:
        raise id_bad
    if explicit and explicit in used:
        raise Bad("tunnel_id_taken", "شناسهٔ {0} از قبل روی این فلیت استفاده شده است",
                  "id {0} is already used on this fleet", explicit)
    tid = explicit or next((i for i in range(TID_MIN, _cap + 1) if i not in used), 0)
    if not tid:
        raise Bad("no_free_id", "شناسهٔ آزادی در این بازه نمانده است ({0} تونل می‌گیرد)؛ "
                  "بازهٔ بزرگ‌تری انتخاب کن یا سابنت را دستی بده",
                  "no free id is left in this range (it takes {0} tunnels); pick a larger range or give the subnet by hand",
                  _cap)
    if not _tid_reserve(tid, h["key"]):
        raise Bad("tunnel_id_busy", "شناسهٔ {0} همین الان دارد روی جفتِ دیگری ساخته می‌شود — "
                  "چند لحظه بعد دوباره بزن",
                  "id {0} is being built on another pair right now — try again in a moment", tid)
    _subnet_prefix(d)
    subnet = norm_subnet(ttype, tid, d.get("subnet"), d.get("subnet_base"))
    name = tunnel_name(ttype, tid)
    _name_hold(h["key"], (A["id"], B["id"]), name)
    with _act_lock:
        h["name"] = name
    _guard_subnet_overlap(A, B, subnet)
    _guard_addr_on_another_iface(pa, pb, A, B, subnet, {name})
    extra = {}
    if _needs_tunnel_port(ttype, d, {}):
        port = _int_in(d.get("port") or 0, 0, 65535, _bad_tunnel_port()) or free_tunnel_port()
        extra["port"] = port
    if ttype == "vxlan":
        port = _int_in(d.get("port") or VXLAN_PORT, 1, 65535, _bad_tunnel_port())
        extra["port"] = port
    if ttype == "ipsec":
        extra["psk"] = secrets.token_hex(32)
    server_side = None
    want = None
    rid = secrets.token_hex(6)
    if ttype == "core":
        d, want = _cdn_prepare(d, None)
        ce, server_side = _core_extra(d, {}, a_ip, b_ip, a_ips, b_ips, new=True, ech_later=bool(want))
        extra.update(ce)
        _edge_not_end(extra, A, B)
        _hold_edges(extra, h["key"])
        if extra.get("ech_proxy"):
            _hold_proxy(extra["ech_proxy_id"], h["key"])
        if server_side == "a":
            with _act_lock:
                h["target"] = "%s ↔ %s" % (B["name"], A["name"])
    _guard_server_ports(ttype, extra, server_side, A, B, a_ip, b_ip)
    srv_ip = a_ip if server_side == "a" else b_ip
    _edge_backend(extra, srv_ip, b_ip if server_side == "a" else a_ip)
    _guard_edge_wires(dict(extra, a_ip=a_ip, b_ip=b_ip, server_side=server_side, name=name, type=ttype), rid, h["key"])
    wants = [want] if want else _cdn_pool_wants(extra)
    _cdn_check(wants, extra, srv_ip, rid)
    cdn = _cdn_new_state(wants, extra, srv_ip, None)
    early = bool(want and extra.get("ech"))
    steps, at = CREATE_STEPS + (2 if early else 1 if wants or extra.get("edges") else 0), 2 if early else 0
    jr = _CdnJournal(h)
    with _cdn_hold(wants, rid, jr, early):
        if early:
            cdn = _cdn_first(h, name, cdn, extra, jr, steps, {})
        node_extra = _node_extra(extra)
        a_body = {"type": ttype, "self_ip": a_ip, "peer_ip": b_ip, "subnet": subnet, "id": tid, "name": name,
                  "host": overlay_host(ttype, server_side, True), **node_extra}
        b_body = {"type": ttype, "self_ip": b_ip, "peer_ip": a_ip, "subnet": subnet, "id": tid, "name": name,
                  "host": overlay_host(ttype, server_side, False), **node_extra}
        if ttype == "core":
            a_body["role"] = "server" if server_side == "a" else "client"
            b_body["role"] = "server" if server_side == "b" else "client"
            _core_rotation_bodies(extra, a_body, b_body)
            _self_ech_bodies(extra, a_body, b_body)
            _edge_bodies(extra, a_body, b_body)
            _core_end_bodies(extra, a_body, b_body)
            _apply_core_tuning(a_body, b_body)
        _apply_probe_tuning(a_body, b_body)
        _tf_forget(A["id"], [name])
        _tf_forget(B["id"], [name])
        act_step(h, _step_build(A), 1 + at, steps)
        ra = _node_tunnel(A, a_body)
        if not ra.get("ok"):
            tail = _drop_tunnel_from([A], name)
            raise _node_failed(A, ra, tail)
        try:
            act_step(h, _step_build(B), 2 + at, steps, more=False)
        except ActCancelled:
            _drop_tunnel_from([A], name)
            raise
        rb = _node_tunnel(B, b_body)
        if not rb.get("ok"):
            tail = _drop_tunnel_from(_node_set(A, B), name)
            raise _node_failed(B, rb, tail or _HALF_UNDONE)
        act_step(h, tx("ثبتِ تونل", "saving the tunnel"), 3 + at, steps, stop=False)
        rec = {"id": rid, "name": name, "type": ttype, "subnet": subnet,
               "tunnel_id": tid, "a_node": A["id"], "a_name": A["name"], "a_ip": a_ip,
               "b_node": B["id"], "b_name": B["name"], "b_ip": b_ip,
               **extra, **({"server_side": server_side} if ttype == "core" else {}),
               **({"cdn": cdn} if cdn else {})}
        try:
            with _reg_lock, _pending_lock, store_tx() as t:
                t.put(_LINKS, rec)
                for host, val in _cdn_owned(cdn, rid).items():
                    t.cdn_host(host, val)
                for nid in {A["id"], B["id"]}:
                    cur = _M.pending.get(nid, ())
                    if name in cur:
                        t.pending(nid, [x for x in cur if x != name])
        except StoreUnknown as e:
            jr.keep()
            _refresh_cache([A["id"], B["id"]])
            raise Bad("save_unknown", "تونل روی هر دو نود ساخته شد ولی {0} — برای همین برچیده نشد. اگر بعداً در فهرست نبود، "
                      "داشبورد هشدار می‌دهد که روی نود هست ولی در پنل ثبت نیست و همان‌جا «پاک کن» را می‌زنی",
                      "the tunnel was built on both nodes but {0} — so it was not torn down. If it is missing from the list "
                      "later, the dashboard reports it as unregistered and you can delete it with stray-del", _why(e)) from None
        except Exception as e:
            tail = _drop_tunnel_from(_node_set(A, B), name)
            raise Bad("save_failed", "ذخیرهٔ رکوردِ لینک شکست خورد{0} ({1})", "saving the link record failed{0} ({1})",
                      tail or _HALF_UNDONE, tx_cut(_why(e), 80))
    with _act_lock:
        h["link"] = rec["id"]
    _refresh_cache([A["id"], B["id"]])
    note = ""
    if extra.get("edges"):
        act_step(h, _EDGE_STEP, 4, steps, stop=False)
        tail = _edge_sync(*_edge_ids(extra))
        note = tx_join("", [tx("تونل ساخته شد", "the tunnel was built"), tail]) if tail else ""
    if wants and not early:
        _cdn_step(h, _cdn_where(wants), 4, steps)
        note = _cdn_outcome(tx("تونل ساخته شد", "the tunnel was built"), *_cdn_sync_link(rid, h))
    return {"ok": True, "name": name, **({"msg": note} if note else {})}


def api_delete_link(d):
    def run(h):
        try:
            return _delete_link_impl(d, h)
        finally:
            _name_free(h["key"])

    return act_link(d, run, "deleteLink")


DELETE_STEPS = 3


def _delete_link_impl(d, h):
    act_step(h, tx("بررسیِ دو سر", "checking both ends"), 0, DELETE_STEPS)
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()
    with _PairLock(L["a_node"], L["b_node"]):
        L = get_link(d["id"])
        if not L:
            return {"ok": True}
        _name_hold(h["key"], (L["a_node"], L["b_node"]), L["name"])
        force = bool(d.get("force"))
        ends = [(L["a_node"], L["a_name"]), (L["b_node"], L["b_name"])]
        if not force:
            off = [nm for nid, nm in ends if not _node_answered(nid)]
            if off:
                _refresh_cache([L["a_node"], L["b_node"]])
                return {"ok": False, "offer": "force", "code": "node_offline", "msg": tx(
                    "نودِ «{0}» در دسترس نیست — لینک دست‌نخورده نگه داشته شد؛ وقتی نود برگشت دوباره حذف کن، یا «حذفِ اجباری» را بزن",
                    "node '{0}' is unreachable — the link was left untouched; delete again when the node is back, or use force",
                    tx_join("»، «", off, "', '"))}
        errs, deferred = [], []

        def defer(nid, nm):
            if _pending_add(nid, L["name"]):
                deferred.append(nm)
            else:
                errs.append(tx("{0}: صفِ حذفِ معلق نوشته نشد", "{0}: the pending-delete queue was not written", nm))

        with _CdnLinkLock(L["id"]):
            cdn = (get_link(L["id"]) or L).get("cdn") or {}
            states = _cdn_states(cdn)
            applied = [s["applied"] for s in states if s.get("applied")]
            skip, keep = bool(d.get("cdn_skip")), bool(d.get("cdn_keep"))
            jobs = [] if skip else _cdn_teardown(L["id"], cdn, keep)
            touch = bool(jobs)
            n = DELETE_STEPS + touch
            jr = _CdnJournal(h)
            with _cdn_strip_hold(jobs, jr):
                if touch:
                    where = _cdn_where([st for _lid, st, _d in jobs])
                    act_step(h, tx("جدا کردن از {0}", "detaching from {0}", where) if keep
                             else tx("پاک‌کردن از {0}", "removing from {0}", where), 1, n, more=False)
                    prov, why = _cdn_strip_all(jobs, jr)
                    if why:
                        return {"ok": False, "offer": "cdn_skip", "code": "cdn_remove_failed",
                                "msg": tx("پاک‌کردن از {0} انجام نشد: {1}", "removing from {0} did not finish: {1}", CDN_NAMES[prov], why)}
                elif skip:
                    for a in applied:
                        _cdn_untouched(jr, a)
                for s in states if keep and not skip else ():
                    if s["host"] in _M.cdn_hosts:
                        jr.note(tx("رکوردِ {0} در {1} ماند و حالا «آماده» است", "the record of {0} stays in {1} and is now ready",
                                   s["host"], CDN_NAMES[s["provider"]]))
                act_step(h, tx("برچیدنِ تونل روی دو نود", "removing the tunnel from both nodes"), 1 + touch, n, more=False)
                gone = []
                for nid, nm in ends:
                    node = get_node(nid)
                    if not node:
                        continue
                    if force and _known_offline(node):
                        defer(nid, nm)
                        continue
                    r = node_call(node, "delete", "POST", {"name": L["name"]})
                    if r.get("ok"):
                        gone.append(nm)
                    elif not force:
                        errs.append(tx("{0}: {1}", "{0}: {1}", nm, r.get("error")))
                    else:
                        defer(nid, nm)
                if errs:
                    undo = _cdn_unstrip(jobs, jr)
                    _refresh_cache([L["a_node"], L["b_node"]])
                    return {"ok": False, "offer": "force", "code": "delete_failed", "msg": tx(
                        "{0} — لینک نگه داشته شد{1}{2}؛ وقتی نود در دسترس شد دوباره حذف کن، یا «حذفِ اجباری» را بزن",
                        "{0} — the link was kept{1}{2}; delete again when the node is reachable, or use force",
                        tx_join("; ", errs),
                        tx("، ولی نیمهٔ «{0}» برداشته شد", ", but its half on '{0}' was removed", tx_join("»، «", gone, "', '")) if gone else "",
                        undo)}
                act_step(h, tx("برداشتنِ رکورد", "removing the record"), 2 + touch, n, stop=False)
                hosts = {}
                for s in states:
                    hosts.update(_cdn_host_gone(s["host"], L["id"], touch and not keep))
                with _reg_lock, store_tx() as t:
                    t.drop(_LINKS, d["id"])
                    for host, val in hosts.items():
                        t.cdn_host(host, val)
        for a in applied if skip else ():
            _cdn_left_by_operator(a)
        _tf_forget(L["a_node"], [L["name"]])
        _tf_forget(L["b_node"], [L["name"]])
        _refresh_cache([L["a_node"], L["b_node"]])
        tail = tx_join("", [_cdn_notes_tail(jr.notes()), _edge_sync(*_edge_ids(L))])
        if not (deferred or tail):
            return {"ok": True}
        done = (tx("لینک حذف شد؛ پاک‌سازیِ سمتِ «{0}» وقتی نود برگشت خودکار انجام می‌شود",
                   "the link was deleted; the cleanup on '{0}' runs by itself when the node is back",
                   tx_join("»، «", deferred, "', '")) if deferred else tx("تونل حذف شد", "the tunnel was deleted"))
        return {"ok": True, "msg": tx_join("", [done, tail])}


REORDER_MAX = 256


def api_reorder(d):
    _require(d, ["kind", "id", "targets"])
    kind = d["kind"]
    aid = str(d["id"])
    targets = d["targets"]
    if not isinstance(targets, list) or len(targets) > REORDER_MAX:
        raise Bad("bad_order", "فهرستِ ترتیب نامعتبر است (حداکثر {0} مورد)", "the order list is invalid (at most {0} items)",
                  REORDER_MAX)
    targets = [str(t) for t in targets if str(t) != aid]
    if not targets:
        return {"ok": True}
    if kind == "portfw":
        return _reorder_portfw(aid, targets)
    if kind == "nodes":
        coll = _NODES
    elif kind in ("core", "tunnels"):
        coll = _LINKS
    else:
        raise Bad("bad_kind", "نوعِ نامعتبر", "invalid kind")
    with _reg_lock:
        _store_ready()
        ids = [x["id"] for x in coll.snap.rows]
        pos = {rid: i for i, rid in enumerate(ids)}
        if aid not in pos or any(t not in pos for t in targets):
            raise _no_item()
        for bid in targets:
            i, jx = pos[aid], pos[bid]
            ids[i], ids[jx] = ids[jx], ids[i]
            pos[aid], pos[bid] = jx, i
        with store_tx() as t:
            t.order(coll, ids)
    return {"ok": True}


RESTORE_RETRY_GAP = 3


def _stored_bodies(A, B, L, extra=None, a_ips=None, b_ips=None):
    tid = int(L["tunnel_id"])
    if extra is None:
        extra = _tunnel_extra(L)
    ttype = L["type"]
    a_body = {"type": ttype, "self_ip": L["a_ip"], "peer_ip": L["b_ip"], "subnet": L["subnet"],
              "id": tid, "name": L["name"], "host": overlay_host(ttype, L.get("server_side"), True),
              "enabled": L.get("enabled", True), **extra}
    b_body = {"type": ttype, "self_ip": L["b_ip"], "peer_ip": L["a_ip"], "subnet": L["subnet"],
              "id": tid, "name": L["name"], "host": overlay_host(ttype, L.get("server_side"), False),
              "enabled": L.get("enabled", True), **extra}
    if ttype == "core":
        a_body["role"] = _core_role(L, A["id"]) if A else ""
        b_body["role"] = _core_role(L, B["id"]) if B else ""
        if a_ips is None:
            a_ips = _flat_ips(_cached_ping(A["id"])) if A else None
        if b_ips is None:
            b_ips = _flat_ips(_cached_ping(B["id"])) if B else None
        _core_rotation_bodies(L, a_body, b_body, a_ips, b_ips)
        _self_ech_bodies(L, a_body, b_body)
        _edge_bodies(L, a_body, b_body)
        _core_end_bodies(L, a_body, b_body)
        _apply_core_tuning(a_body, b_body)
    _apply_probe_tuning(a_body, b_body)
    return a_body, b_body


def _put_back(N, body):
    for attempt in (0, 1):
        r = node_call(N, "tunnel", "POST", body, timeout=NODE_OP_TIMEOUT)
        if r.get("ok"):
            return True
        if attempt == 0 and r.get("offline"):
            time.sleep(RESTORE_RETRY_GAP)
        else:
            return False


def _restore_link(A, B, L, extra=None):
    a_body, b_body = _stored_bodies(A, B, L, extra)

    def put_back(pair):
        N, body = pair
        return "" if not N or _put_back(N, body) else N["name"]

    return [x for x in parallel_map(put_back, ((A, a_body), (B, b_body))) if x]


def _restore_tail(stuck):
    if not stuck:
        return tx(" (تونلِ قبلی بازگردانده شد)", " (the previous tunnel was restored)")
    return tx(" (بازگردانیِ تونلِ قبلی روی «{0}» هم نشد — آن سر الان تونل ندارد؛ «بازسازی» را بزن)",
              " (restoring the previous tunnel on '{0}' failed too — that end has no tunnel now; rebuild it)",
              tx_join("»، «", stuck, "', '"))


def _transfer_routes(link, h):
    if link.get("edges"):
        problem = _edge_sync(*_edge_ids(link))
        if problem:
            raise Bad("edge_sync", problem)
    if link.get("cdn"):
        note = _cdn_follow_build(link["id"], link["a_ip"] if _srv_is_a(link) else link["b_ip"], h, 2, 3)
        if not _cdn_uptodate(get_link(link["id"]).get("cdn") or {}):
            raise Bad("cdn_sync", note or tx("مسیر CDN آماده نشد", "the CDN route is not ready"))


def _transfer_save(lid, updates):
    with _reg_lock:
        if store_edit(_LINKS, lid, lambda x: x.update(updates)) is None:
            raise _no_tunnel()


def _transfer_copy(node, name):
    configs = node_call(node, "list", "GET", timeout=30).get("configs")
    if not isinstance(configs, list):
        return None
    return next((cfg for cfg in configs if cfg.get("name") == name), {})


def _transfer_cleanup(node, body, before=None):
    cfg = _transfer_copy(node, body["name"])
    if cfg is None:
        return "lost"
    if not cfg:
        return "done"
    net = ipaddress.ip_network(body["subnet"], strict=False)
    inner = f"{net.network_address + body['host']}/{net.prefixlen}"
    if ((before is not None and cfg != before) or cfg.get("type") != body["type"] or _sint(cfg.get("id")) != body["id"]
            or cfg.get("local_ip") != body["self_ip"] or cfg.get("remote_ip") != body["peer_ip"]
            or cfg.get("tunnel_ip") != inner):
        return "changed"
    return "done" if node_call(node, "delete", "POST", {"name": body["name"]}, timeout=NODE_OP_TIMEOUT).get("ok") else "lost"


def _transfer_one(lid, source, dest, identity, clean, h):
    old = get_link(lid)
    if not old or source not in (old["a_node"], old["b_node"]):
        raise Bad("transfer_source_changed", "این تونل دیگر به مبدأ انتخاب‌شده وصل نیست",
                  "this tunnel no longer belongs to the selected source")
    a, b, target = get_node(old["a_node"]), get_node(old["b_node"]), get_node(dest)
    if not (a and b and target):
        raise _no_node()
    if _transfer_identity(target) != identity:
        raise Bad("transfer_changed", "مشخصات اتصال مقصد عوض شده؛ مقصد را دوباره بررسی کن", "the destination connection changed")
    if dest in (a["id"], b["id"]):
        raise Bad("same_node", "مقصد از قبل یکی از دو سر تونل است", "the destination is already an endpoint")
    side = "a" if source == a["id"] else "b"
    index = 0 if side == "a" else 1
    peer, origin = (b, a) if index == 0 else (a, b)
    A, B = (target, peer) if index == 0 else (peer, target)
    name = old["name"]
    _name_hold(h["key"], [source, dest, peer["id"]], name)
    _hold_edges(old, h["key"])
    _edge_not_end(old, A, B)
    _guard_arrival_free(a, b, A, B, int(old["tunnel_id"]), {name})
    if name in _pending_names(dest):
        raise Bad("transfer_pending", "پاک‌سازی قبلی این تونل در مقصد هنوز تمام نشده است", "previous cleanup is still pending on the destination")
    pa, pb = _ping_both(A, B)
    ips = [_flat_ips(pa), _flat_ips(pb)]
    target_ips = ips[index]
    ip = _pick_ip("", target["host"], target_ips)
    changes = {side + "_node": dest, side + "_name": target["name"], side + "_ip": ip}
    down_key = side + "_raw_down_ip"
    if old.get(down_key) and old[down_key] not in target_ips:
        raise Bad("transfer_raw_down_ip", "آی‌پی دانلود این تونل روی نود مقصد نیست. پیش از انتقال، آی‌پی دانلود این سمت را روی آی‌پی رفت بگذار.")
    if old.get("ip_rotate") and old.get(side + "_ip_pool"):
        changes[side + "_ip_pool"] = _pool_with(ip, old.get(side + "_ip_pool"), target_ips)
    link = dict(old, **changes)
    a_ip, b_ip = link["a_ip"], link["b_ip"]
    if (b_ip if index == 0 else a_ip) not in ips[1 - index]:
        raise Bad("transfer_peer_ip", "آی‌پی ثبت‌شدهٔ نود مقابل روی آن نود پیدا نشد؛ اول تونل را بازسازی کن",
                  "the peer no longer owns its saved IP; rebuild the tunnel first")
    _guard_ends(A, B, a_ip, b_ip, link["type"], exclude_id=lid)
    _guard_subnet_overlap(A, B, link["subnet"], exclude_id=lid)
    _guard_addr_on_another_iface(pa, pb, A, B, link["subnet"], {name})
    _guard_server_ports(link["type"], link, link.get("server_side"), A, B, a_ip, b_ip, old, _own_ports(old, a, b))
    if old.get("edges"):
        link["edges"] = _thaw(old["edges"])
        _edge_backend(link, a_ip if _srv_is_a(link) else b_ip, b_ip if _srv_is_a(link) else a_ip)
        changes["edges"] = link["edges"]
    _guard_edge_wires(link, lid, h["key"])
    bodies = _stored_bodies(A, B, link, a_ips=ips[0], b_ips=ips[1])
    original = _stored_bodies(a, b, old)
    before = _transfer_copy(origin, name) if clean else None
    peer_touched = saved = False
    try:
        r = _node_tunnel(target, bodies[index])
        if not r.get("ok"):
            raise _node_failed(target, r)
        peer_touched = True
        r = _node_tunnel(peer, bodies[1 - index])
        if not r.get("ok"):
            raise _node_failed(peer, r)
        if link.get("edges") or link.get("cdn"):
            _transfer_save(lid, changes)
            saved = True
            _transfer_routes(link, h)
        if old.get("enabled", True):
            for attempt in range(3):
                if attempt:
                    time.sleep(2)
                r = node_call(target, "check", "POST", {"name": name}, timeout=30)
                health = r.get("health") or {}
                if r.get("ok") and health.get("up") and health.get("alive") is True:
                    break
            else:
                raise Bad("transfer_no_traffic", "عبور ترافیک از تونل جدید تأیید نشد", "the new tunnel did not pass its traffic check")
        if not saved:
            _transfer_save(lid, changes)
    except StoreUnknown:
        raise Bad("transfer_unknown", "نتیجهٔ ثبت در پنل روشن نیست؛ نسخهٔ مبدأ حفظ شد. دو سر تونل را بررسی کن",
                  "the registry commit is uncertain; the source was retained, check both ends") from None
    except Exception as err:
        problems = []
        if saved:
            try:
                _transfer_save(lid, {k: old[k] for k in changes})
            except Exception as ex:
                raise Bad("transfer_unknown", "ثبت مسیر قبلی در پنل تأیید نشد. هر دو نسخه حفظ شدند؛ وضعیت پنل و نودها را بررسی کن. {0}",
                          "the old registration could not be confirmed; both copies were retained: {0}", _why(ex)) from None
            try:
                _transfer_routes(old, h)
            except Exception as ex:
                problems.append(_why(ex))
        if peer_touched and not _put_back(peer, original[1 - index]):
            problems.append(tx("بازگردانی نود مقابل انجام نشد", "peer rollback failed"))
        if problems:
            raise Bad("transfer_unknown", "بازگردانی کامل نشد. هر دو نسخه حفظ شدند. {0}", "rollback is incomplete; both copies were retained. {0}",
                      tx_join("؛ ", [_why(err), *problems], "; ")) from None
        if _transfer_cleanup(target, bodies[index]) != "done":
            raise Bad("transfer_unknown", "پاک‌سازی نسخهٔ مقصد تأیید نشد؛ مقصد را بررسی کن. {0}",
                      "destination cleanup is unconfirmed; inspect the destination. {0}", _why(err)) from None
        raise
    outcome = "kept"
    if clean:
        outcome = _transfer_cleanup(origin, original[index], before) if before is not None else "lost"
    _set_drift(lid, False)
    return outcome


def _transfer_batch(job, ids, clean):
    source, dest = job["transfer"]["source"], job["transfer"]["destination"]
    refresh = {source, dest}

    def publish(lid, state, detail=""):
        with _install_lock:
            job["events"].append((lid, {"state": state, "detail": detail}))

    for lid in ids:
        def move(h):
            a, b = _link_nodes({"id": lid})
            refresh.update((a, b))
            try:
                act_step(h, tx("انتقال تونل", "transferring tunnel"), stop=False)
                with _PairLock(a, b, source, dest), _CdnLinkLock(lid):
                    h["cleanup"] = _transfer_one(lid, source, dest, job["destination_identity"], clean, h)
            finally:
                _name_free(h["key"])
                _release_edges(h["key"])
        try:
            with _operations.slot("transfer-" + job["job_id"], [v for v in (source, dest, *_link_nodes({"id": lid})) if v]):
                h = _act_open(*_link_act_key({"id": lid}))
                publish(lid, "run")
                _act_run(h, move)
            state = "unknown" if h.get("code") == "transfer_unknown" else h["state"]
            publish(lid, state, h.get("error") or h.get("cleanup") or "")
        except Exception as err:
            publish(lid, "fail", _why(err))
    with _install_lock:
        job.update(transfer_done=True, ts=int(time.time()))
    _refresh_cache(refresh)


def api_transfer_run(d):
    _require(d, ["job", "links"])
    ids, clean = d["links"], d.get("clean", False)
    if not isinstance(clean, bool):
        raise Bad("transfer_cleanup", "گزینهٔ پاک‌سازی نامعتبر است", "invalid cleanup option")
    with _install_lock:
        job = _install_jobs.get(str(d["job"]))
        if not job or not job["ok"] or job.get("selection_cancelled") or "destination_identity" not in job:
            raise Bad("transfer_not_ready", "مقصد را دوباره بررسی کن", "inspect the destination again")
        if job.get("submission"):
            if job["submission"] != (ids, clean):
                raise Bad("transfer_submitted", "انتقال این انتخاب قبلاً شروع شده است", "this transfer was already submitted")
            return {"ok": True}
        allowed = {r["id"] for r in job["transfer"]["sourceTunnels"] if not r["blocked"]}
        if not isinstance(ids, list) or not ids or not all(isinstance(k, str) and k in allowed for k in ids) or len(set(ids)) != len(ids):
            raise Bad("transfer_selection", "تونل‌های انتخاب‌شده معتبر نیستند", "invalid tunnel selection")
        threading.Thread(target=_transfer_batch, args=(job, ids, clean), daemon=True).start()
        job.update(submission=(ids, clean), events=[], transfer_done=False)
        return {"ok": True}


def api_edit_link(d):
    def edit(h):
        a, b = _link_nodes(d)
        try:
            with _PairLock(a, b, (d or {}).get("a_node"), (d or {}).get("b_node")):
                return _edit_link_impl(d, h)
        finally:
            _name_free(h["key"])
            _release_proxies(h["key"])
            _release_edges(h["key"])

    return act_link(d, edit, "editLink")


def _pooled(L):
    return bool(L.get("ws_pool")) or (L.get("transport") == "ws" and _edge_count(L) > 1)


def api_edge_status(d):
    d = d or {}
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()
    if L.get("type") != "core":
        return {"ok": True, "pool": False, "active": "", "health": [], "events": []}
    return _edge_status_of(L, _client_node(L), _EV_END_MISSING["cli"])


def _health_row(h):
    return {"key": str(h.get("key") or ""), "state": str(h.get("state") or "healthy"),
            "fails": int(h.get("fails") or 0), "next_retest_unix": int(h.get("next_retest_unix") or 0),
            "retest_secs": int(h.get("retest_secs") or 0)}


def _edge_status_of(L, node, missing):
    is_pool = _pooled(L)
    if not node:
        return {"ok": True, "pool": is_pool, "active": "", "health": [], "events": [], "error": missing}
    r = node_call(node, "edge-status", "POST", {"name": L.get("name")}, timeout=10)
    if not r.get("ok"):
        return {"ok": True, "pool": is_pool, "active": "", "health": [], "events": [], "error": r.get("error")}
    health = []
    names = {e["inner"]: (get_node(e["node"]) or {}).get("name", "") for e in L.get("edges") or [] if e.get("inner")}
    for h in (r.get("health") or []):
        if not isinstance(h, dict):
            continue
        row = _health_row(h)
        health.append(dict(row, label=names.get(row["key"], ""), kind="sni" if str(h.get("kind")) == "sni" else "ip"))
    node_now = int(r.get("now") or 0)
    pair = r.get("pair") if isinstance(r.get("pair"), dict) else {}
    return {"ok": True, "pool": is_pool, "active": str(r.get("active") or ""),
            "ready": bool(r.get("ready")),
            "pair": {"low": str(pair.get("low") or ""), "high": str(pair.get("high") or ""),
                     "low_kind": str(pair.get("low_kind") or ""),
                     "high_kind": str(pair.get("high_kind") or "")},
            "health": health, "events": (r.get("events") or []), "now": node_now, "ts": int(r.get("ts") or 0)}


def _node_soft(r, fallback):
    return {"ok": False, "code": "node_offline" if r.get("offline") else "node_failed",
            "error": r.get("error") or fallback}


def _pool_kind(d, kinds):
    _require(d, ["id", "kind", "key"])
    if d["kind"] not in kinds:
        raise Bad("bad_kind", "kind باید {0} یا {1} باشد", "kind must be {0} or {1}", *kinds)


def _retest_now(d, resolve, kinds):
    d = d or {}
    _pool_kind(d, kinds)
    L, node = resolve(d)
    r = node_call(node, "retest-now", "POST",
                  {"name": L.get("name"), "kind": d["kind"], "key": str(d["key"])}, timeout=10)
    if not r.get("ok"):
        return _node_soft(r, tx("ناموفق بود", "failed"))
    return {"ok": True}


def api_pool_retest_now(d):
    return _retest_now(d, _ws_pool_client, ("ip", "sni"))


_SELECT_FAILED = tx("انتخاب ناموفق بود", "selecting failed")


def api_pool_select(d):
    d = d or {}
    _pool_kind(d, ("ip", "sni"))
    L, node = _ws_pool_client(d)
    r = node_call(node, "pool-select", "POST", {"name": L.get("name"), "kind": d["kind"], "key": str(d["key"])}, timeout=10)
    if not r.get("ok"):
        return _node_soft(r, _SELECT_FAILED)
    return {"ok": True}


def _pool_client(d, has, missing):
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L or L.get("type") != "core" or not has(L):
        raise missing
    node = _client_node(L)
    if not node:
        raise Bad("client_node_not_found", "نودِ کلاینت پیدا نشد", "the client node was not found")
    return L, node


def _ws_pool_client(d):
    return _pool_client(d, _pooled, Bad("no_edge_pool", "این لینک استخرِ لبه ندارد", "this link has no edge pool"))


def _peer_pooled(L):
    return bool(L.get("ip_rotate")) or (L.get("transport") != "ws" and _edge_count(L) > 1)


def _peer_pool_client(d):
    return _pool_client(d, _peer_pooled, Bad("no_ip_pool", "این لینک استخرِ آی‌پی ندارد", "this link has no IP pool"))


_PEER_ADDR_RE = re.compile(r"^[0-9A-Fa-f:.]{1,64}$")


def _peer_addr_ok(s):
    return bool(s) and bool(_PEER_ADDR_RE.match(s))


def _peer_sec_norm(sec):
    sec = sec if isinstance(sec, dict) else {}
    health = [_health_row(h) for h in (sec.get("health") or [])
              if isinstance(h, dict) and _peer_addr_ok(str(h.get("key") or ""))]
    active = str(sec.get("active") or "")
    return {"active": active if _peer_addr_ok(active) else "",
            "addrs": [x for x in (str(v) for v in (sec.get("addrs") or [])) if _peer_addr_ok(x)][:64],
            "health": health, "ts": int(sec.get("ts") or 0)}


def api_peer_status(d):
    d = d or {}
    empty = {"active": "", "addrs": [], "health": [], "ts": 0}
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()
    if L.get("type") != "core" or not _peer_pooled(L):
        return {"ok": True, "pool": False, "now": int(time.time()), "dst": dict(empty), "src": dict(empty)}
    node = _client_node(L)
    if not node:
        return {"ok": True, "pool": True, "now": int(time.time()), "dst": dict(empty), "src": dict(empty),
                "error": _EV_END_MISSING["cli"]}
    r = node_call(node, "peer-status", "POST", {"name": L.get("name")}, timeout=10)
    if not r.get("ok"):
        return {"ok": True, "pool": True, "now": int(time.time()), "dst": dict(empty), "src": dict(empty), "error": r.get("error")}
    node_now = int(r.get("now") or 0)
    return {"ok": True, "pool": True, "now": node_now, "dst": _peer_sec_norm(r.get("dst")), "src": _peer_sec_norm(r.get("src"))}


def api_peer_retest_now(d):
    return _retest_now(d, _peer_pool_client, ("dst", "src"))


def api_peer_select(d):
    d = d or {}
    _require(d, ["id", "key"])
    side = "src" if str(d.get("side")) == "src" else "dst"
    L, node = _peer_pool_client(d)
    r = node_call(node, "peer-select", "POST", {"name": L.get("name"), "side": side, "key": str(d["key"])}, timeout=10)
    if not r.get("ok"):
        return _node_soft(r, _SELECT_FAILED)
    return {"ok": True}



EDIT_STEPS = 4


def _node_set(*nodes):
    out, seen = [], set()
    for n in nodes:
        if n and n["id"] not in seen:
            seen.add(n["id"])
            out.append(n)
    return out


def _drop_tunnel(node, name):
    if node_call(node, "delete", "POST", {"name": name}).get("ok"):
        _pending_remove(node["id"], name)
        return "done"
    try:
        return "queued" if _pending_add(node["id"], name) else "lost"
    except RegistryError as e:
        log_warn("pending", str(e))
        return "lost"


def _drop_tunnel_from(nodes, name):
    queued, lost = [], []
    for N in nodes:
        st = _drop_tunnel(N, name)
        if st == "queued":
            queued.append(N.get("name") or N["id"])
        elif st == "lost":
            lost.append(N.get("name") or N["id"])
    return _drop_tail(name, queued, lost)


_HALF_UNDONE = tx(" (تغییراتِ نیم‌کاره روی دو نود برچیده شد)", " (the half-done changes on both nodes were undone)")


def _drop_tail(name, queued, lost):
    parts = []
    if queued:
        parts.append(tx("، «{0}» روی «{1}» پاک نشد و در صفِ پاک‌سازی رفت "
                        "— به‌محضِ جواب‌دادنِ نود خودکار برداشته می‌شود",
                        ", '{0}' was not removed on '{1}' and went into the cleanup queue "
                        "— it is removed by itself as soon as the node answers",
                        name, tx_join("»، «", queued, "', '")))
    if lost:
        parts.append(tx("، هشدار: «{0}» روی «{1}» پاک نشد و در صفِ پاک‌سازی هم ثبت نشد "
                        "— دستی تمیزش کن",
                        ", warning: '{0}' was not removed on '{1}' and not queued for cleanup either "
                        "— clean it by hand",
                        name, tx_join("»، «", lost, "', '")))
    return tx_join("", parts) if parts else ""


def _guard_arrival_free(was_a, was_b, A, B, tid, names):
    stay = {n["id"] for n in (was_a, was_b) if n}
    for N in _node_set(A, B):
        if N["id"] in stay:
            continue
        lst = node_call(N, "list", "GET", timeout=30)
        if lst.get("configs") is None:
            raise Bad("node_list_failed", "فهرستِ تونل‌های نودِ «{0}» خوانده نشد (مشغول یا قطع) — "
                      "برای اینکه تونلِ دیگری روی آن پاک نشود متوقف شد",
                      "the tunnel list of node '{0}' could not be read (busy or down) — stopped so no other tunnel "
                      "on it gets deleted", N["name"])
        for c in (lst.get("configs") or []):
            if str(c.get("name") or "") in names or _sint(c.get("id")) == tid:
                raise Bad("tunnel_id_taken", "نودِ «{0}» از قبل تونلی با همین شناسه ({1}) دارد. "
                          "اگر مالِ همین تونل و از جابه‌جاییِ قبلی مانده، اول از روی آن نود "
                          "پاکش کن؛ وگرنه شناسه‌ها تداخل دارند",
                          "node '{0}' already has a tunnel with this id ({1}). If it belongs to this tunnel and is "
                          "left from an earlier move, delete it from that node first; otherwise the ids clash",
                          N["name"], tid)


def _only_in(frm, to, renamed):
    keep = {n["id"] for n in to if n}
    return [N for N in _node_set(*frm) if renamed or N["id"] not in keep]


def _edit_link_impl(d, h):
    act_step(h, _STEP_READ, 0, EDIT_STEPS)
    _require(d, ["id", "type"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()
    ttype = _tunnel_type(d)
    was_a, was_b = get_node(L["a_node"]), get_node(L["b_node"])
    A = get_node(d["a_node"]) if str(d.get("a_node") or "").strip() else was_a
    B = get_node(d["b_node"]) if str(d.get("b_node") or "").strip() else was_b
    if not A or not B:
        raise Bad("node_not_found", "نودِ این تونل در پنل ثبت نیست — یکی از نودهای موجود را انتخاب کن",
                  "this tunnel's node is not registered in the panel — pick one of the existing nodes")
    _distinct_ends(A, B)
    moved = A["id"] != L["a_node"] or B["id"] != L["b_node"]
    pa, pb = _ping_both(A, B)
    tid = int(L["tunnel_id"])
    a_ips = _flat_ips(pa)
    b_ips = _flat_ips(pb)
    want_a, want_b = _want_ip(d, "a_ip", A, a_ips), _want_ip(d, "b_ip", B, b_ips)
    a_ip, b_ip = _pick_ip(want_a, L["a_ip"], a_ips), _pick_ip(want_b, L["b_ip"], b_ips)
    _guard_ends(A, B, a_ip, b_ip, ttype, exclude_id=L["id"])
    _subnet_prefix(d)
    subnet = (norm_subnet(ttype, tid, d["subnet"]) if str(d.get("subnet") or "").strip()
              else carry_subnet(ttype, tid, L.get("subnet")))
    _guard_subnet_overlap(A, B, subnet, exclude_id=L["id"])
    old_name = L["name"]
    new_name = tunnel_name(ttype, tid)
    _guard_addr_on_another_iface(pa, pb, A, B, subnet, {old_name, new_name})
    name_changed = new_name != old_name
    type_changed = ttype != L["type"]
    extra = {}
    _asked = "port" in d and not str(d.get("port") or "").strip()
    if _needs_tunnel_port(ttype, d, L):
        _moved_carrier = ttype == "core" and _shape_of(d, L)[0] != L.get("transport")
        _stale = _asked or _moved_carrier or L.get("type") not in ("l2tpv3", "fou", "core")
        port = (_int_in(d.get("port") or 0, 0, 65535, _bad_tunnel_port()) or (0 if _stale else L.get("port"))
                or free_tunnel_port(exclude_id=L["id"]))
        extra["port"] = port
    if ttype == "vxlan":
        port = (_int_in(d.get("port") or 0, 0, 65535, _bad_tunnel_port())
                or (0 if _asked else (L.get("port") if L.get("type") == "vxlan" else 0)) or VXLAN_PORT)
        extra["port"] = port
    if ttype == "ipsec":
        extra["psk"] = L.get("psk") if (L.get("type") == "ipsec" and L.get("psk")) else secrets.token_hex(32)
    server_side = None
    want = None
    if ttype == "core":
        d, want = _cdn_prepare(d, L)
        ce, server_side = _core_extra(d, L, a_ip, b_ip, a_ips, b_ips, ech_later=bool(want))
        extra.update(ce)
        _edge_not_end(extra, A, B)
        _hold_edges(extra, h["key"])
        if extra.get("ech_proxy"):
            _hold_proxy(extra["ech_proxy_id"], h["key"])
    port_same = ("port" not in extra) or (extra["port"] == L.get("port"))
    if not moved and ttype != "core" and ttype == L["type"] and subnet == L["subnet"] and a_ip == L["a_ip"] and b_ip == L["b_ip"] and port_same:
        return {"ok": True, "name": old_name, "msg": tx("چیزی برای تغییر نبود", "nothing to change")}
    _guard_server_ports(ttype, extra, server_side, A, B, a_ip, b_ip, L, _own_ports(L, was_a or A, was_b or B))
    if moved:
        _guard_arrival_free(was_a, was_b, A, B, tid, {old_name, new_name})
    srv_ip = a_ip if server_side == "a" else b_ip
    _edge_backend(extra, srv_ip, b_ip if server_side == "a" else a_ip)
    _guard_edge_wires(dict(extra, a_ip=a_ip, b_ip=b_ip, server_side=server_side, name=new_name, type=ttype), L["id"], h["key"])
    wants = [want] if want else _cdn_pool_wants(extra)
    _cdn_check(wants, extra, srv_ip, L["id"])
    early = bool(want and extra.get("ech"))
    n, at = EDIT_STEPS + (2 if early else 0), 2 if early else 0
    jr = _CdnJournal(h)
    note = ""
    with _CdnLinkLock(L["id"]):
        with _cdn_hold(wants, L["id"], jr, early):
            old = (get_link(L["id"]) or L).get("cdn")
            cdn = (_cdn_first(h, new_name, _cdn_state(want, srv_ip, extra["port"], extra, old), extra, jr, n, _ech_known(L))
                   if early else _cdn_new_state(wants, extra, srv_ip, old))
            node_extra = _node_extra(extra)
            a_body = {"type": ttype, "self_ip": a_ip, "peer_ip": b_ip, "subnet": subnet, "id": tid, "name": new_name,
                      "host": overlay_host(ttype, server_side, True), "enabled": L.get("enabled", True), **node_extra}
            b_body = {"type": ttype, "self_ip": b_ip, "peer_ip": a_ip, "subnet": subnet, "id": tid, "name": new_name,
                      "host": overlay_host(ttype, server_side, False), "enabled": L.get("enabled", True), **node_extra}
            if ttype == "core":
                a_body["role"] = "server" if server_side == "a" else "client"
                b_body["role"] = "server" if server_side == "b" else "client"
                _core_rotation_bodies(extra, a_body, b_body)
                _self_ech_bodies(extra, a_body, b_body)
                _edge_bodies(extra, a_body, b_body)
                _core_end_bodies(extra, a_body, b_body)
                _apply_core_tuning(a_body, b_body)
            _apply_probe_tuning(a_body, b_body)
            _name_hold(h["key"], (A["id"], B["id"]), new_name)
            touched = False
            try:
                if type_changed or moved or ttype == "core":
                    act_step(h, tx("برچیدنِ پیکربندیِ قبلی", "removing the old setup"), 1 + at, n)
                    touched = True
                    gone = _drop_tunnel_from(_node_set(was_a, was_b, A, B), old_name)
                    if gone:
                        raise Bad("old_setup_stuck", "پیکربندیِ قبلیِ این تونل برچیده نشد، پس جابه‌جایی انجام نشد{0}",
                                  "the old setup of this tunnel was not removed, so the move did not happen{0}", gone)
                act_step(h, tx("اعمال روی نودِ «{0}»", "applying on node '{0}'", A["name"]), 2 + at, n)
                touched = True
                for N in _only_in((A, B), (was_a, was_b), name_changed):
                    _tf_forget(N["id"], [new_name])
                ra = _node_tunnel(A, a_body)
                if not ra.get("ok"):
                    raise _node_failed(A, ra)
                act_step(h, tx("اعمال روی نودِ «{0}»", "applying on node '{0}'", B["name"]), 3 + at, n, more=False)
                rb = _node_tunnel(B, b_body)
                if not rb.get("ok"):
                    raise _node_failed(B, rb)
            except Exception as e:
                if touched:
                    undone = _drop_tunnel_from(_only_in((A, B), (was_a, was_b), name_changed), new_name)
                    stuck = _restore_link(was_a, was_b, L)
                    if isinstance(e, ValueError):
                        raise Bad(_code(e), tx("{0}{1}{2}", "{0}{1}{2}", _why(e), undone, _restore_tail(stuck))) from None
                raise
            act_step(h, tx("ثبتِ تغییر", "saving the change"), 3 + at, n, stop=False)
            jr.keep()

            def apply(x):
                x.update({"name": new_name, "type": ttype, "subnet": subnet, "a_ip": a_ip, "b_ip": b_ip,
                          "a_node": A["id"], "a_name": A["name"],
                          "b_node": B["id"], "b_name": B["name"]})
                for k in _LINK_EXTRA_KEYS:
                    if k in extra:
                        x[k] = extra[k]
                    else:
                        x.pop(k, None)
                if ttype == "core":
                    x["server_side"] = server_side
                else:
                    x.pop("server_side", None)
                if cdn:
                    x["cdn"] = cdn
                else:
                    x.pop("cdn", None)
            hosts = _cdn_owned(cdn, L["id"])
            kept = {s["host"] for s in _cdn_states(cdn)}
            for s in _cdn_states(old):
                if s["host"] not in kept:
                    hosts.update(_cdn_host_link(s["host"], "", only=L["id"]))
            _cdn_store(L["id"], apply, hosts)
            for N in _only_in((was_a, was_b), (A, B), name_changed):
                _tf_forget(N["id"], [old_name])
            _refresh_cache([L["a_node"], L["b_node"], A["id"], B["id"]])
        new, tail = None, _cdn_left_note(_cdn_release(old, cdn, L["id"], h))
        if extra.get("edges") or L.get("edges"):
            act_step(h, _EDGE_STEP, EDIT_STEPS, EDIT_STEPS + 1, stop=False)
            tail = tx_join("", [tail, _edge_sync(*_edge_ids(extra), *_edge_ids(L))])
        if cdn and not early and not _cdn_uptodate(cdn):
            _cdn_step(h, _cdn_where(_cdn_states(cdn)), EDIT_STEPS, EDIT_STEPS + 1)
            new, more = _cdn_sync_link(L["id"], h)
            tail = tx_join("", [more, tail])
        note = _cdn_outcome(tx("تغییر ذخیره شد", "the change was saved"), new, tail)
    return {"ok": True, "name": new_name, **({"msg": note} if note else {})}


SPEED_SECS = 8
SPEED_STREAMS = 8


def api_link_speed(d):
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()
    if L.get("enabled") is False:
        raise Bad("tunnel_off", "این تونل خاموش است — اول روشنش کن", "this tunnel is off — turn it on first")
    srv = get_node(_node_id_of(L, "srv"))
    cli = _client_node(L)
    if not srv or not cli:
        raise _no_node()
    return _speed_between(srv, cli, {"name": L["name"]}, {"name": L["name"]})


def _speed_between(srv, cli, server, client):
    secs, streams = SPEED_SECS, SPEED_STREAMS
    r = node_call(srv, "speedtest", "POST", dict(server, mode="serve", secs=secs),
                  timeout=NODE_OP_TIMEOUT)
    if not r.get("ok"):
        raise Bad("speedtest_failed", "نودِ «{0}» گیرندهٔ تست را بالا نیاورد: {1}",
                  "node '{0}' did not start the test receiver: {1}", srv["name"], r.get("error") or "?")
    q = node_call(cli, "speedtest", "POST",
                  {**client, "mode": "run", "peer_ip": r.get("ip"), "port": r.get("port"),
                   "secs": secs, "streams": streams}, timeout=secs * 2 + 60)
    if not q.get("ok"):
        raise Bad("speedtest_failed", "نودِ «{0}» تست را اجرا نکرد: {1}", "node '{0}' did not run the test: {1}",
                  cli["name"], q.get("error") or "?")
    return {"ok": True, "from": cli["name"], "to": srv["name"], "secs": secs,
            "up_streams": int(q.get("up_streams") or 0), "down_streams": int(q.get("down_streams") or 0),
            "up_mbit": q.get("up_mbit"), "down_mbit": q.get("down_mbit")}


def api_check_link(d):
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()

    def chk(nid):
        n = get_node(nid)
        if not n:
            return {"online": False, "health": None, "error": ""}
        r = node_call(n, "check", "POST", {"name": L["name"]}, timeout=30)
        if r.get("ok"):
            return {"online": True, "health": r.get("health"), "error": ""}
        if r.get("offline"):
            return {"online": False, "health": None, "error": ""}
        return {"online": True, "health": None, "error": r.get("error") or ""}

    a, b = parallel_map(chk, [L["a_node"], L["b_node"]])
    return {"ok": True, "name": L["name"], "a_online": a["online"], "b_online": b["online"],
            "a_health": a["health"], "b_health": b["health"],
            "a_error": a["error"], "b_error": b["error"]}


def api_restart_link(d):
    def restart(h):
        a, b = _link_nodes(d)
        with _PairLock(a, b):
            return _restart_link_impl(d, h)

    return act_link(d, restart, "restart")


def _restart_link_impl(d, h):
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()
    if L["type"] != "core":
        raise Bad("not_core", "فقط تونلِ هسته پروسه‌ای دارد که ری‌استارت شود", "only a core tunnel has a process to restart")
    A, B = get_node(L["a_node"]), get_node(L["b_node"])
    if not A or not B:
        raise _ends_gone()
    errs = []
    for i, N in enumerate((A, B)):
        act_step(h, tx("ری‌استارتِ هسته روی نودِ «{0}»", "restarting the core on node '{0}'", N["name"]), i, 2,
                 stop=(i == 0), more=False)
        r = node_call(N, "core-restart", "POST", {"name": L["name"]}, timeout=30)
        if not r.get("ok"):
            errs.append(tx("{0}: {1}", "{0}: {1}", N["name"], r.get("error") or "?"))
    if errs:
        raise Bad("restart_failed", tx_join("؛ ", errs, "; "))
    return {"ok": True}


def _rebuild_job(d):
    def rebuild(h):
        a, b = _link_nodes(d)
        with _PairLock(a, b):
            try:
                return _rebuild_link_impl(d, h)
            finally:
                _release_edges(h["key"])

    return rebuild


def api_rebuild_link(d):
    return act_link(d, _rebuild_job(d), "rebuild")


REBUILD_STEPS = 4


def _rebuild_link_impl(d, h):
    act_step(h, _STEP_READ, 0, REBUILD_STEPS)
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()
    A, B = get_node(L["a_node"]), get_node(L["b_node"])
    if not A or not B:
        raise _ends_gone()
    pa, pb = _ping_both(A, B)
    ttype, subnet, name = L["type"], L["subnet"], L["name"]
    a_ips = _flat_ips(pa)
    b_ips = _flat_ips(pb)
    want_a, want_b = _want_ip(d, "a_ip", A, a_ips), _want_ip(d, "b_ip", B, b_ips)
    a_ip, b_ip = _pick_ip(want_a, L["a_ip"], a_ips), _pick_ip(want_b, L["b_ip"], b_ips)
    _guard_ends(A, B, a_ip, b_ip, ttype, exclude_id=L["id"])
    src = L
    if ttype == "core" and L.get("ip_rotate"):
        src = dict(L, a_ip_pool=_pool_with(a_ip, L.get("a_ip_pool"), a_ips),
                   b_ip_pool=_pool_with(b_ip, L.get("b_ip_pool"), b_ips))
    _guard_server_ports(ttype, src, L.get("server_side"), A, B, a_ip, b_ip, L, _own_ports(L, A, B))
    _guard_addr_on_another_iface(pa, pb, A, B, subnet, {name})
    _hold_edges(L, h["key"])
    srv_ip, cli_ip = (a_ip, b_ip) if _srv_is_a(L) else (b_ip, a_ip)
    edge_want = {e["node"]: _edge_target(e, L["transport"], srv_ip, cli_ip, L.get("port")) for e in L.get("edges") or []}
    _guard_edge_wires(dict(src, a_ip=a_ip, b_ip=b_ip, edges=[dict(e, **edge_want[e["node"]]) for e in L.get("edges") or []]),
                      L["id"], h["key"])
    if not _raw_down_available(L, a_ips, b_ips):
        raise Bad("bad_raw_down_ip", "آی‌پی دانلود روی نود انتخاب‌شده پیدا نشد.")
    extra = _tunnel_extra(L)
    a_body, b_body = _stored_bodies(A, B, dict(src, a_ip=a_ip, b_ip=b_ip), extra, a_ips, b_ips)
    act_step(h, tx("برچیدنِ هر دو سر", "removing both ends"), 1, REBUILD_STEPS)
    try:
        node_call(A, "delete", "POST", {"name": name})
        node_call(B, "delete", "POST", {"name": name})
        act_step(h, _step_build(A), 2, REBUILD_STEPS)
        ra = _node_tunnel(A, a_body)
        if not ra.get("ok"):
            raise _node_failed(A, ra)
        act_step(h, _step_build(B), 3, REBUILD_STEPS, more=False)
        rb = _node_tunnel(B, b_body)
        if not rb.get("ok"):
            raise _node_failed(B, rb)
    except Exception as e:
        stuck = _restore_link(A, B, L, extra)
        if isinstance(e, ValueError):
            raise Bad(_code(e), tx("{0}{1}", "{0}{1}", _why(e), _restore_tail(stuck))) from None
        raise
    moved = a_ip != L["a_ip"] or b_ip != L["b_ip"]
    if moved and bool(d.get("pin", True)):
        with _reg_lock:
            store_edit(_LINKS, L["id"], lambda x: x.update({"a_ip": a_ip, "b_ip": b_ip,
                       **{k: src[k] for k in ("a_ip_pool", "b_ip_pool") if src is not L}}))
        moved = False
    _set_drift(L["id"], moved)
    _refresh_cache([L["a_node"], L["b_node"]])
    note = _cdn_follow_build(L["id"], srv_ip, h, REBUILD_STEPS, REBUILD_STEPS + 1)
    if L.get("edges"):
        _edge_follow(L, edge_want)
        act_step(h, _EDGE_STEP, REBUILD_STEPS, REBUILD_STEPS + 1, stop=False)
        tail = _edge_sync(*_edge_ids(L))
        if tail:
            note = tx_join("", [tx("تونل بازسازی شد", "the tunnel was rebuilt"), tail])
    return {"ok": True, "name": name, **({"msg": note} if note else {})}


CARD_TAGS = 6


def api_link_tag(d):
    _require(d, ["id"])
    tag = _int_in(d.get("tag") or 0, 0, CARD_TAGS, Bad("bad_tag", "رنگِ نشانه‌گذاری نامعتبر است", "invalid tag colour"))
    def paint(x):
        if tag:
            x["tag"] = tag
        else:
            x.pop("tag", None)
    with _reg_lock:
        if store_edit(_LINKS, d["id"], paint) is None:
            raise _no_tunnel()
    return {"ok": True, "tag": tag}


def _link_enable(N, name, enabled):
    return node_call(N, "link-enable", "POST", {"name": name, "enabled": enabled}, timeout=NODE_OP_TIMEOUT)


def _node_why(r):
    return tx("جواب نداد", "did not answer") if r.get("offline") else (r.get("error") or _FAILED)


def api_link_toggle(d):
    _require(d, ["id"])
    enabled = bool(d.get("enabled"))
    a, b = _link_nodes(d)
    if not a or not b:
        raise _no_tunnel()
    with _PairLock(a, b):
        L = get_link(d["id"])
        if not L:
            raise _no_tunnel()
        ends = [get_node(L["a_node"]), get_node(L["b_node"])]
        if not all(ends):
            raise _ends_gone()
        off = [N["name"] for N in ends if _known_offline(N)]
        if off:
            raise Bad("node_offline", "نودِ «{0}» در دسترس نیست — تونل روی هیچ سری عوض نشد",
                      "node '{0}' is unreachable — the tunnel changed on neither end", tx_join("»، «", off, "', '"))
        was = L.get("enabled") is not False
        done = []
        try:
            for N in ends:
                r = _link_enable(N, L["name"], enabled)
                if not r.get("ok"):
                    why = _node_why(r)
                    back = [M["name"] for M in done]
                    stuck = [M["name"] for M in done if not _link_enable(M, L["name"], was).get("ok")]
                    if stuck:
                        tail = tx("؛ برگرداندنِ «{0}» هم نشد — آن سر روی حالتِ جدید مانده است",
                                  "; turning '{0}' back failed too — that end stays in the new state",
                                  tx_join("»، «", stuck, "', '"))
                    elif back:
                        tail = tx(" — «{0}» به حالتِ قبل برگشت", " — '{0}' went back to the old state",
                                  tx_join("»، «", back, "', '"))
                    else:
                        tail = tx(" — تونل عوض نشد", " — the tunnel did not change")
                    raise Bad("toggle_failed", "{0}: {1}{2}", "{0}: {1}{2}", N["name"], why, tail)
                done.append(N)
            with _reg_lock:
                store_edit(_LINKS, d["id"], lambda x: x.update(enabled=enabled))
        finally:
            _refresh_cache([L["a_node"], L["b_node"]])
    tail = _edge_sync(*_edge_ids(L))
    return {"ok": True, "enabled": enabled,
            **({"msg": tx_join("", [tx("تونل عوض شد", "the tunnel was switched"), tail])} if tail else {})}


RECONCILE_RETRY = 60
_reconcile_last = {}


def _stray_rows(nodes, links):
    want = {}
    for L in links:
        for k in ("a_node", "b_node"):
            want.setdefault(L.get(k), set()).add(str(L.get("name") or ""))
    _store_ready()
    pend = _M.pending
    out = []
    for n in nodes:
        cfgs = _cached_list(n["id"]).get("configs")
        if cfgs is None:
            continue
        known = want.get(n["id"], set()) | set(pend.get(n["id"], ()))
        for c in cfgs:
            nm = str(c.get("name") or "")
            if nm and c.get("type") != "portfw" and nm not in known and not _name_busy(n["id"], nm):
                out.append((n, nm))
    return out


_stray_lock = threading.Lock()
_stray_seen = {}
_stray_live = []
_STRAY_BODY = tx("پنل برای این نسخه روی این نود رکوردی ندارد. ممکن است هنگام انتقال آن را نگه داشته باشی؛ "
                 "تا وقتی هست، شناسه‌اش روی آن نود اشغال است. اگر لازمش نداری، در داشبورد کنارِ هشدارش «پاک کن» را بزن.",
                 "this copy is not registered on this node and may have been retained during a transfer; "
                 "while it exists its id is taken on that node. If you do not need it, delete it with stray-del.")


def _stray_scan(nodes, links):
    fresh, live, told = {}, [], []
    with _stray_lock:
        for n, nm in _stray_rows(nodes, links):
            key = (n["id"], nm)
            if key not in _stray_seen:
                fresh[key] = False
                continue
            fresh[key] = True
            live.append((n["id"], n.get("name") or n["id"], nm))
            if not _stray_seen[key]:
                told.append(live[-1])
        _stray_seen.clear()
        _stray_seen.update(fresh)
        _stray_live[:] = live
    for _, who, nm in told:
        log_event("warn", "link-stray",
                  tx("نودِ «{0}»: تونلِ «{1}» روی نود هست ولی در پنل ثبت نیست",
                     "node '{0}': tunnel '{1}' is on the node but not registered in the panel", who, nm), _STRAY_BODY)


def _stray_snapshot():
    with _stray_lock:
        return list(_stray_live)


def api_stray_del(d):
    _require(d, ["node", "name"])
    n = get_node(d["node"])
    if not n:
        raise _no_node()
    nm = str(d["name"])
    with _reg_lock:
        if (n["id"], nm) not in {(x["id"], y) for x, y in _stray_rows([n], load_links())}:
            raise Bad("not_stray", "تونلِ «{0}» روی نودِ «{1}» دیگر ثبت‌نشده نیست",
                      "tunnel '{0}' on node '{1}' is no longer unregistered", nm, n["name"])
        if not _pending_add(n["id"], nm):
            raise Bad("pending_write_failed", "صفِ حذف برای «{0}» نوشته نشد — جای دیسکِ پنل را باز کن و دوباره بزن",
                      "the delete queue for '{0}' was not written — free disk space on the panel and try again", nm)
    with _stray_lock:
        _stray_seen.pop((n["id"], nm), None)
        _stray_live[:] = [x for x in _stray_live if x[0] != n["id"] or x[2] != nm]
    return {"ok": True}


def _reconcile_once():
    mode = get_settings()["reconcile_mode"]
    now = time.time()
    links = load_links()
    _stray_scan(load_nodes(), links)
    valid_ids = {L["id"] for L in links}
    for k in [k for k in _reconcile_last if k not in valid_ids]:
        _reconcile_last.pop(k, None)
    with _drift_lock:
        for k in [k for k in _drift if k not in valid_ids]:
            _drift.pop(k, None)
    todo = []
    for L in links:
        if set(_edge_ids(L)) & set(_edge_holds):
            continue
        pa, pb = _cached_ping(L["a_node"]), _cached_ping(L["b_node"])
        if not pa.get("ok") or not pb.get("ok"):
            continue
        a_ips = _flat_ips(pa)
        b_ips = _flat_ips(pb)
        if not a_ips or not b_ips:
            continue
        if not _raw_down_available(L, a_ips, b_ips):
            _set_drift(L["id"], True)
            continue
        a_ok, b_ok = L.get("a_ip") in a_ips, L.get("b_ip") in b_ips
        if a_ok and b_ok and _edge_current(L):
            _set_drift(L["id"], False)
            continue
        _set_drift(L["id"], True)
        if mode != "auto":
            continue
        ambiguous = (not a_ok and len(a_ips) != 1) or (not b_ok and len(b_ips) != 1)
        if ambiguous:
            continue
        if now - _reconcile_last.get(L["id"], 0) < RECONCILE_RETRY:
            continue
        todo.append(L["id"])
    for lid in todo:
        try:
            _rebuild_now(lid)
        except ValueError:
            pass
        _reconcile_last[lid] = time.time()


def reconcile_loop():
    last = time.monotonic()
    while True:
        time.sleep(1.0)
        gap = get_settings()["reconcile_interval"]
        if time.monotonic() - last < gap:
            continue
        last = time.monotonic()
        try:
            _reconcile_once()
        except RegistryError as e:
            log_warn("reconcile", str(e))
        except Exception:
            pass


_ECH_EMPTY_CYCLES = 3
_ech_empty = {}
_ech_down_rebuilt = set()
_ech_healed_seq = {}


def _ech_link_hosts(L):
    if L.get("type") != "core" or not L.get("ech") or _direct_only(L) or not L.get("enabled", True):
        return None
    if L.get("ws_pool") and L.get("ws_edge_snis"):
        hosts = [s.get("host") for s in L["ws_edge_snis"] if isinstance(s, dict) and s.get("host")]
        return ("pool", hosts) if hosts else None
    if L.get("ws_host"):
        return ("single", [L.get("ws_host")])
    return None


def _ech_live_push(lid, chmap):
    if not chmap:
        return (False, "")
    L = get_link(lid)
    if not L or L.get("type") != "core" or not (L.get("ws_pool") or L.get("ws_host")):
        return (False, "")
    node = _client_node(L)
    if not node:
        return (False, "")
    r = node_call(node, "ech-update", "POST", {"name": L.get("name"), "snis": chmap}, timeout=8)
    if not r.get("ok"):
        return (True, "")
    nm = str(node.get("name") or "").strip()
    host = str(node.get("host") or "").strip()
    return (True, "%s \u2022 %s" % (nm, host) if nm and host else (nm or host or str(node.get("id") or "")))


def _ech_pool_down(lid):
    try:
        st = api_edge_status({"id": lid})
    except Exception:
        return False
    return not st.get("error") and not st.get("ready")


def _ech_write(lid, kind, updates, degrade):
    chmap = {}

    def apply(x):
        if degrade:
            if x.get("ws_ech"):
                x.pop("ws_ech", None)
            for s in (x.get("ws_edge_snis") or []):
                if isinstance(s, dict) and s.get("ech"):
                    s["ech"] = ""
        elif kind == "single":
            nk = updates.get(x.get("ws_host"), "")
            if nk and nk != x.get("ws_ech", ""):
                x["ws_ech"] = nk
                chmap[x.get("ws_host")] = nk
        else:
            for s in (x.get("ws_edge_snis") or []):
                if not isinstance(s, dict):
                    continue
                nk = updates.get(s.get("host"), "")
                if nk and nk != s.get("ech", ""):
                    s["ech"] = nk
                    chmap[s.get("host")] = nk
    with _reg_lock:
        before = get_link(lid)
        after = store_edit(_LINKS, lid, apply)
    return after is not before, chmap


def _ech_blank(lid, hosts):
    want = set(hosts)

    def apply(x):
        for s in (x.get("ws_edge_snis") or []):
            if isinstance(s, dict) and s.get("host") in want and s.get("ech"):
                s["ech"] = ""
    with _reg_lock:
        before = get_link(lid)
        after = store_edit(_LINKS, lid, apply)
    return after is not before


def _ech_keys_blank(L, kind, hosts):
    if kind == "single":
        return not str(L.get("ws_ech") or "").strip()
    return all(not str(s.get("ech") or "").strip()
               for s in (L.get("ws_edge_snis") or [])
               if isinstance(s, dict) and s.get("host") in hosts)


def _ech_safe_rebuild(lid):
    try:
        return _rebuild_now(lid, pin=get_settings().get("reconcile_mode") == "auto")
    except ValueError:
        return False


def _ech_refresh_once():
    mins_label = "%g" % (get_settings()["ech_refresh_mins"] or 15)
    links = load_links()
    live_ids = {L.get("id") for L in links}
    for k in [k for k in _ech_empty if k[0] not in live_ids]:
        _ech_empty.pop(k, None)
    _ech_down_rebuilt.intersection_update(live_ids)
    for L in links:
        hk = _ech_link_hosts(L)
        if not hk:
            continue
        try:
            _ech_refresh_link(L, hk[0], hk[1], mins_label)
        except Exception:
            log_internal("ech refresh %s" % L.get("name"))


ECH_NOTE_GAP = 3600
_ech_unknown_warned = {}


def _ech_unknown_note(lid, nm, hosts):
    if not _gate(_ech_unknown_warned, str(lid), ECH_NOTE_GAP, WARN_MAX_KEYS):
        return
    log_event("warn", "ech-stale", tx("تونلِ «{0}»: کلیدِ ECH بررسی نشد", "tunnel '{0}': the ECH key was not checked", nm),
              tx_join(chr(10), [tx("دامنه‌ها: {0}", "domains: {0}", hosts), _ech_why(None),
                                tx("تا وقتی معلوم نشود، پنل نه کلید را دور می‌ریزد نه تونل را بازمی‌سازد",
                                   "until it is known, the panel neither drops the key nor rebuilds the tunnel")]))


def _ech_rows(chmap):
    return tx_join(chr(10), [tx("دامنه: {0}\nکلیدِ ECH: {1}", "domain: {0}\nECH key: {1}", h, k) for h, k in chmap.items()])


_ECH_WAS_DOWN = tx("قطع بود", "it was down")


def _ech_flush(lid, notes):
    if not notes:
        return None
    ok = _ech_safe_rebuild(lid)
    for kind, title, level, ok_body, bad_body in notes:
        log_event(level if ok else "bad", kind, title, ok_body if ok else bad_body)
    return ok


def _ech_refresh_link(L, kind, hosts, mins_label):
    lid, nm = L.get("id"), L.get("name")
    ech_map = _fetch_ech_map(hosts, _ech_px(L))
    updates, gone, unknown = {}, [], []
    for h in hosts:
        nk = ech_map.get(h, "")
        key = (lid, h)
        if nk:
            _ech_empty.pop(key, None)
            updates[h] = nk
        elif nk is None:
            unknown.append(h)
        else:
            _ech_empty[key] = _ech_empty.get(key, 0) + 1
            if _ech_empty[key] >= _ECH_EMPTY_CYCLES:
                gone.append(h)
    if unknown:
        _ech_unknown_note(lid, nm, unknown)
    notes = []
    removed = bool(hosts) and len(gone) == len(hosts)
    blank_before = _ech_keys_blank(L, kind, set(hosts))
    if removed:
        if _ech_write(lid, kind, {}, degrade=True)[0]:
            notes.append(("ech-gone", tx("تونلِ «{0}»: حذفِ رکوردِ ECH", "tunnel '{0}': ECH record removed", nm), "warn",
                          tx("کلید از DNS ناپدید شد؛ تونل فعلاً بدون ECH بازسازی شد. تنظیمِ ECH همچنان روشن است و "
                             "پنل هر {0} دقیقه دوباره امتحان می‌کند — به‌محضِ برگشتنِ رکورد خودش برمی‌گردد",
                             "the key vanished from DNS; the tunnel was rebuilt without ECH for now. ECH stays on and "
                             "the panel retries every {0} minutes — it comes back by itself as soon as the record returns",
                             mins_label),
                          tx("تنزل به wss ساده شد ولی بازسازی شکست خورد — تونل هنوز قطع است",
                             "it fell back to plain wss but the rebuild failed — the tunnel is still down")))
        _ech_flush(lid, notes)
        return
    if gone and _ech_blank(lid, gone):
        notes.append(("ech-gone", tx("تونلِ «{0}»: حذفِ رکوردِ ECH روی بخشی از استخر",
                                     "tunnel '{0}': ECH record removed on part of the pool", nm), "warn",
                      tx("رکوردِ ECH {0} از DNS ناپدید شده؛ همان دامنه‌ها بدون ECH بازسازی شدند و "
                         "بقیهٔ استخر دست‌نخورده ماند. پنل هر {1} دقیقه دوباره امتحان می‌کند",
                         "the ECH record of {0} vanished from DNS; those domains were rebuilt without ECH and "
                         "the rest of the pool was left alone. The panel retries every {1} minutes", gone, mins_label),
                      tx("کلیدِ کهنهٔ {0} پاک شد ولی بازسازی شکست خورد — رفتن روی آن دامنه‌ها هنوز می‌میرد",
                         "the stale key of {0} was cleared but the rebuild failed — moving onto those domains still dies", gone)))
    changed, chmap = _ech_write(lid, kind, updates, degrade=False)
    if changed and chmap and blank_before:
        notes.append(("ech-back", tx("تونلِ «{0}»: بازگشتِ ECH", "tunnel '{0}': ECH is back", nm), "ok",
                      tx("رکوردِ ECH دوباره منتشر شد؛ تونل با کلیدِ تازه بازسازی شد",
                         "the ECH record was published again; the tunnel was rebuilt with the new key"),
                      tx("رکوردِ ECH برگشت ولی بازسازی شکست خورد — تونل هنوز بدون ECH است",
                         "the ECH record is back but the rebuild failed — the tunnel is still without ECH")))
    elif changed and chmap:
        tried, pushed = _ech_live_push(lid, chmap)
        dfa = _ech_rows(chmap)
        if pushed:
            log_event("ok", "ech-refresh",
                      tx("کلیدِ ECH تونلِ «{0}» تازه شد و بی‌بازسازی به هسته رسید (هر {1} دقیقه)",
                         "the ECH key of tunnel '{0}' was refreshed and reached the core without a rebuild (every {1} minutes)",
                         nm, mins_label),
                      tx("{0}\nنودِ مقصد: {1}", "{0}\ntarget node: {1}", dfa, pushed))
        elif tried:
            notes.append(("ech-refresh", tx("کلیدِ ECH تونلِ «{0}» تازه شد ولی بی‌بازسازی به هسته نرسید",
                                            "the ECH key of tunnel '{0}' was refreshed but did not reach the core without a rebuild",
                                            nm), "warn",
                          tx("{0}\nرساندنِ بی‌بازسازی به نود نشد؛ تونل با کلیدِ تازه بازسازی شد",
                             "{0}\nthe live push to the node failed; the tunnel was rebuilt with the new key", dfa),
                          tx("{0}\nنه رساندنِ بی‌بازسازی جواب داد نه بازسازی — هسته هنوز کلیدِ کهنه دارد",
                             "{0}\nneither the live push nor the rebuild worked — the core still has the old key", dfa)))
        else:
            log_event("ok", "ech-refresh",
                      tx("کلیدِ ECH تونلِ «{0}» با تایمرِ زمان‌بندی‌شده تازه شد (هر {1} دقیقه)",
                         "the ECH key of tunnel '{0}' was refreshed by the scheduled timer (every {1} minutes)",
                         nm, mins_label), dfa)
    down = kind == "pool" and _ech_pool_down(lid)
    mark = down and (lid not in _ech_down_rebuilt or changed)
    if mark:
        notes.append(("ech-rotate", tx("تونلِ «{0}»: چرخشِ کلیدِ ECH", "tunnel '{0}': ECH key rotation", nm), "ok",
                      tx("{0}؛ با کلیدِ تازه بازسازی شد", "{0}; rebuilt with the new key", _ECH_WAS_DOWN),
                      tx("{0}؛ بازسازی با کلیدِ تازه شکست خورد — تونل هنوز قطع است",
                         "{0}; the rebuild with the new key failed — the tunnel is still down", _ECH_WAS_DOWN)))
    ok = _ech_flush(lid, notes)
    if mark and ok:
        _ech_down_rebuilt.add(lid)
    elif not down:
        _ech_down_rebuilt.discard(lid)


def _ech_heal_once():
    for L in load_links():
        hk = _ech_link_hosts(L)
        if not hk or hk[0] != "pool":
            continue
        try:
            _ech_heal_link(L, hk[0], hk[1])
        except Exception:
            log_internal("ech heal %s" % L.get("name"))


def _ech_heal_link(L, kind, hosts):
    lid, nm = L.get("id"), L.get("name")
    if not _ech_pool_down(lid):
        _ech_down_rebuilt.discard(lid)
        return
    if lid in _ech_down_rebuilt:
        return
    updates = {h: k for h, k in _fetch_ech_map(hosts, _ech_px(L)).items() if k}
    _ech_write(lid, kind, updates, degrade=False)
    _ech_down_rebuilt.add(lid)
    title = tx("تونلِ «{0}»: بازسازیِ سریعِ ECH", "tunnel '{0}': quick ECH rebuild", nm)
    if _ech_safe_rebuild(lid):
        log_event("ok", "ech-rebuild", title, _ECH_WAS_DOWN)
    else:
        log_event("bad", "ech-rebuild", title, tx("{0}؛ شکست خورد — تونل هنوز قطع است", "{0}; failed — the tunnel is still down",
                                                  _ECH_WAS_DOWN))
        _ech_down_rebuilt.discard(lid)


def _ech_ingest_selfheal():
    live_ids = set()
    for L in load_links():
        hk = _ech_link_hosts(L)
        if not hk:
            continue
        live_ids.add(L.get("id"))
        try:
            _ech_ingest_link(L, hk[0], hk[1])
        except Exception:
            log_internal("ech self-heal %s" % L.get("name"))
    for dead in [k for k in _ech_healed_seq if k not in live_ids]:
        _ech_healed_seq.pop(dead, None)


def _ech_ingest_link(L, kind, hosts):
    lid, nm = L.get("id"), L.get("name")
    try:
        st = api_edge_status({"id": lid})
    except Exception:
        return
    if st.get("error"):
        return
    hostset = set(hosts)
    clean = _core_event_marks(st.get("events"))
    seen = _ech_healed_seq.get(lid, (0, 0))
    latest = {}
    for at, e in clean:
        if at <= seen or str(e.get("kind")) != "ech" or str(e.get("code")) != "self_heal":
            continue
        parts = str(e.get("detail") or "").split(" ", 1)
        if len(parts) != 2:
            continue
        host, b64 = parts[0], parts[1].strip()
        if host in hostset and b64 and len(b64) <= 4096 and re.match(r"^[A-Za-z0-9+/=]+$", b64):
            latest[host] = (at, b64)
    if clean:
        _ech_healed_seq[lid] = max(seen, clean[-1][0])
    if not latest:
        return
    changed, chmap = _ech_write(lid, kind, {h: v[1] for h, v in latest.items()}, degrade=False)
    if changed and chmap:
        _ech_live_push(lid, chmap)
        log_event("ok", "ech-saved",
                  tx("کلیدِ ECH خودترمیمِ هستهٔ تونلِ «{0}» در پنل ذخیره شد؛ بازسازیِ بعدی دیگر به کلیدِ کهنه برنمی‌گردد",
                     "the self-healed ECH key of tunnel '{0}' was saved in the panel; the next rebuild no longer goes back to the old key",
                     nm), _ech_rows(chmap))


def ech_refresh_loop():
    last_full = 0.0
    while True:
        time.sleep(60.0)
        mins = get_settings()["ech_refresh_mins"]
        try:
            _ech_heal_once()
        except Exception:
            pass
        try:
            _ech_ingest_selfheal()
        except Exception:
            pass
        if mins <= 0:
            continue
        now = time.time()
        if (now - last_full) >= max(60.0, mins * 60.0):
            last_full = now
            try:
                _ech_refresh_once()
            except Exception:
                pass


EVENTS_TTL = 24 * 3600
K_EVENTS = "tnl:events"
EV_BATCH = 500

EV_GROUPS = (("tunnel", tx("تونل", "tunnel")), ("node", tx("نود", "node")), ("rot", tx("چرخش و استخر", "rotation and pools")),
             ("ech", tx("ECH", "ECH")), ("cdn", tx("CDN", "CDN")), ("cfg", tx("تنظیم", "settings")), ("upd", tx("آپدیت", "updates")),
             ("auth", tx("ورود", "login")), ("api", tx("API", "API")))
EV_TYPES = (
    ("link-up", "tunnel", tx("تونل وصل شد", "tunnel up")),
    ("link-down", "tunnel", tx("تونل قطع شد", "tunnel down")),
    ("link-reconnect", "tunnel", tx("تونل خودش دوباره وصل شد", "tunnel reconnected by itself")),
    ("link-dial", "tunnel", tx("تونل دوباره وصل نمی‌شود", "tunnel cannot reconnect")),
    ("link-stray", "tunnel", tx("تونلی روی نود که در پنل ثبت نیست", "tunnel on a node that is not registered")),
    ("node-up", "node", tx("نود آنلاین شد", "node online")),
    ("node-down", "node", tx("نود آفلاین شد", "node offline")),
    ("node-moved", "node", tx("نشانیِ نود جابه‌جا شد", "node address moved")),
    ("rot-due", "rot", tx("چرخش طبقِ زمان‌بندی", "scheduled rotation")),
    ("rot-forced", "rot", tx("چرخشِ اجباری — مسیر جواب نداد", "forced rotation — the path did not answer")),
    ("rehandshake", "rot", tx("تلاش برای اتصال دوباره به نود مقابل", "attempt to reconnect to the peer")),
    ("port-roll", "rot", tx("برگشت با چرخشِ پورتِ مبدأ", "recovered by a source-port roll")),
    ("ladder-revive", "rot", tx("ازسرگیریِ نردبان", "ladder revived")),
    ("burn", "rot", tx("سوختنِ آدرس", "address burned")),
    ("heal", "rot", tx("برگشتِ آدرس به فهرستِ سالم", "address back on the healthy list")),
    ("ech-heal", "ech", tx("ترمیمِ خودکارِ کلیدِ ECH در هسته", "ECH key self-heal in the core")),
    ("ech-gone", "ech", tx("حذفِ رکوردِ ECH از DNS", "ECH record removed from DNS")),
    ("ech-back", "ech", tx("بازگشتِ رکوردِ ECH", "ECH record back")),
    ("ech-refresh", "ech", tx("تازه‌شدنِ کلیدِ ECH", "ECH key refreshed")),
    ("ech-rotate", "ech", tx("چرخشِ کلیدِ ECH", "ECH key rotation")),
    ("ech-stale", "ech", tx("کلیدِ ECH تازه خوانده نشد", "ECH key not read fresh")),
    ("ech-rebuild", "ech", tx("بازسازیِ سریعِ ECH", "quick ECH rebuild")),
    ("ech-saved", "ech", tx("ذخیرهٔ کلیدِ خودترمیمِ هسته", "self-healed core key saved")),
    ("cdn-drift", "cdn", tx("CDN تونل هماهنگ نشد", "a tunnel's CDN is not in sync")),
    ("cdn-fixed", "cdn", tx("CDN تونل دوباره هماهنگ شد", "a tunnel's CDN is back in sync")),
    ("cdn-left", "cdn", tx("چیزی در CDN پاک نشد", "something was not removed from the CDN")),
    ("cfg-clamped", "cfg", tx("تنظیمی که کامل اعمال نشد", "setting not fully applied")),
    ("cover-unreachable", "cfg", tx("سایتِ پوششی از سرور باز نمی‌شود", "cover site unreachable from the server")),
    ("sign-key", "upd", tx("کلیدِ امضای آپدیت عوض شد", "update signing key rotated")),
    ("update-key", "upd", tx("نود کلیدِ امضا ندارد", "node has no signing key")),
    ("auth-in", "auth", tx("ورودِ موفق به پنل", "panel login")),
    ("auth-out", "auth", tx("خروج از پنل", "panel logout")),
    ("auth-fail", "auth", tx("تلاشِ ناموفقِ ورود", "failed login")),
    ("auth-lock", "auth", tx("قفلِ نشانی پس از تلاشِ زیاد", "address locked after many tries")),
    ("api-refused", "api", tx("درخواستِ ردشدهٔ API", "refused API request")),
    ("api-error", "api", tx("درخواستِ API با خطا", "API request with an error")),
    ("api-lock", "api", tx("قفلِ نشانی پس از توکنِ غلطِ زیاد", "address locked after many wrong tokens")),
)
EV_TYPE_GROUP = {t: g for t, g, _label in EV_TYPES}
_events_lock = threading.Lock()
_ev_list = None
_ev_last = (0, 0)
_ev_out = []
_ev_wake = threading.Event()
_ev_saved = [0.0]
_ev_state = {"init": False, "nodes": {}, "held": [], "links": {}, "evseq": {}, "rotip": {},
             "links_coarse_down": set(), "coarse_hold": {}, "core_down": {}}


def _ev_ip(detail):
    m = re.search(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", str(detail or ""))
    return m.group(0) if m else ""
def _ev_value(detail):
    tag, _, rest = str(detail or "").partition(":")
    return rest.strip() if tag in ("ip", "sni") and rest.strip() else ""



_LINK_LOST = tx("اتصال قطع شد", "connection lost")
_EV_DOWN_CODE = {
    "ping_timeout": tx("بی‌پاسخ ماند (keepalive) — گلوگاه/بلاک‌هول یا سرِ مقابل خاموش",
                       "no answer (keepalive) — a bottleneck or black hole, or the other end is off"),
    "reset": tx("اتصال ریست شد (RST — احتمالاً کشتنِ DPI)", "connection reset (RST — probably a DPI kill)"),
    "refused": tx("اتصال رد شد", "connection refused"),
    "timeout": tx("مهلتِ اتصال تمام شد / بی‌مسیر", "connection timed out / no route"),
    "eof": tx("اتصال بسته شد (EOF)", "connection closed (EOF)"),
    "tls": tx("دستِ TLS شکست خورد (احتمالاً SNI بلاک شده)", "TLS handshake failed (the SNI is probably blocked)"),
    "ws_upgrade": tx("ارتقاءِ WebSocket رد شد (Origin/CDN)", "WebSocket upgrade refused (Origin/CDN)"),
    "closed": _LINK_LOST,
    "dropped": _LINK_LOST,
}
_EV_DIAL_CODE = {
    **_EV_DOWN_CODE,
    "ech": tx("لبه کلیدِ ECH را نپذیرفت", "the edge did not accept the ECH key"),
    "edge_http": tx("لبه جوابِ HTTP داد ولی اتصال را نپذیرفت — مسیر (path)، Origin یا پورتِ لبه را چک کن",
                    "the edge answered over HTTP but did not take the connection — check the path, the Origin or the edge port"),
    "auth": tx("سرِ دیگر دست‌دادنِ رمز را نپذیرفت — کلیدِ دو سر یکی نیست یا پشتِ این نشانی تونلِ دیگری است",
               "the other end did not accept the key handshake — the two ends have different keys, or another tunnel is behind this address"),
}
_ANY_IP = tx("آی‌پی", "IP")
_HEAL_AXIS = {"dst": tx("آی‌پیِ مقصد", "destination IP"), "src": tx("آی‌پیِ مبدأ", "source IP"),
              "ip": tx("آی‌پیِ لبه", "edge IP"), "sni": tx("دامنهٔ SNI", "SNI domain")}

_EV_UP_CODE = {
    "reconnect": tx("پس از افتِ سشن، خودکار وصل شد", "reconnected by itself after the session dropped"),
}
_EV_ROT_AXIS = {
    "peer-rotate": ("dst", tx("چرخش آی‌پیِ مقصد", "destination IP rotation")),
    "src-rotate":  ("src", tx("چرخش آی‌پیِ مبدأ", "source IP rotation")),
    "edge-rotate": ("ip",  tx("چرخش لبهٔ CDN", "CDN edge rotation")),
    "sni-rotate":  ("sni", tx("چرخش دامنه", "domain rotation")),
}
_EV_ROT_CODE = {
    "ladder-revive": ("warn", tx("ازسرگیریِ نردبان پس از بن‌بست", "ladder revived after a dead end")),
}


def _ev_rot(kind, code):
    if kind not in ("down", "rot"):
        return None
    ax = _EV_ROT_AXIS.get(code)
    if ax is None:
        lvl = _EV_ROT_CODE.get(code) if kind == "down" else None
        return (lvl[0], lvl[1], "", code) if lvl else None
    axis, label = ax
    if kind == "rot":
        return ("ok", tx("{0} — طبقِ زمان‌بندی", "{0} — on schedule", label), axis, "rot-due")
    return ("warn", tx("{0} — اجباری: مسیر جواب نداد", "{0} — forced: the path did not answer", label), axis, "rot-forced")


_ROT_PARTNER = {"dst": "src", "src": "dst", "ip": "sni", "sni": "ip"}


def _ev_seed_axes(L, active):
    active = str(active or "")
    if not active:
        return
    lid = L["id"]
    if _pooled(L):
        left, sep, right = active.partition(" · ")
        pairs = (("ip", left.strip()), ("sni", right.strip() if sep and not L.get("edges") else ""))
    else:
        pairs = (("dst", _ev_ip(active)),)
    for ax, v in pairs:
        if v:
            _ev_state["rotip"].setdefault(lid + ":" + ax, v)


def _rot_pair(axis, prev, cur, other):
    if not cur:
        return ""
    pair = (lambda one: f"{other} ← {one}" if other else one) if axis in ("src", "sni") \
        else (lambda one: f"{one} ← {other}" if other else one)
    if prev and prev != cur:
        return tx("از: {0}\nبه: {1}", "from: {0}\nto: {1}", pair(prev), pair(cur))
    return tx("به: {0}", "to: {0}", pair(cur))


def _mib(b):
    try:
        n = int(b)
    except (TypeError, ValueError):
        return str(b)
    if n >= 1 << 20:
        return tx("{0:.1f} مگابایت", "{0:.1f} MB", n / float(1 << 20))
    if n >= 1 << 10:
        return tx("{0:.0f} کیلوبایت", "{0:.0f} KB", n / float(1 << 10))
    return tx("{0} بایت", "{0} bytes", n)


def _down_title(nm):
    return tx("تونلِ «{0}»: قطع شد", "tunnel '{0}': down", nm)


_COVER_WHY = {
    "dns": tx("نامِ این دامنه روی این سرور پیدا نشد؛ املایش یا DNSِ سرور را چک کن",
              "this server could not resolve the domain; check its spelling or the server's DNS"),
    "refused": tx("پورتِ 443 اتصال را رد کرد؛ یا سایت روی 443 نیست یا فیلتر است",
                  "port 443 refused the connection; either the site is not on 443 or it is filtered"),
    "timeout": tx("جواب نداد؛ احتمالاً آی‌پیِ این سایت از این سرور فیلتر است",
                  "no answer; the site's IP is probably filtered from this server"),
    "tls": tx("به پورتِ 443 وصل شد ولی جوابِ TLS نیامد؛ احتمالاً همین دامنه (SNI) از این سرور فیلتر است",
              "port 443 connected but no TLS answer came; the domain itself (SNI) is probably filtered from this server"),
}


def _ev_core_text(kind, code, detail, nm):
    raw = str(detail or "")
    axis, sep, rest = raw.partition(":")
    key = rest if sep and axis in ("dst", "src", "ip", "sni") else raw
    if kind == "down":
        if code == "rehandshake":
            return ("warn", code, tx("تونل «{0}» در حال اتصال دوباره به نود مقابل است",
                                     "tunnel '{0}' is reconnecting to the peer", nm), "")
        rf = _EV_DOWN_CODE.get(code, _LINK_LOST)
        return ("bad", "link-down", _down_title(nm), rf)
    if kind == "dial":
        return ("bad", "link-dial", tx("تونلِ «{0}»: وصلِ دوباره نمی‌شود", "tunnel '{0}': cannot reconnect", nm),
                tx("{0}\n{1}", "{0}\n{1}", _EV_DIAL_CODE.get(code, _LINK_LOST), raw))
    if kind == "up":
        rf = _EV_UP_CODE.get(code, tx("تونل وصل شد", "tunnel up"))
        return ("ok", "link-reconnect", tx("تونلِ «{0}»: وصلِ مجدد", "tunnel '{0}': reconnected", nm), rf)
    if kind == "burn":
        what = _HEAL_AXIS.get(str(detail or "").split(":", 1)[0], _ANY_IP)
        return ("warn", "burn", tx("تونلِ «{0}»: سوختنِ {1}", "tunnel '{0}': {1} burned", nm, what),
                tx("{0}: {1}", "{0}: {1}", what, key))
    if kind == "cfg":
        if code == "cover-unreachable":
            host, _, why = raw.partition(" ")
            return ("warn", "cover-unreachable",
                    tx("تونلِ «{0}»: سرور به سایتِ پوششی وصل نمی‌شود", "tunnel '{0}': the server cannot reach the cover site", nm),
                    tx("{1}\n"
                       "سایت: {0}\n"
                       "اثر: تا وقتی این سایت از سرور باز نشود، هر پروبِ سانسور به‌جای جوابِ واقعیِ سایت فقط یک قطعِ "
                       "خالی می‌گیرد و پوشش کاری نمی‌کند\n"
                       "چاره: دامنهٔ پوششی‌ای بگذار که از همین سرور باز می‌شود",
                       "{1}\n"
                       "site: {0}\n"
                       "effect: until this site opens from the server, every censor probe gets a bare close instead "
                       "of the site's real answer, and the cover does nothing\n"
                       "fix: pick a cover domain that opens from this server",
                       host, _COVER_WHY.get(why, why)))
        if code == "sockbuf-clamped":
            parts = key.split()
            title = tx("تونلِ «{0}»: بافرِ سوکت به‌اندازه‌ای که خواستی اعمال نشد",
                       "tunnel '{0}': the socket buffer was not applied at the size you asked for", nm)
            if len(parts) == 3 and parts[0] == "send":
                return ("warn", "cfg-clamped", title,
                        tx("بافرِ ارسال: {0} خواسته شد، {1} اعمال شد\n"
                           "چاره: net.core.wmem_max را روی آن نود بالا ببر، یا CAP_NET_ADMIN به سرویس بده",
                           "send buffer: {0} asked, {1} applied\n"
                           "fix: raise net.core.wmem_max on that node, or give the service CAP_NET_ADMIN",
                           _mib(parts[1]), _mib(parts[2])))
            if len(parts) == 3:
                return ("warn", "cfg-clamped", title,
                        tx("بافرِ دریافت: {0} خواسته شد، {1} اعمال شد\n"
                           "چاره: net.core.rmem_max را روی آن نود بالا ببر، یا CAP_NET_ADMIN به سرویس بده",
                           "receive buffer: {0} asked, {1} applied\n"
                           "fix: raise net.core.rmem_max on that node, or give the service CAP_NET_ADMIN",
                           _mib(parts[1]), _mib(parts[2])))
        return ("warn", "cfg-clamped", tx("تونلِ «{0}»: یک تنظیم آن‌طور که خواسته شد اعمال نشد",
                                          "tunnel '{0}': a setting was not applied as asked", nm),
                tx("جزئیات: {0}", "details: {0}", key))
    if kind == "heal":
        if code == "tun-probe":
            what = _HEAL_AXIS.get(str(detail or "").split(":", 1)[0], _ANY_IP)
            return ("ok", "heal", tx("تونلِ «{0}»: بازگشتِ {1}", "tunnel '{0}': {1} is back", nm, what),
                    tx("{0}\nپروبِ نود دید ترافیک واقعاً از این مسیر رد می‌شود",
                       "{0}\nthe node's probe saw traffic really pass on this path", key))
    if kind == "ech":
        host, _, k = key.partition(" ")
        rows = []
        if host:
            rows.append(tx("دامنه: {0}\n", "domain: {0}\n", host))
        if k:
            rows.append(tx("کلیدِ تازهٔ ECH: {0}", "new ECH key: {0}", k))
        return ("ok", "ech-heal", tx("تونلِ «{0}»: ترمیمِ خودکارِ کلیدِ ECH", "tunnel '{0}': ECH key self-heal", nm),
                tx_join("", rows))
    return None


def _edge_named(L, events, nmap):
    names = {e["inner"]: nmap.get(e["node"], "") for e in L.get("edges") or [] if e.get("inner")}
    if not names:
        return events
    out = []
    for e in events:
        d = str(e.get("detail") or "")
        if d.startswith("sni:") and len(names) < 2:
            continue
        for inner, name in names.items():
            d = d.replace(inner, name)
        out.append(dict(e, detail=d))
    return out


def _core_event_marks(events):
    return sorted((((_sint(e.get("ts")), _sint(e.get("seq"))), e) for e in events), key=lambda x: x[0])


def _ingest_core_events(lid, end, nm, events):
    key = lid + "|" + end
    clean = _core_event_marks(events)
    newest = clean[-1][0] if clean else (0, 0)
    last = _ev_state["evseq"].get(key, (0, 0))
    if last is None:
        _ev_state["evseq"][key] = newest
        return
    for at, e in clean:
        if at <= last:
            continue
        ts = at[0] or None
        ekind, ecode, edet = str(e.get("kind") or ""), str(e.get("code") or ""), str(e.get("detail") or "")
        if ekind == "down":
            _ev_state["core_down"][lid] = time.time()
        if ekind == "down" and ecode == "port-roll":
            kv = dict(w.split(":", 1) for w in edet.split() if ":" in w)
            tries, sport = kv.get("tries"), kv.get("sport")
            log_event("ok", "port-roll", tx("تونلِ «{0}»: با چرخشِ پورتِ مبدأ{1}{2} برگشت",
                                            "tunnel '{0}': recovered by a source-port roll{1}{2}", nm,
                                            tx(" پس از {0} تلاش", " after {0} tries", tries) if tries else "",
                                            tx("، با پورتِ {0}", ", on port {0}", sport) if sport else ""), ts=ts)
            continue
        rot = _ev_rot(ekind, ecode)
        if rot:
            detail = ""
            if end == "cli" and rot[2]:
                axis = rot[2]
                val = _ev_value(edet) or _ev_ip(edet)
                rk = lid + ":" + axis
                prev = _ev_state["rotip"].get(rk)
                if val:
                    _ev_state["rotip"][rk] = val
                other = _ev_state["rotip"].get(lid + ":" + _ROT_PARTNER[axis]) or ""
                detail = _rot_pair(axis, prev, val, other)
            log_event(rot[0], rot[3], tx("تونلِ «{0}»: {1}", "tunnel '{0}': {1}", nm, rot[1]), detail, ts=ts)
            continue
        txt = _ev_core_text(ekind, ecode, edet, nm)
        if txt:
            log_event(txt[0], txt[1], txt[2], txt[3], ts=ts)
    _ev_state["evseq"][key] = max(last, newest)


def _ev_key(s):
    a, _, b = str(s or "").partition("-")
    try:
        return int(a), int(b or 0)
    except ValueError:
        return 0, 0


def _ev_next_id():
    global _ev_last
    ms = int(time.time() * 1000)
    last_ms, last_n = _ev_last
    _ev_last = (ms, 0) if ms > last_ms else (last_ms, last_n + 1)
    return "%d-%d" % _ev_last


def _ev_boot():
    global _ev_last
    r = _redis()
    p = r.pipeline(transaction=True)
    p.exists(K_EVENTS)
    p.xrange(K_EVENTS, "-", "+")
    there, rows = p.execute()
    last = (int(time.time() * 1000), 0)
    if there:
        last = max(last, _ev_key(r.xinfo_stream(K_EVENTS)["last-generated-id"]))
    out = [{"ts": _sint(f.get("ts")), "id": eid, "level": f.get("level", ""), "kind": f.get("kind", ""),
            "text": Tx(f.get("fa", ""), f.get("en", "")), "detail": Tx(f.get("dfa", ""), f.get("den", ""))}
           for eid, f in rows]
    _ev_last = last
    out = _ev_prune(out)
    out.sort(key=lambda e: (e["ts"], _ev_key(e["id"])), reverse=True)
    return out


def events_boot():
    global _ev_list
    with _events_lock:
        _ev_list = _ev_boot()


def _ev_all():
    global _ev_list, _ev_last
    if _ev_list is None:
        try:
            _ev_list = _ev_boot()
        except Exception as e:
            log_warn("events", _store_msg(e))
            _ev_list, _ev_last = [], (int(time.time() * 1000), 0)
    return _ev_list


def load_events():
    with _events_lock:
        return list(_ev_all())


def _ev_batch():
    with _events_lock:
        batch = []
        for op in _ev_out[:EV_BATCH]:
            batch.append(op)
            if op[0] == "clear":
                break
        return batch


def _ev_drain():
    batch = _ev_batch()
    if not batch:
        return True
    cut = (int(time.time()) - EVENTS_TTL) * 1000
    p = _redis().pipeline(transaction=True)
    for op in batch:
        if op[0] == "add":
            e = op[1]
            f = {"ts": e["ts"], "level": e["level"], "kind": e["kind"], "fa": str(e["text"]), "en": e["text"].en,
                 "dfa": str(e["detail"]), "den": e["detail"].en}
            p.xadd(K_EVENTS, f, id=e["id"], minid=cut, approximate=True)
        elif op[0] == "clear":
            p.xtrim(K_EVENTS, maxlen=0, approximate=False)
        else:
            p.xtrim(K_EVENTS, minid=cut, approximate=True)
    try:
        res = p.execute(raise_on_error=False)
    except Exception as e:
        log_warn("events", _store_msg(e))
        return False
    for op, r in zip(batch, res):
        if isinstance(r, Exception) and not (op[0] == "add" and "equal or smaller" in str(r)):
            log_warn("events", "events were not saved in Redis: %s" % _en(_store_why(r)))
            return False
    with _events_lock:
        del _ev_out[:len(batch)]
    _ev_saved[0] = time.time()
    return True


def _ev_writer_loop():
    while True:
        _ev_wake.wait(1.0)
        _ev_wake.clear()
        try:
            while _ev_out and _ev_drain():
                pass
        except Exception:
            log_internal("event writer")


def _ev_badge(seen):
    hidden = _ev_hidden()
    mark = _ev_key(seen)
    total = unread = 0
    newest = (0, 0)
    with _events_lock:
        for e in _ev_all():
            if e.get("kind") in hidden:
                continue
            total += 1
            k = _ev_key(e["id"])
            if k > newest:
                newest = k
            if k > mark:
                unread += 1
    return total, "%d-%d" % newest, unread


def _ev_cat(t):
    return EV_TYPE_GROUP[t]


def _ev_hidden():
    return set(get_settings()["log_hidden"])


def _ev_shown(evs, hidden):
    return [e for e in evs if e.get("kind") not in hidden] if hidden else list(evs)


def _ev_prune(evs, now=None):
    cut = (time.time() if now is None else now) - EVENTS_TTL
    return [e for e in evs if isinstance(e, dict) and _sint(e.get("ts")) >= cut]


def ev_sweep():
    global _ev_list
    with _events_lock:
        _ev_list = _ev_prune(_ev_all())
        if not _ev_out or _ev_out[-1][0] != "trim":
            _ev_out.append(("trim",))
    _ev_wake.set()


def log_event(level, kind, text, detail="", ts=None):
    now = int(time.time())
    at = min(int(ts), now) if ts else now
    with _events_lock:
        lst = _ev_all()
        e = {"ts": at, "id": _ev_next_id(), "level": level, "kind": kind,
             "text": Tx(str(text), str(_en(text))), "detail": Tx(str(detail), str(_en(detail)))}
        pos = next((i for i, x in enumerate(lst) if _sint(x.get("ts")) <= at), len(lst))
        lst.insert(pos, e)
        if at >= now - EVENTS_TTL:
            _ev_out.append(("add", e))
    _ev_wake.set()


def _link_mark(L):
    seen, blind = [], []
    for k in ("a_node", "b_node"):
        m = (_cache_get(L[k]) or {}).get("marks")
        if not m:
            continue
        if not m["seen"][0]:
            blind.append(m["seen"][1])
            continue
        seen.append(m["tun"].get(L["name"]) or (False, m["seen"][1]))
    if not seen or any(ok is None for ok, _ in seen):
        return None, None
    if all(ok for ok, _ in seen):
        return True, max([at for _, at in seen] + blind)
    return False, min(at for ok, at in seen if not ok)


def _link_blind(L):
    return [k for k in ("a_node", "b_node") if not _link_side_health(L, k)[1]]


def _leak_end(L, nmap):
    for k in ("a_node", "b_node"):
        h = _link_side_health(L, k)[0]
        if isinstance(h, dict) and h.get("leak"):
            return nmap.get(L.get(k), ""), str(h["leak"])
    return None


def _link_down_reason(L, nmap, silent=False):
    leak = _leak_end(L, nmap)
    if leak:
        return tx("روی «{0}» مسیرِ نشانیِ همتا به {1} می‌رود، نه به تونل — اینترفیسِ دیگری همین سابنت یا همین نشانی را دارد",
                  "on '{0}' the route to the peer address goes to {1}, not the tunnel — another interface holds the same subnet or address",
                  *leak)
    blind = _link_blind(L)
    if blind:
        seen = "b_node" if blind[0] == "a_node" else "a_node"
        return tx("فقط سرِ «{0}» دیده می‌شود و تونل را قطع می‌بیند؛ سرِ «{1}» از پنل در دسترس نیست",
                  "only end '{0}' is visible and sees the tunnel down; end '{1}' is unreachable from the panel",
                  nmap.get(L.get(seen), ""), nmap.get(L.get(blind[0]), ""))
    if link_drift(L["id"]):
        return tx("IP عوض شده — نیازمندِ بازسازی", "the IP changed — needs a rebuild")
    if silent:
        return tx("هستهٔ تونل از این قطعی هیچ گزارشی نداد — احتمالاً هستهٔ یک سر از کار افتاده",
                  "the tunnel core reported nothing about this outage — the core on one end probably died")
    return tx("قابلِ دسترسی نیست (کریر/سرِ مقابل)", "unreachable (carrier / other end)")


def _ev_flip(store, key, state, since, first):
    prev = store.get(key)
    if prev and prev[0] == state:
        return None, prev
    at = max(since, prev[1]) if prev else since
    store[key] = (state, at, bool(prev) and not first)
    return (at if prev and not first else None), prev


def _fa_span(secs):
    s = max(1, int(round(secs)))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    parts = [tx("{0} {1}", "{0} {1}", v, unit) for v, unit in
             ((d, tx("روز", "d")), (h, tx("ساعت", "h")), (m, tx("دقیقه", "min")), (s, tx("ثانیه", "s"))) if v]
    return tx_join(" و ", parts[:2], " and ")


def _name_key(name):
    return [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", name)]


def _ev_clusters(items, key):
    out = []
    for it in sorted(items, key=lambda h: h[key]):
        if out and it[key] - out[-1][0][key] <= NODE_GROUP_SECS:
            out[-1].append(it)
        else:
            out.append([it])
    return out


def _node_path_rows(nodes, members, t0):
    st = _ev_state["nodes"]
    rows = []
    for key, behind in ((tx("مستقیم", "direct"), False), (tx("پشتِ پروکسی", "behind a proxy"), True)):
        path = [n["id"] for n in nodes if bool(n.get("proxy_on")) == behind]
        down = [nid for nid in path if nid in members]
        others = [nid for nid in path if nid not in members and nid in st
                  and not (st[nid][0] is False and (st[nid][1] < t0 or not st[nid][2]))]
        if others or down:
            up = sum(1 for nid in others if st[nid][0])
            rows.append(tx("{0}: {1} از {2} آنلاین ماندند", "{0}: {1} of {2} stayed online",
                           key, up, len(others) + len(down)))
    return rows


def _names_row(names, members):
    return tx("نودها: {0}", "nodes: {0}", sorted((names[nid] for nid in members), key=_name_key))


def _node_events(nodes, first):
    st, held = _ev_state["nodes"], _ev_state["held"]
    marks = {}
    for n in nodes:
        m = (_cache_get(n["id"]) or {}).get("marks")
        if not m or not m["conf"]:
            continue
        marks[n["id"]] = m
        online, since = m["conf"]
        at, prev = _ev_flip(st, n["id"], online, since, first)
        if at is not None:
            held.append({"nid": n["id"], "up": online, "at": at, "held": time.time(),
                         "down": prev[1] if online and prev[2] else None})
    names = {n["id"]: n.get("name", "") for n in nodes}
    for nid in [k for k in st if k not in names]:
        st.pop(nid, None)
    held[:] = [h for h in held if h["nid"] in names]

    now = time.time()
    pending = [m["node"][1] for m in marks.values() if not m["node"][0] and m["conf"][0]]
    for grp in _ev_clusters([h for h in held if not h["up"]], "at"):
        t0 = grp[0]["at"]
        if (now - min(h["held"] for h in grp) < NODE_HOLD_SECS
                and any(abs(p - t0) <= NODE_GROUP_SECS for p in pending)):
            continue
        members = {h["nid"] for h in grp}
        if len(grp) == 1:
            log_event("bad", "node-down", tx("نودِ «{0}»: آفلاین شد", "node '{0}': offline", names[grp[0]["nid"]]), ts=t0)
        else:
            rows = _node_path_rows(nodes, members, t0)
            rows.append(_names_row(names, members))
            log_event("bad", "node-down", tx("{0} نود با هم آفلاین شدند", "{0} nodes went offline together", len(grp)),
                      tx_join("\n", rows), ts=t0)
        held[:] = [h for h in held if h not in grp]

    downs = {h["nid"] for h in held if not h["up"]}
    ups = [h for h in held if h["up"]]
    for grp in _ev_clusters([h for h in ups if h["down"] is not None], "down") + [
            [h] for h in ups if h["down"] is None]:
        members = {h["nid"] for h in grp}
        if members & downs:
            continue
        d0 = grp[0]["down"]
        waiting = d0 is not None and any(
            s[0] is False and s[2] and abs(s[1] - d0) <= NODE_GROUP_SECS
            for nid, s in st.items() if nid not in members)
        if waiting and now - min(h["held"] for h in grp) < NODE_HOLD_SECS:
            continue
        last = max(h["at"] for h in grp)
        if len(grp) == 1:
            nm = names[grp[0]["nid"]]
            tail = tx(" — {0} قطع بود", " — it was down for {0}", _fa_span(last - d0)) if d0 is not None else ""
            log_event("ok", "node-up", tx("نودِ «{0}»: آنلاین شد{1}", "node '{0}': online{1}", nm, tail), ts=last)
        else:
            log_event("ok", "node-up", tx("{0} نود دوباره آنلاین شدند — {1} قطع بودند",
                                          "{0} nodes came back online — they were down for {1}", len(grp), _fa_span(last - d0)),
                      _names_row(names, members), ts=last)
        held[:] = [h for h in held if h not in grp]


def _events_once():
    nodes = load_nodes()
    links = load_links()
    nmap = {n["id"]: n.get("name", "") for n in nodes}
    first = not _ev_state["init"]
    _node_events(nodes, first)

    seen = set()
    for L in links:
        lid = L["id"]
        seen.add(lid)
        if not L.get("enabled", True):
            _ev_state["links"].pop(lid, None)
            _ev_state["links_coarse_down"].discard(lid)
            continue
        up, since = _link_mark(L)
        if up is None:
            continue
        at, _ = _ev_flip(_ev_state["links"], lid, up, since, first)
        if at is None:
            continue
        nm = L.get("name", "")
        precise_core = L.get("type") == "core"
        if up:
            _ev_state["coarse_hold"].pop(lid, None)
            if not precise_core or lid in _ev_state["links_coarse_down"]:
                log_event("ok", "link-up", tx("تونلِ «{0}»: وصل شد", "tunnel '{0}': up", nm), ts=at)
            _ev_state["links_coarse_down"].discard(lid)
        elif not precise_core or _link_blind(L):
            log_event("bad", "link-down", _down_title(nm), _link_down_reason(L, nmap), ts=at)
            if precise_core:
                _ev_state["links_coarse_down"].add(lid)
        else:
            _ev_state["coarse_hold"][lid] = at
    for lid in [k for k in _ev_state["links"] if k not in seen]:
        _ev_state["links"].pop(lid, None)
        _ev_state["links_coarse_down"].discard(lid)

    seen = set()
    todo = [L for L in links if L.get("type") == "core" and L.get("enabled", True)]

    srcneed = [L for L in links if L.get("type") == "core" and L.get("enabled", True) and L.get("ip_rotate")
               and not _ev_state["rotip"].get(L["id"] + ":src")]

    def _ps(L):
        try:
            return api_peer_status({"id": L["id"]})
        except Exception:
            return None
    for L, ps in zip(srcneed, parallel_map(_ps, srcneed)):
        for ax in ("src", "dst"):
            a = str(((ps or {}).get(ax) or {}).get("active") or "")
            if a and not _ev_state["rotip"].get(L["id"] + ":" + ax):
                _ev_state["rotip"][L["id"] + ":" + ax] = a

    _nodes = {n["id"]: n for n in nodes}

    def _es(t):
        L, end = t
        try:
            return _edge_status_of(L, _nodes.get(_node_id_of(L, end)), _EV_END_MISSING[end])
        except Exception:
            return None
    ends = [(L, e) for L in todo for e in ("cli", "srv")]
    pre = dict(zip(((L["id"], e) for L, e in ends), parallel_map(_es, ends)))
    for L in todo:
        lid = L["id"]
        seen.add(lid)
        nm = L.get("name", "")
        for end in ("cli", "srv"):
            if first:
                _ev_state["evseq"].setdefault(lid + "|" + end, None)
            r = pre.get((lid, end))
            if not r or "error" in r:
                continue
            try:
                if end == "cli":
                    _ev_seed_axes(L, r.get("active"))
                _ingest_core_events(lid, end, nm, _edge_named(L, r.get("events"), nmap))
            except Exception:
                continue
    for k in [k for k in _ev_state["evseq"] if k.split("|", 1)[0] not in seen]:
        _ev_state["evseq"].pop(k, None)
    for rk in [k for k in _ev_state["rotip"] if k.rsplit(":", 1)[0] not in seen]:
        _ev_state["rotip"].pop(rk, None)

    live = {L["id"]: L for L in links if L.get("enabled", True)}
    now = time.time()
    for lid, at in list(_ev_state["coarse_hold"].items()):
        L = live.get(lid)
        if L is None or _ev_state["core_down"].get(lid, 0) >= at - CORE_SILENT_SECS:
            del _ev_state["coarse_hold"][lid]
        elif now - at >= CORE_SILENT_SECS:
            del _ev_state["coarse_hold"][lid]
            _ev_state["links_coarse_down"].add(lid)
            log_event("bad", "link-down", _down_title(L.get("name", "")),
                      _link_down_reason(L, nmap, silent=True), ts=at)
    for lid in [k for k in _ev_state["core_down"] if k not in live]:
        del _ev_state["core_down"][lid]

    _ev_state["init"] = True


def events_loop():
    while True:
        time.sleep(15)
        try:
            _events_once()
            ev_sweep()
        except Exception:
            pass


def api_events(d):
    cut = time.time() - EVENTS_TTL
    hidden = _ev_hidden()
    recent = [e for e in load_events() if _sint(e.get("ts")) >= cut]
    evs = [dict(e, cat=_ev_cat(e.get("kind"))) for e in _ev_shown(recent, hidden)]
    return {"ok": True, "events": evs, "hidden": sorted(hidden), "hidden_out": len(recent) - len(evs)}


def api_events_clear(d):
    with _events_lock:
        _ev_all()[:] = []
        _ev_out.append(("clear",))
    _ev_wake.set()
    return {"ok": True}


PF_PORT_LABELS = {"listen_port": tx("پورتِ ورودی", "the listen port"), "dst_port": tx("پورتِ مقصد", "the destination port")}


def _pf_field(k, v):
    if k in PF_PORT_LABELS:
        p = _sint(v)
        if not 1 <= p <= 65535:
            raise Bad("bad_port", "{0} باید بینِ 1 تا 65535 باشد", "{0} must be from 1 to 65535", PF_PORT_LABELS[k])
        return p
    if k == "dst_ips":
        raw = v if isinstance(v, list) else re.split(r"[\s,]+", str(v))
        ips = [str(x).strip() for x in raw if str(x).strip()]
        if not ips or not all(is_ipv4(x) for x in ips):
            raise Bad("bad_dst_ips", "فهرستِ آی‌پیِ مقصد باید حداقل یک آدرسِ IPv4 داشته باشد",
                      "the destination IP list must have at least one IPv4 address")
        return ips
    if k == "listen_ip":
        s = str(v).strip()
        if not is_ipv4(s):
            raise Bad("bad_listen_ip", "آی‌پیِ شنود نامعتبر است", "invalid listen IP")
        return s
    if k == "iface":
        s = str(v).strip()
        if not re.match(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,14}$", s):
            raise Bad("bad_iface", "نامِ کارتِ شبکه نامعتبر است", "invalid network interface name")
        return s
    if k == "interval_min":
        m = _sint(v)
        if not 1 <= m <= 1440:
            raise Bad("bad_interval", "بازهٔ چرخش باید بینِ 1 تا 1440 دقیقه باشد", "the rotation interval must be from 1 to 1440 minutes")
        return m
    return v


def _pf_name(v):
    s = str(v).strip()
    if not re.match(r"^[A-Za-z0-9_]{1,40}$", s):
        raise Bad("bad_portfw_name", "نامِ پورت‌فوروارد نامعتبر است — فقط حروف/عدد و «_» (1 تا 40 کاراکتر) مجاز است",
                  "invalid port-forward name — only letters, digits and _ (1 to 40 characters)")
    return s


def _pf_push(n, endpoint, body, ret="name"):
    r = node_call(n, endpoint, "POST", body, timeout=NODE_OP_TIMEOUT)
    if not r.get("ok"):
        raise Bad("node_failed", r.get("error") or tx("نود کار را انجام نداد", "the node did not do it"))
    _refresh_cache([n["id"]])
    return {"ok": True, ret: r.get(ret)}


def _pf_body(d, listen_port, dst_port, dst_ips, rotate, interval_min):
    body = {"listen_port": _pf_field("listen_port", listen_port),
            "dst_port": _pf_field("dst_port", dst_port),
            "dst_ips": _pf_field("dst_ips", dst_ips),
            "rotate": rotate}
    if rotate:
        body["interval_min"] = _pf_field("interval_min", interval_min)
    if d.get("iface"):
        body["iface"] = _pf_field("iface", d["iface"])
    if d.get("listen_ip"):
        body["listen_ip"] = _pf_field("listen_ip", d["listen_ip"])
    return body


def _direction_path(link):
    family = (link.get("cdn_carrier") or link.get("transport")) if link["type"] == "core" else link["type"]
    a_carrier = b_carrier = family.upper()
    if link.get("cdn_uplink"):
        names = {"direct": "مستقیم", "stream": "CDN", "chunked": "CDN تکه‌ای"}
        up, down = (family.upper() + " · " + names[link[k]] for k in ("cdn_uplink", "cdn_downlink"))
        a_carrier, b_carrier = (down, up) if _srv_is_a(link) else (up, down)
    elif link.get("http_direct_return"):
        direct, cdn = family.upper() + " · مستقیم", family.upper() + " · CDN"
        direct_from_a = _srv_is_a(link) != bool(link.get("http_direct_upload"))
        a_carrier, b_carrier = (direct, cdn) if direct_from_a else (cdn, direct)
    if family == "raw":
        def raw_label(profile):
            return "RAW · " + profile.upper() + (" " + str(link["raw_proto"]) if profile == "bare" and link.get("raw_proto") else "")
        up, down = map(raw_label, _raw_pair_of({}, link))
        a_carrier, b_carrier = (down, up) if _srv_is_a(link) else (up, down)
    edges = [ip for e in link.get("edges") or [] for ip in
             (e.get("ips") or [(get_node(e["node"]) or {}).get("host", "")])]
    targets = edges or list(link.get("ws_edge_ips") or [])
    edge = targets[0] if len(targets) == 1 else link.get("edge_ip", "")
    reason = ""
    if any(link.get(k) for k in _RAW_DOWN_IPS):
        reason = "آی‌پی رفت و برگشت این تونل متفاوت است. مسیر جهت‌دار برای هر نود یک آی‌پی مشترک می‌خواهد."
    elif link.get("ip_rotate"):
        reason = "چرخش آی‌پی روی این تونل فعال است."
    elif len(targets) > 1:
        reason = "این تونل چند نشانی لبه دارد. مسیر جهت‌دار فقط یک نشانی ثابت را می‌پذیرد."
    elif (edge or targets) and not is_ipv4(edge.split(":")[0]):
        reason = "نشانی لبه باید یک آی‌پی ثابت نسخهٔ ۴ باشد."
    fields = {k: link[k] for k in ("id", "name", "a_node", "b_node", "a_ip", "b_ip")}
    fields.update(a_carrier=a_carrier, b_carrier=b_carrier, edge=edge, fixed=not reason)
    fields["pin"] = hashlib.sha256(_enc(fields).encode()).hexdigest()[:24]
    fields["subnet"] = link["subnet"]
    fields["unavailable_reason"] = reason
    return fields


def _direction_plan(row, links, paths=None):
    ingress = row["ingress"]
    def leg(key, start):
        link = links.get(row.get(key))
        if not link or start not in (link["a_node"], link["b_node"]):
            raise Bad("direction_path", "مسیر انتخاب‌شده به این نود وصل نیست. تونل و دو سر آن را بررسی کنید.")
        path = paths[link["id"]] if paths is not None else _direction_path(link)
        if not path["fixed"]:
            raise Bad("direction_pool", path["name"] + " · " + path["unavailable_reason"])
        if row["pins"].get(key) != path["pin"]:
            raise Bad("direction_pin", "کریر، نود یا آی‌پی تونل عضو تغییر کرده است. مسیر را بررسی و دوباره ثبت کنید.")
        is_a = start == link["a_node"]
        end = link["b_node" if is_a else "a_node"]
        net = ipaddress.ip_network(link["subnet"], strict=False)
        def port(at_a):
            host = overlay_host(link["type"], link.get("server_side"), at_a)
            bind = link["a_ip" if at_a else "b_ip"]
            peer = path["edge"] if link.get("edges") else link["b_ip" if at_a else "a_ip"]
            return {"lane": key, "dev": link["name"], "local": str(net[host]), "remote": str(net[3 - host]),
                    "outer": [bind, peer]}
        return end, port(is_a), port(not is_a)
    exit_node, up_tx, up_rx = leg("up", ingress)
    relay, down_rx, down_tx = leg("down", ingress)
    def plan(role, rx, tx):
        result = {"name": row["name"], "role": role, "rx": rx, "tx": tx, "subnet": row["subnet"], "mtu": row["mtu"]}
        if row.get("generation"):
            result["generation"] = row["generation"]
        return result
    ends = {ingress: plan("entry", down_rx, up_tx)}
    if exit_node == relay:
        if row.get("via"):
            raise Bad("direction_via", "وقتی دو مسیر به یک نود می‌رسند، تونل رابط لازم نیست.")
        ends[exit_node] = plan("exit", up_rx, down_tx)
    else:
        target, via_tx, via_rx = leg("via", exit_node)
        if target != relay:
            raise Bad("direction_via", "تونل رابط باید دو نود مقابل ورودی را به هم وصل کند.")
        ends[exit_node] = plan("exit", up_rx, via_tx)
        ends[relay] = plan("relay", via_rx, down_tx)
    return ends


def _direction_network(value):
    try:
        net = ipaddress.IPv4Network(str(value))
        if net.prefixlen == 30 and any(net.subnet_of(ipaddress.IPv4Network(v)) for v in
                                       ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            return net
    except ValueError:
        pass
    raise Bad("direction_subnet", "یک شبکهٔ خصوصی آزاد با پیشوند ۳۰ وارد کنید.")


def _direction_free(occupied):
    pool = ipaddress.IPv4Network("10.240.0.0/16")
    candidate = int(pool.network_address)
    for net in sorted((n for n in occupied if n.version == 4 and n.overlaps(pool)), key=lambda n: int(n.network_address)):
        if int(net.network_address) > candidate + 3:
            break
        candidate = max(candidate, (int(net.broadcast_address) + 4) & ~3)
    if candidate + 3 > int(pool.broadcast_address):
        raise Bad("direction_subnet", "بازهٔ خودکار پر شده است. یک شبکهٔ خصوصی آزاد وارد کنید.")
    return ipaddress.IPv4Network((candidate, 30))


def _direction_view(row, links, paths, drift):
    if any(row.get(k) in drift for k in ("up", "down", "via")):
        return {}, "آی‌پی فعال یکی از تونل‌ها با آی‌پی ثبت‌شده فرق دارد. ابتدا تونل عضو را بررسی کنید."
    try:
        ends = _direction_plan(row, links, paths)
    except Bad as e:
        return {}, str(e)
    if any(not links[row[k]].get("enabled", True) for k in ("up", "down", "via") if row.get(k)):
        return {}, "یکی از تونل‌های این مسیر خاموش است."
    return ends, ""


_direction_cache = (None, None, None, frozenset(), {}, {}, {})
_direction_cache_lock = threading.Lock()


def _direction_index():
    global _direction_cache
    with _direction_cache_lock:
        links, routes = _LINKS.snap.by_id, _M.directional
        with _drift_lock:
            drift = frozenset(_drift)
        nodes = _NODES.snap
        old_links, old_routes, old_nodes, old_drift, by_node, views, paths = _direction_cache
        if links is not old_links or nodes is not old_nodes:
            paths = {lid: _direction_path(link) for lid, link in links.items()}
        if links is not old_links or routes is not old_routes or nodes is not old_nodes or drift != old_drift:
            by_node, views = {}, {}
            for rid, row in sorted(routes.items(), key=lambda item: int(item[1]["name"][5:])):
                ends, error = _direction_view(row, links, paths, drift)
                views[rid] = (ends, error)
                if row.get("paused"):
                    continue
                for nid, plan in ends.items():
                    by_node.setdefault(nid, {})[rid] = plan
            _direction_cache = (links, routes, nodes, drift, by_node, views, paths)
        return paths, routes, by_node, views


def _sync_directional(node, snapshot):
    desired = _direction_index()[2].get(node["id"], {})
    previous = snapshot.get("directional") or {}
    if desired == previous:
        return
    nid = node["id"]
    with _pc_lock:
        cached = _pc.get(nid)
        if not cached or cached["list"] is not snapshot:
            return
        cached["direction_sync"] = (desired, "sending")
    result = node_call(node, "directional", "POST", {"routes": desired, "previous": previous}, timeout=NODE_OP_TIMEOUT)
    with _pc_lock:
        if _pc.get(nid) is not cached:
            return
        if result.get("ok"):
            cached["list"] = dict(snapshot, directional=desired, direction_errors=result.get("errors") or {})
            cached.pop("direction_sync", None)
        else:
            cached["direction_sync"] = (desired, "delivery_error")


_DIRECTION_ERRORS = {
    "member_missing": "رابط یا آی‌پی داخلی تونل عضو در دسترس نیست",
    "member_changed": "آی‌پی فعال تونل عضو با انتخاب ثبت‌شده فرق دارد",
    "member_mtu": "اندازهٔ بسته برای تونل عضو بزرگ است",
    "device_busy": "نام رابط این مسیر روی نود اشغال است",
    "subnet_busy": "شبکهٔ داخلی با آدرس یا مسیر موجود روی نود هم‌پوشانی دارد"
}


def _direction_step(rid, nid, plan, paused):
    cached = _cache_get(nid) or {}
    snapshot = cached.get("list") or {}
    recorded = (snapshot.get("directional") or {}).get(rid)
    target = None if paused else plan
    detail = ""
    if (snapshot.get("offline") or (cached.get("ping") or {}).get("offline")
            or cached and time.time() - cached["sampled"] > TF_MAX_GAP):
        state = "offline"
    elif snapshot.get("error"):
        state = "report_error"
    elif snapshot.get("configs") is not None and recorded == target:
        reason = (snapshot.get("direction_errors") or {}).get(rid)
        state = "failed" if reason else "applied"
        if reason:
            detail = _DIRECTION_ERRORS.get(reason, "کرنل نود نتوانست مسیر را اعمال کند")
    else:
        sync, status = cached.get("direction_sync", ({}, "pending"))
        state = status if sync.get(rid) == target else "pending"
    return {"node": nid, "role": plan["role"], "state": state, "detail": detail}


def _direction_traffic_nodes(row):
    return {row["ingress"], *row.get("past_ingress", ())}


def _direction_traffic(row, active):
    dev = row["name"]
    totals = None
    for nid in _direction_traffic_nodes(row):
        sample = _tf_read(nid, (dev,)).get(dev)
        if not sample:
            continue
        if totals is None:
            totals = {"rx_bps": None, "tx_bps": None, "rx_total": 0, "tx_total": 0}
        totals["rx_total"] += sample["crx"]
        totals["tx_total"] += sample["ctx"]
        if active and nid == row["ingress"] and dev in ((_cached_ping(nid).get("stats") or {}).get("net") or {}):
            totals.update(rx_bps=sample["rx_bps"], tx_bps=sample["tx_bps"])
    return totals


def api_directional(d):
    _store_ready()
    paths, routes, _, views = _direction_index()
    rows = []
    for rid, (ends, error) in views.items():
        row = routes[rid]
        steps = [_direction_step(rid, nid, plan, row.get("paused")) for nid, plan in ends.items()]
        active = not row.get("paused") and steps and steps[0]["state"] == "applied"
        rows.append(dict(row, id=rid, error=error, steps=steps,
                         traffic=_direction_traffic(row, active)))
    return {"ok": True, "routes": rows, "paths": list(paths.values()),
            "nodes": [{"id": n["id"], "name": n["name"]} for n in load_nodes()]}


def _direction_test(d, speed):
    _store_ready()
    rid = str(d.get("id") or "")
    _, routes, _, views = _direction_index()
    row = routes.get(rid)
    if not row or row["revision"] != d.get("revision"):
        raise Bad("direction_stale", "مسیر تغییر کرده یا حذف شده است. فهرست را تازه کنید.")
    ends, error = views[rid]
    if error:
        raise Bad("direction_invalid", error)
    if row.get("paused"):
        raise Bad("direction_paused", "ابتدا مسیر را روشن کنید.")
    if any(_direction_step(rid, nid, plan, False)["state"] != "applied" for nid, plan in ends.items()):
        raise Bad("direction_not_ready", "برای تست، همهٔ نودهای مسیر باید تنظیمات را تأیید کنند.")
    node = get_node(row["ingress"])
    if not node:
        raise _no_node()
    if speed:
        exit_id = next(nid for nid, plan in ends.items() if plan["role"] == "exit")
        server = get_node(exit_id)
        if not server:
            raise _no_node()
        args = {"id": rid, "name": row["name"]}
        result = _speed_between(server, node, dict(args, plan=ends[exit_id]), dict(args, plan=ends[node["id"]]))
    else:
        result = node_call(node, "directional-check", "POST", {"id": rid, "plan": ends[node["id"]]}, timeout=8)
        if not result.get("ok"):
            if result.get("offline"):
                raise Bad("direction_offline", "نود ورودی در دسترس نیست.")
            if result.get("error") == "direction_not_ready":
                raise Bad("direction_not_ready", "تنظیمات فعلی مسیر هنوز روی نود ورودی اعمال نشده است.")
            raise Bad("direction_probe_failed", "نود ورودی نتوانست تست اتصال این مسیر را اجرا کند.")
    if (_M.directional.get(rid) or {}).get("revision") != row["revision"]:
        raise Bad("direction_stale", "مسیر هنگام تست تغییر کرد. تست را دوباره اجرا کنید.")
    return result


def api_directional_set(d):
    _store_ready()
    rid = str(d.get("id", ""))
    if not re.fullmatch("[0-9a-f]{12}", rid):
        raise Bad("direction_id", "شناسهٔ مسیر معتبر نیست.")
    with _reg_lock:
        uncertain = _M.bad.intersection(("directional", "sequences"))
        if uncertain:
            _store_resync(uncertain)
        old = _M.directional.get(rid)
        if d.get("delete") is True:
            row = None
        else:
            links = _LINKS.snap.by_id
            occupied = [ipaddress.ip_network(l["subnet"], strict=False) for l in links.values()]
            occupied.extend(_direction_network(x["subnet"]) for key, x in _M.directional.items() if key != rid)
            subnet = d.get("subnet") or (old or {}).get("subnet")
            net = _direction_network(subnet) if subnet else _direction_free(occupied)
            mtu = _int_in(d.get("mtu", 1180), 576, 9000, Bad("direction_mtu", "اندازهٔ بسته باید بین ۵۷۶ و ۹۰۰۰ باشد."))
            row = {k: str(d.get(k) or "") for k in ("ingress", "up", "down", "via")}
            supplied = d.get("pins")
            if not isinstance(supplied, dict):
                raise Bad("direction_pin", "انتخاب مسیرهای آپلود و دانلود را بررسی کنید.")
            row["pins"] = {k: str(supplied.get(k, "")) for k in ("up", "down", "via") if row[k]}
            if old:
                name = old["name"]
            else:
                number = _M.sequences.get("route", 0) + 1
                if number > 999999999:
                    raise Bad("direction_limit", "شماره‌های قابل استفاده برای نام مسیر تمام شده‌اند.")
                name = f"route{number}"
            row.update(name=name, subnet=str(net), mtu=mtu, generation=(old or {}).get("generation", ""),
                       paused=bool((old or {}).get("paused")))
            if old:
                past = _direction_traffic_nodes(old) - {row["ingress"]}
                if past:
                    row["past_ingress"] = sorted(past)
            _direction_plan(row, links)
            if any(other.version == 4 and net.overlaps(other) for other in occupied):
                raise Bad("direction_overlap", "این شبکهٔ داخلی با یکی از تونل‌ها یا مسیرهای ثبت‌شده هم‌پوشانی دارد.")
        current = {k: v for k, v in old.items() if k != "revision"} if old else None
        if current == row:
            return {"ok": True}
        if (old or {}).get("revision", "") != d.get("revision", ""):
            raise Bad("direction_stale", "مسیر هم‌زمان تغییر کرده است. فهرست را تازه کنید.")
        if row is not None:
            row["revision"] = secrets.token_hex(8)
        with store_tx() as t:
            if row is not None and old is None:
                t.sequence("route", number)
            t.directional(rid, row)
        if row is None and old:
            for nid in _direction_traffic_nodes(old):
                _tf_forget(nid, (old["name"],))
    if row:
        _operation_watch("route-" + row["revision"], "directional", "routeApply", rid, _route_operation(rid, row["revision"]))
    return {"ok": True}


def api_directional_action(d):
    _store_ready()
    rid, action = str(d.get("id") or ""), d.get("action")
    with _reg_lock:
        row = _M.directional.get(rid)
        if not row or row["revision"] != d.get("revision"):
            raise Bad("direction_stale", "مسیر تغییر کرده یا حذف شده است. فهرست را تازه کنید.")
        if action == "reset":
            for nid in _direction_traffic_nodes(row):
                _tf_reset(nid, (row["name"],))
            return {"ok": True}
        if action not in ("enable", "disable", "rebuild"):
            raise Bad("direction_action", "عملیات مسیر معتبر نیست.")
        if action == "rebuild" and row.get("paused"):
            raise Bad("direction_paused", "ابتدا مسیر را روشن کنید.")
        if action != "disable":
            _, error = _direction_index()[3][rid]
            if error:
                raise Bad("direction_invalid", error)
        revision = secrets.token_hex(8)
        updated = dict(row, paused=action == "disable", revision=revision, generation=revision)
        with store_tx() as t:
            t.directional(rid, updated)
    _operation_watch("route-" + revision, "directional", action, rid, _route_operation(rid, revision))
    return {"ok": True}


def api_portfw(d):
    _require(d, ["node", "listen_port", "dst_port", "dst_ips"])
    n = get_node(d["node"])
    if not n:
        raise _no_node()
    body = _pf_body(d, d["listen_port"], d["dst_port"], d["dst_ips"], bool(d.get("rotate")), d.get("interval_min"))
    return _pf_push(n, "portfw", body)


def _pf_key(node_id, name):
    return str(node_id) + str(name)


def _pf_lip_gone(c, node_ips):
    lip = c.get("listen_ip") or ""
    return bool(lip and node_ips and lip not in node_ips)


def _pf_load_order():
    _store_ready()
    return list(_M.pforder)


def _pf_sorted(seq, key_of):
    order = _pf_load_order()
    rank = {k: i for i, k in enumerate(order)}
    big = len(order)
    return [x for _, x in sorted(enumerate(seq), key=lambda p: (rank.get(key_of(p[1]), big), p[0]))]


_pf_last = {}
_pf_lock = threading.Lock()


def _pf_node_configs(nid):
    r = _cached_list(nid)
    if r.get("configs") is None:
        with _pf_lock:
            return _pf_last.get(nid, []), None
    cfgs = [c for c in r["configs"] if c.get("type") == "portfw"]
    with _pf_lock:
        _pf_last[nid] = cfgs
    return cfgs, r.get("health") or {}


def _pf_natural_keys():
    return [_pf_key(n["id"], c.get("name")) for n in load_nodes()
            for c in _pf_node_configs(n["id"])[0] if c.get("name")]


def _reorder_portfw(a, targets):
    natural = _pf_natural_keys()
    with _reg_lock:
        cur = _pf_sorted(natural, lambda k: k)
        if a not in cur or any(b not in cur for b in targets):
            raise _no_item()
        for b in targets:
            ia, ib = cur.index(a), cur.index(b)
            cur[ia], cur[ib] = cur[ib], cur[ia]
        with store_tx() as t:
            t.pforder(cur)
    return {"ok": True}


def api_portfw_list(d):
    q = _list_query(d)
    all_pf = []
    nodes = load_nodes()
    ids = {n["id"] for n in nodes}
    with _pf_lock:
        for nid in [k for k in _pf_last if k not in ids]:
            _pf_last.pop(nid, None)
    for n in nodes:
        cfgs, h = _pf_node_configs(n["id"])
        node_ips = _flat_ips(_cached_ping(n["id"]))
        node_ip = node_ips[0] if len(node_ips) == 1 else ""
        tf = _tf_read(n["id"])
        for c in cfgs:
            if q:
                hay = (n["name"].lower(), str(c.get("name") or "").lower(), str(c.get("listen_port", "")),
                       str(c.get("dst_port", "")), str(c.get("iface") or "").lower(), c.get("listen_ip") or node_ip,
                       *c.get("dst_ips", []))
                if not _q_match(q, [v for v in hay if v]):
                    continue
            t = tf.get("pf:" + str(c.get("name") or ""))
            bw = _tf_fields(t) if t else {"rx_bps": 0.0, "tx_bps": 0.0, "rx_total": 0, "tx_total": 0}
            all_pf.append({"node": n["name"], "node_id": n["id"], "name": c.get("name"),
                           "iface": c.get("iface"), "listen_port": c.get("listen_port"),
                           "listen_ip": c.get("listen_ip") or "", "node_ip": node_ip,
                           "lip_gone": _pf_lip_gone(c, node_ips),
                           "dst_port": c.get("dst_port"), "dst_ips": c.get("dst_ips", []),
                           "switch_interval": c.get("switch_interval", 0),
                           "enabled": c.get("enabled", True) is not False,
                           "health": h.get(c.get("name")) if h is not None else None, "offline": h is None,
                           **bw})
    all_pf = _pf_sorted(all_pf, lambda it: _pf_key(it["node_id"], it["name"]))
    return {"portfw": all_pf, "total": len(all_pf)}


def api_portfw_edit(d):
    _require(d, ["node", "name"])
    n = get_node(d["node"])
    if not n:
        raise _no_node()
    to = get_node(d["to_node"]) if str(d.get("to_node") or "").strip() else n
    if not to:
        raise _no_node()
    if to["id"] != n["id"]:
        return _pf_move(n, to, _pf_name(d["name"]), d)
    body = {"name": _pf_name(d["name"])}
    for k in ("listen_port", "dst_port", "dst_ips", "iface", "listen_ip"):
        if d.get(k) not in (None, ""):
            body[k] = _pf_field(k, d[k])
    if d.get("listen_ip") == "":
        body["listen_ip"] = ""
    if "rotate" in d:
        body["rotate"] = bool(d["rotate"])
    if body.get("rotate", True) and d.get("interval_min") not in (None, ""):
        body["interval_min"] = _pf_field("interval_min", d["interval_min"])
    return _pf_push(n, "portfw-edit", body)


def _pf_own(n, name):
    cfgs, health = _pf_node_configs(n["id"])
    if health is None and not cfgs:
        raise Bad("node_not_read", "وضعیتِ نودِ «{0}» هنوز خوانده نشده — چند لحظه بعد دوباره بزن",
                  "the state of node '{0}' is not read yet — try again in a moment", n.get("name") or n["id"])
    for c in cfgs:
        if str(c.get("name") or "") == name:
            return c
    raise Bad("portfw_not_found", "روی نودِ «{0}» پورت‌فورواردی به نامِ «{1}» ثبت نیست "
              "— متوقف شد تا روی تونلی هم‌نام کاری انجام نشود",
              "node '{0}' has no port forward named '{1}' — stopped so nothing is done to a tunnel of the same name",
              n.get("name") or n["id"], name)


def _pf_move(n, to, name, d):
    old = _pf_own(n, name)
    rotate = bool(d["rotate"]) if "rotate" in d else _sint(old.get("switch_interval")) > 0
    body = _pf_body(d, d.get("listen_port") or old.get("listen_port"), d.get("dst_port") or old.get("dst_port"),
                    d.get("dst_ips") or old.get("dst_ips"), rotate,
                    d.get("interval_min") or _sint(old.get("switch_interval")) // 60 or 5)
    if old.get("enabled") is False:
        body["enabled"] = False
    made = _pf_push(to, "portfw", body)["name"]
    r = node_call(n, "delete", "POST", {"name": name})
    if not r.get("ok"):
        back = node_call(to, "delete", "POST", {"name": made})
        _refresh_cache([to["id"]])
        raise Bad("portfw_move_stuck", "پورت‌فورواردِ «{0}» از نودِ «{1}» برداشته نشد، پس جابه‌جا نشد: {2}{3}",
                  "port forward '{0}' was not removed from node '{1}', so it was not moved: {2}{3}",
                  name, n["name"], r.get("error") or _FAILED,
                  "" if back.get("ok") else tx(" — نسخهٔ تازهٔ «{0}» روی نودِ «{1}» هم برداشته نشد",
                                               " — the new copy '{0}' on node '{1}' was not removed either",
                                               made, to["name"]))
    _tf_forget(n["id"], ["pf:" + name])
    was, now = _pf_key(n["id"], name), _pf_key(to["id"], made)
    with _reg_lock:
        order = _pf_load_order()
        if was in order:
            order[order.index(was)] = now
            with store_tx() as t:
                t.pforder(order)
    _refresh_cache([n["id"]])
    return {"ok": True, "name": made, "node": to["id"]}


def api_portfw_toggle(d):
    _require(d, ["node", "name"])
    n = get_node(d["node"])
    if not n:
        raise _no_node()
    name = _pf_name(d["name"])
    _pf_own(n, name)
    enabled = bool(d.get("enabled"))
    r = _link_enable(n, name, enabled)
    _refresh_cache([n["id"]])
    if not r.get("ok"):
        raise Bad("toggle_failed", "{0}: {1}{2}", "{0}: {1}{2}", n["name"], _node_why(r),
                  tx(" — پورت‌فوروارد عوض نشد", " — the port forward did not change"))
    return {"ok": True, "enabled": enabled}


def api_portfw_next(d):
    _require(d, ["node", "name"])
    n = get_node(d["node"])
    if not n:
        raise _no_node()
    return _pf_push(n, "portfw-next", {"name": _pf_name(d["name"])}, ret="active")


def api_portfw_del(d):
    _require(d, ["node", "name"])
    n = get_node(d["node"])
    if not n:
        raise _no_node()
    name = _pf_name(d["name"])
    _pf_own(n, name)
    r = node_call(n, "delete", "POST", {"name": name})
    if r.get("ok"):
        _tf_forget(n["id"], ["pf:" + name])
    _refresh_cache([n["id"]])
    return {"ok": True} if r.get("ok") else _node_soft(r, _FAILED)


def _flat_ips(ping):
    return [ip for ips in (ping.get("ips") or {}).values() for ip in ips]


def _ping_both(A, B):
    pa, pb = node_call(A, "ping", "GET"), node_call(B, "ping", "GET")
    for N, p in ((A, pa), (B, pb)):
        if not p.get("ok"):
            raise Bad("node_offline", "نودِ «{0}» آفلاین است", "node '{0}' is offline", N["name"])
    return pa, pb


def _guard_addr_on_another_iface(pa, pb, A, B, subnet, skip_ifaces):
    try:
        want = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return
    for node, ping in ((A, pa), (B, pb)):
        for iface, ips in (ping.get("addrs") or {}).items():
            if iface in skip_ifaces:
                continue
            for ip in ips:
                try:
                    addr = ipaddress.ip_address(str(ip).split("/")[0])
                except ValueError:
                    continue
                if addr.version == want.version and addr in want:
                    raise Bad("subnet_on_iface",
                              "نودِ «{0}» همین حالا {1} را روی کارتِ «{2}» دارد و با سابنتِ "
                              "«{3}» هم‌پوشانی می‌کند. لینوکس این را رد نمی‌کند، ولی مسیرِ آن بازه دوتا "
                              "می‌شود و ترافیک می‌تواند از همان کارت برود در حالی که تونل سبز نشان داده "
                              "می‌شود. بازهٔ دیگری انتخاب کن یا آن آدرس را از «{2}» بردار.",
                              "node '{0}' already has {1} on interface '{2}', which overlaps subnet '{3}'. Linux "
                              "allows it, but that range gets two routes and traffic can leave through that "
                              "interface while the tunnel shows green. Pick another range or remove that address from '{2}'.",
                              node["name"], addr, iface, subnet)


def _guard_direction_subnet(want):
    if want.version == 4 and any(want.overlaps(_direction_network(row["subnet"])) for row in _M.directional.values()):
        raise Bad("direction_overlap", "این شبکهٔ داخلی با یک مسیر جهت‌دار هم‌پوشانی دارد.")


def _guard_subnet_overlap(A, B, subnet, exclude_id=None):
    try:
        want = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return
    nodes = {A["id"], B["id"]}
    _guard_direction_subnet(want)
    for L in load_links():
        if exclude_id is not None and L.get("id") == exclude_id:
            continue
        if not nodes & {L.get("a_node"), L.get("b_node")}:
            continue
        try:
            other = ipaddress.ip_network(str(L.get("subnet") or ""), strict=False)
        except ValueError:
            continue
        if want.version == other.version and want.overlaps(other):
            its = "" if other == want else f" ({other})"
            raise Bad("subnet_overlap", "سابنتِ «{0}» با تونلِ «{1}»{2} روی یک نودِ مشترک هم‌پوشانی دارد؛ بازهٔ دیگری انتخاب کن",
                      "subnet '{0}' overlaps tunnel '{1}'{2} on a shared node; pick another range",
                      subnet, L.get("name"), its)


def _guard_ends(A, B, a_ip, b_ip, ttype, exclude_id=None):
    if not is_ipv4(a_ip or "") or not is_ipv4(b_ip or ""):
        raise Bad("node_ips_unread", "آی‌پیِ نودها خوانده نشد", "the nodes' IPs could not be read")
    if a_ip == b_ip:
        raise Bad("same_ip", "آی‌پیِ دو سرِ تونل یکی است؛ برای هر طرف یک آی‌پیِ متفاوت انتخاب کن",
                  "both ends of the tunnel have the same IP; pick a different IP for each side")
    new_pair = frozenset([(A["id"], a_ip), (B["id"], b_ip)])
    for L in load_links():
        if exclude_id is not None and L.get("id") == exclude_id:
            continue
        same_pair = frozenset([(L.get("a_node"), L.get("a_ip")), (L.get("b_node"), L.get("b_ip"))]) == new_pair
        if L.get("type") == ttype and same_pair and ttype != "core":
            raise Bad("tunnel_exists", "یک تونلِ {0} با همین آی‌پی‌ها بینِ این دو نود از قبل هست",
                      "a {0} tunnel with these IPs already exists between these two nodes", ttype)
        if ttype in IPIP_FAMILY and L.get("type") in IPIP_FAMILY and same_pair:
            raise Bad("tunnel_exists", "تونلِ «{0}» از قبل روی همین جفت آی‌پیِ نود هست؛ ipip و fou با هم روی یک جفت نمی‌شوند.",
                      "tunnel '{0}' already uses this pair of node IPs; ipip and fou cannot share one pair.", L.get("name"))


def _node_ip_tags(nid):
    n = get_node(nid)
    if not n:
        return []
    p = _cached_ping(nid)
    live = []
    for ip in _flat_ips(p):
        if ip not in live:
            live.append(ip)
    peers = {}
    for L in load_links():
        for mine, theirs, pool in (("a_node", "b_name", "a_ip_pool"), ("b_node", "a_name", "b_ip_pool")):
            if L.get(mine) != nid:
                continue
            ent = {"node": L.get(theirs) or "", "type": L.get("type") or "", "name": L.get("name") or ""}
            side = "a_ip" if mine == "a_node" else "b_ip"
            for ip in ([L.get(side), L.get(side[0] + "_raw_down_ip")] + (list(L.get(pool) or []) if L.get("ip_rotate") else [])):
                if ip and not any(e["name"] == ent["name"] for e in peers.setdefault(ip, [])):
                    peers[ip].append(ent)
        for e in L.get("edges") or []:
            for ip in (f.partition(":")[0] for f in e["front"]) if e["node"] == nid else ():
                peers.setdefault(ip, []).append({"node": (L.get("b_name") if _srv_is_a(L) else L.get("a_name")) or "",
                                                 "type": "edge", "name": L.get("name") or ""})
    pf = {}
    for c in (_cached_list(nid).get("configs") or []):
        if c.get("type") == "portfw":
            for ip in ([c["listen_ip"]] if c.get("listen_ip") else ((p.get("ips") or {}).get(c.get("iface")) or [])):
                pf.setdefault(ip, []).append(c.get("name") or "")
    host = n.get("host")
    out = []
    for ip in live:
        pl = [p for p in peers.get(ip, []) if p["node"]]
        pfl = [x for x in pf.get(ip, []) if x]
        out.append({"ip": ip, "host": ip == host, "peers": pl, "pf": pfl, "free": (not pl and not pfl)})
    return out


def api_node_ips(d):
    _require(d, ["id"])
    n = get_node(d["id"])
    if not n:
        raise _no_node()
    return {"online": bool(_cached_ping(n["id"]).get("ok")), "ips": _node_ip_tags(n["id"])}


def api_link_rebuild_info(d):
    _require(d, ["id"])
    L = get_link(d["id"])
    if not L:
        raise _no_tunnel()

    def side(node_key, ip_key, name_key):
        nid = L.get(node_key)
        p = _cached_ping(nid)
        live = _flat_ips(p)
        return {"node_id": nid, "node": L[name_key],
                "online": bool(p.get("ok")),
                "drifted": bool(p.get("ok")) and L.get(ip_key) not in live,
                "multi": len(live) > 1, "ips": _node_ip_tags(nid)}

    return {"id": L["id"], "name": L.get("name"), "edge": not _edge_current(L),
            "a": side("a_node", "a_ip", "a_name"), "b": side("b_node", "b_ip", "b_name")}


def _proxy_no_use():
    return {"nodes": [], "tunnels": [], "panel": False, "cdn": []}


def _proxy_uses():
    out = {}

    def use(pid):
        return out.setdefault(str(pid or ""), _proxy_no_use())

    for n in load_nodes():
        if n.get("proxy_on"):
            use(n.get("proxy_id"))["nodes"].append(n["name"])
    for L in load_links():
        if L.get("ech_proxy"):
            use(L.get("ech_proxy_id"))["tunnels"].append(L["name"])
    st = get_settings()
    if st.get("dl_proxy_on"):
        use(st.get("dl_proxy_id"))["panel"] = True
    for prov, c in _cdn_keys().items():
        if c.get("proxy_id"):
            use(c["proxy_id"])["cdn"].append(prov)
    return out


def proxy_url(p):
    auth = ""
    if p.get("user"):
        q = lambda v: urllib.parse.quote(str(v or ""), safe="")
        auth = "%s:%s@" % (q(p["user"]), q(p.get("pass")))
    return "%s://%s%s:%d" % (p["scheme"], auth, p["host"], int(p["port"]))


_proxy_holds = {}


def _hold_proxy(pid, holder):
    with _reg_lock:
        if not get_proxy(pid):
            raise Bad("proxy_not_found", "پروکسیِ انتخاب‌شده همین حالا حذف شد — پروکسیِ دیگری انتخاب کن و دوباره بزن",
                      "the chosen proxy was just deleted — pick another proxy and try again")
        _proxy_holds.setdefault(pid, set()).add(holder)


def _release_proxies(holder):
    with _reg_lock:
        for pid in [pid for pid, holders in _proxy_holds.items() if holder in holders]:
            _proxy_holds[pid].discard(holder)
            if not _proxy_holds[pid]:
                del _proxy_holds[pid]


def _proxy_row(p, uses=None):
    st = _px_get(p)
    u = (uses if uses is not None else _proxy_uses()).get(p["id"]) or _proxy_no_use()
    return {"id": p["id"], "name": p["name"], "scheme": p["scheme"], "host": p["host"],
            "port": int(p["port"]), "user": p.get("user") or "", "has_pass": bool(p.get("pass")),
            "addr": "%s://%s:%d" % (p["scheme"], p["host"], int(p["port"])),
            "nodes": u["nodes"], "tunnels": u["tunnels"], "panel": u["panel"], "cdn": u["cdn"],
            "online": bool(st.get("ok")), "pending": not st, "status": st}


def api_proxies(d):
    uses = _proxy_uses()
    return {"proxies": [_proxy_row(p, uses) for p in load_proxies()]}


def _proxy_name(d, taken):
    name = str(d.get("name") or "").strip()
    if not 1 <= len(name) <= 40:
        raise Bad("bad_proxy_name", "نامِ پروکسی لازم است (حداکثر 40 نویسه)", "a proxy name is required (at most 40 characters)")
    if name.lower() in taken:
        raise Bad("proxy_name_taken", "پروکسیِ دیگری با همین نام هست", "another proxy has this name")
    return name


def _proxy_fields(d):
    scheme = str(d.get("scheme") or "socks5").strip().lower()
    if scheme not in ("socks5", "http"):
        raise Bad("bad_proxy_scheme", "نوعِ پروکسی باید socks5 یا http باشد", "the proxy type must be socks5 or http")
    host = str(d.get("host") or "").strip()
    if not (is_ipv4(host) or re.match(r"^[A-Za-z0-9.-]{1,253}$", host)):
        raise Bad("bad_proxy_host", "آی‌پی یا هاستِ پروکسی نامعتبر است", "invalid proxy IP or host")
    port = _int_in(d.get("port") or "", 1, 65535,
                   Bad("bad_proxy_port", "پورتِ پروکسی نامعتبر است (1 تا 65535)", "invalid proxy port (1 to 65535)"))
    user = str(d.get("user") or "").strip()
    pw = d.get("pass")
    pw = None if pw is None else str(pw)
    return scheme, host, port, user, pw


def api_proxy_add(d):
    scheme, host, port, user, pw = _proxy_fields(d)
    with _reg_lock:
        ps = load_proxies()
        p = {"id": secrets.token_hex(5), "name": _proxy_name(d, {x["name"].lower() for x in ps}),
             "scheme": scheme, "host": host, "port": port, "user": user, "pass": pw or ""}
        with store_tx() as t:
            t.put(_PROXIES, p)
    return {"ok": True, "proxy": _proxy_row(p)}


def _node_ids(d, key):
    v = d.get(key, [])
    if not isinstance(v, list):
        raise Bad("bad_ids", "فهرستِ نودهای این پروکسی نامعتبر است", "this proxy's node list is invalid")
    return {str(x) for x in v}


def _assign_proxy(pid, add, drop):
    out = []
    for n in load_nodes():
        has = bool(n.get("proxy_on")) and str(n.get("proxy_id") or "") == pid
        if n["id"] in add and not has:
            on = True
        elif n["id"] in drop and has:
            on = False
        else:
            continue
        n2 = _thaw(n)
        n2["proxy_on"], n2["proxy_id"] = on, pid if on else ""
        out.append(n2)
    return out


def api_proxy_edit(d):
    _require(d, ["id"])
    scheme, host, port, user, pw = _proxy_fields(d)
    add, drop = _node_ids(d, "nodes_on"), _node_ids(d, "nodes_off")
    with _reg_lock:
        ps = load_proxies()
        cur = next((x for x in ps if x["id"] == d["id"]), None)
        if not cur:
            raise _no_proxy()
        p = _thaw(cur)
        p["name"] = _proxy_name(d, {x["name"].lower() for x in ps if x["id"] != p["id"]})
        p["scheme"], p["host"], p["port"], p["user"] = scheme, host, port, user
        if pw:
            p["pass"] = pw
        elif not user:
            p["pass"] = ""
        flips = _assign_proxy(p["id"], add, drop) if add or drop else []
        with store_tx() as t:
            t.put(_PROXIES, p)
            for n2 in flips:
                t.put(_NODES, n2)
        moved = [n2["id"] for n2 in flips]
        for nid in moved:
            _addr_bump(nid)
    if moved:
        _refresh_bg(moved)
    return {"ok": True, "proxy": _proxy_row(p)}


def api_proxy_test(d):
    _require(d, ["id"])
    p = get_proxy(str(d["id"]))
    if not p:
        raise _no_proxy()
    out = _px_deep(p, _proxy_probe(p, timeout=8), fresh=True)
    _px_publish(p, out)
    return out


def api_proxy_del(d):
    _require(d, ["id"])
    with _reg_lock:
        ps = load_proxies()
        p = next((x for x in ps if x["id"] == d["id"]), None)
        if not p:
            raise _no_proxy()
        u = _proxy_uses().get(p["id"])
        if u:
            where = []
            if u["panel"]:
                where.append(tx("دانلودهای خودِ پنل", "the panel's own downloads"))
            if u["nodes"]:
                where.append(tx("نودهای «{0}»", "nodes '{0}'", tx_join("»، «", u["nodes"], "', '")))
            if u["tunnels"]:
                where.append(tx("ECH در تونل‌های «{0}»", "ECH in tunnels '{0}'", tx_join("»، «", u["tunnels"], "', '")))
            if u["cdn"]:
                where.append(tx("اتصالِ پنل به API {0}", "the panel's API link to {0}", tx_join(" و ", [CDN_NAMES[x] for x in u["cdn"]], " and ")))
            raise Bad("proxy_in_use", "این پروکسی هنوز استفاده می‌شود: {0} — اول آن‌ها را از این پروکسی جدا کن",
                      "this proxy is still in use: {0} — detach them from this proxy first", tx_join("؛ ", where, "; "))
        if p["id"] in _proxy_holds:
            raise Bad("proxy_busy", "یک نصبِ نود یا ساخت/ویرایشِ تونل که همین حالا در جریان است از این پروکسی استفاده می‌کند — بعد از تمام‌شدنش دوباره حذف کن",
                      "a node install or a tunnel build/edit running right now uses this proxy — delete again after it finishes")
        with store_tx() as t:
            t.drop(_PROXIES, p["id"])
    return {"ok": True}


CDN_PROVIDERS = ("cf", "ar")
CDN_NAMES = {"cf": tx("کلودفلر", "Cloudflare"), "ar": tx("ابرآروان", "ArvanCloud")}
CF_API = "https://api.cloudflare.com/client/v4"
AR_API = "https://napi.arvancloud.ir/cdn/4.0"
CDN_TIMEOUT = 20
CDN_BODY_MAX = 4 * 1024 * 1024
CDN_PAGES_MAX = 20
CDN_RETRY_SECS = 900
CDN_KEY_MAX = 256
CDN_MARK = "tnl-panel"
CDN_NS_PORT = 53
CDN_NS_TIMEOUT = 4
CDN_ECH_WAIT = 30
CDN_ECH_STEP = 2
CDN_MAKE_MAX = 8
CDN_DROP_MAX = 64
CDN_LABEL_LEN = 5
CDN_PICK_TRIES = 4
CF_RULE_CAPS = {"free": 10, "pro": 25, "business": 50, "enterprise": 300}
_CDN_KEY_RE = re.compile(r"^[\x21-\x7e]+( [\x21-\x7e]+)?$")
_CDN_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_CDN_ZONE_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,}|xn--[a-z0-9-]*[a-z0-9])$")
_CDN_NAME_TYPES = {"cf": ("A", "AAAA", "CNAME"), "ar": ("A", "AAAA", "CNAME", "ANAME")}
_CF_HOST_RE = re.compile(r'"([^"]+)"')
_CF_PORT = "tnl_p"
_CF_PORT_RE = re.compile("^%s([0-9]+)$" % _CF_PORT)
_CF_SSL_REF = "tnl_ssl"
_CF_FULL_REF = "tnl_ssl_full"
_CF_ORIGIN = "http_request_origin"
_CF_CONFIG = "http_config_settings"
_CDN_SSL_MODES = ("host", "zone")
_CF_BAD_KEY = (6003, 6111)
_AR_FILTER = {"count": "single", "order": "none", "geo_filter": "none"}
_AR_KEEP = ("type", "name", "value", "cloud", "upstream_https", "ttl", "ip_filter_mode")
_CF_KEEP = ("type", "name", "content", "proxied", "ttl", "comment")
_CF_RULE_KEEP = ("ref", "description", "expression", "action", "action_parameters", "enabled")
_cdn_locks = {}
_cdn_locks_guard = threading.Lock()
_cdn_claims = {}
_cdn_claims_lock = threading.Lock()
_cdn_link_locks = {}
_CDN_DOWN = ("cdn_unreachable", "cdn_rate")


def _cdn_lock(prov, zone):
    with _cdn_locks_guard:
        return _cdn_locks.setdefault((prov, zone), threading.RLock())


@contextlib.contextmanager
def _cdn_zones_locked(keys):
    with contextlib.ExitStack() as stack:
        for k in sorted(set(keys)):
            stack.enter_context(_cdn_lock(*k))
        yield


class _CdnLinkLock:
    def __init__(self, *lids):
        self._ids = sorted(set(lids))
        self._held = []

    def __enter__(self):
        for i in self._ids:
            with _cdn_locks_guard:
                e = _cdn_link_locks.setdefault(i, [threading.RLock(), 0])
                e[1] += 1
            e[0].acquire()
            self._held.append((i, e))
        return self

    def __exit__(self, *a):
        for i, e in reversed(self._held):
            e[0].release()
            with _cdn_locks_guard:
                e[1] -= 1
                if not e[1]:
                    del _cdn_link_locks[i]
        self._held = []


def _cdn_http(method, url, headers, body=None, proxy=""):
    u = urllib.parse.urlsplit(url)
    host, tls = u.hostname, u.scheme == "https"
    port = u.port or (443 if tls else 80)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    data = None if body is None else json.dumps(body).encode()
    hdrs = {"Accept": "application/json", "User-Agent": "tnl-central", **headers}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    conn = None
    try:
        if proxy:
            sock = _proxy_socket(proxy, host, port, CDN_TIMEOUT)
            if tls:
                try:
                    sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
                except BaseException:
                    sock.close()
                    raise
            conn = http.client.HTTPConnection(host, port, timeout=CDN_TIMEOUT)
            conn.sock = sock
        elif tls:
            conn = http.client.HTTPSConnection(host, port, timeout=CDN_TIMEOUT, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=CDN_TIMEOUT)
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        status, raw = r.status, r.read(CDN_BODY_MAX)
    except (OSError, http.client.HTTPException) as e:
        raise Bad("cdn_unreachable", "به {0} وصل نشد: {1}", "could not reach {0}: {1}", host, _net_why(e)) from None
    finally:
        if conn is not None:
            conn.close()
    try:
        js = json.loads(raw.decode("utf-8", "replace")) if raw.strip() else {}
    except ValueError:
        js = None
    return status, js


def _cdn_fail(prov, st, why):
    if st in (401, 403):
        return Bad("cdn_denied", "{0} اجازه نداد — کلید نامعتبر است یا این دسترسی را ندارد: {1}",
                   "{0} refused — the key is invalid or lacks this permission: {1}", CDN_NAMES[prov], why)
    if st == 429:
        return Bad("cdn_rate", "{0} فعلاً درخواستِ بیشتری قبول نمی‌کند — چند دقیقه بعد دوباره بزن",
                   "{0} is not taking more requests right now — try again in a few minutes", CDN_NAMES[prov])
    return Bad("cdn_api", "{0} خطا داد: {1}", "{0} returned an error: {1}", CDN_NAMES[prov], why)


def _cf_errs(js):
    return [e for e in (js.get("errors") if isinstance(js, dict) else None) or [] if isinstance(e, dict)]


def _cf_why(st, js):
    parts = ["%s (%s)" % (str(e.get("message") or "").strip()[:160], e.get("code")) for e in _cf_errs(js)]
    return "; ".join(parts) or "HTTP %d" % st


def _ar_why(st, js):
    if not isinstance(js, dict):
        return "HTTP %d" % st
    errs = js.get("errors")
    if isinstance(errs, dict):
        extra = "; ".join("%s: %s" % (k, v[0] if isinstance(v, list) and v else v) for k, v in errs.items())
    elif isinstance(errs, list):
        extra = "; ".join(str(x[0] if isinstance(x, list) and x else x) for x in errs)
    else:
        extra = ""
    msg = str(js.get("message") or "").strip()[:200]
    return " — ".join(x for x in (msg, extra[:200]) if x) or "HTTP %d" % st


def _cf(cred, method, path, body=None, ok404=False):
    st, js = _cdn_http(method, CF_API + path, {"Authorization": "Bearer " + cred["key"]}, body, cred["proxy"])
    if ok404 and st == 404:
        return None
    if 200 <= st < 300 and isinstance(js, dict) and js.get("success") is not False:
        return js
    if st == 400 and any(e.get("code") in _CF_BAD_KEY for e in _cf_errs(js)):
        st = 401
    raise _cdn_fail("cf", st, _cf_why(st, js))


def _ar(cred, method, path, body=None, ok404=False):
    key = cred["key"]
    auth = key if key[:7].lower() == "apikey " else "Apikey " + key
    st, js = _cdn_http(method, AR_API + path, {"Authorization": auth}, body, cred["proxy"])
    if ok404 and st == 404:
        return None
    if 200 <= st < 300:
        return js if isinstance(js, dict) else {}
    raise _cdn_fail("ar", st, _ar_why(st, js))


def _cdn_keys():
    _store_ready()
    return dict(_M.cdn)


def _cdn_prov(v):
    p = str(v or "").strip().lower()
    if p not in CDN_PROVIDERS:
        raise Bad("bad_cdn_provider", "سرویسِ CDN باید cf (کلودفلر) یا ar (آروان) باشد",
                  "the CDN provider must be cf (Cloudflare) or ar (ArvanCloud)")
    return p


def _cdn_saved(prov):
    c = _cdn_keys().get(prov) or {}
    if not c.get("key"):
        raise Bad("cdn_no_key", "کلیدِ {0} در پنل نیست — در «تنظیمات › CDN» واردش کن",
                  "there is no {0} key in the panel — add it under Settings › CDN", CDN_NAMES[prov])
    return c


def _cdn_cred(prov):
    c = _cdn_saved(prov)
    proxy = ""
    pid = str(c.get("proxy_id") or "")
    if pid:
        p = get_proxy(pid)
        if not p:
            raise Bad("proxy_not_found", "پروکسیِ مسیرِ {0} دیگر نیست — در «تنظیمات › CDN» مسیر را عوض کن",
                      "the proxy on the {0} route is gone — change the route under Settings › CDN", CDN_NAMES[prov])
        proxy = proxy_url(p)
    return {"prov": prov, "key": c["key"], "proxy": proxy}


def _cf_zone_row(z):
    status, paused = str(z.get("status") or ""), bool(z.get("paused"))
    return {"id": str(z.get("id") or ""), "name": str(z.get("name") or "").lower(),
            "plan": str((z.get("plan") or {}).get("legacy_id") or "").lower(),
            "ok": status == "active" and not paused, "why": "paused" if paused else ("" if status == "active" else status),
            "ns": [str(x) for x in z.get("name_servers") or []]}


AR_BILLED = "unfair"


def _ar_zone_row(z):
    status = str(z.get("status") or "")
    held = [str(x) for x in z.get("restriction") or []]
    stop = [x for x in held if x != AR_BILLED]
    return {"id": str(z.get("id") or ""), "name": str(z.get("name") or "").lower(),
            "plan": str(z.get("plan_level") if z.get("plan_level") is not None else ""),
            "ok": status == "active" and not stop,
            "why": stop[0] if stop else (status if status != "active" else (AR_BILLED if held else ""))}


def _cdn_pages(cred, path):
    out = []
    for page in range(1, CDN_PAGES_MAX + 1):
        if cred["prov"] == "cf":
            js = _cf(cred, "GET", "%s&page=%d" % (path, page))
            rows, last = js.get("result"), (js.get("result_info") or {}).get("total_pages")
        else:
            js = _ar(cred, "GET", "%s&page=%d" % (path, page))
            rows, last = js.get("data"), (js.get("meta") or {}).get("last_page")
        out += [r for r in rows or [] if isinstance(r, dict)]
        if page >= _sint(last):
            break
    return out


def _cdn_zones(cred):
    if cred["prov"] == "cf":
        return [_cf_zone_row(z) for z in _cdn_pages(cred, "/zones?per_page=50")]
    return [_ar_zone_row(z) for z in _cdn_pages(cred, "/domains?per_page=100")]


def _cdn_zone(cred, name):
    prov = cred["prov"]
    if prov == "cf":
        js = _cf(cred, "GET", "/zones?name=" + urllib.parse.quote(name))
        rows = [_cf_zone_row(z) for z in js.get("result") or [] if isinstance(z, dict)]
    else:
        js = _ar(cred, "GET", "/domains/" + urllib.parse.quote(name), ok404=True)
        rows = [_ar_zone_row(js["data"])] if js and isinstance(js.get("data"), dict) else []
    z = next((r for r in rows if r["name"] == name), None)
    if not z:
        raise Bad("cdn_zone_missing", "دامنهٔ «{0}» در اکانتِ {1} پیدا نشد", "domain '{0}' is not in the {1} account",
                  name, CDN_NAMES[prov])
    if not z["ok"]:
        raise Bad("cdn_zone_off", "دامنهٔ «{0}» در {1} فعال نیست ({2}) و ترافیکی را رد نمی‌کند",
                  "domain '{0}' is not active in {1} ({2}) and passes no traffic", name, CDN_NAMES[prov], z["why"] or "?")
    return z


def _cdn_zone_name(v):
    zone = str(v or "").strip().lower().rstrip(".")
    if not _CDN_ZONE_RE.match(zone):
        raise Bad("bad_cdn_zone", "دامنهٔ CDN نامعتبر است", "invalid CDN domain")
    return zone


def _cdn_want(raw):
    if not isinstance(raw, dict):
        raise Bad("bad_cdn", "تنظیمِ ساختِ خودکار در CDN نامعتبر است", "the CDN setup is invalid")
    prov = _cdn_prov(raw.get("provider"))
    zone = _cdn_zone_name(raw.get("zone"))
    label = str(raw.get("label") or "").strip().lower()
    if "." in label:
        raise Bad("cdn_label_dot", "زیردامنه باید یک تکه و بی‌نقطه باشد — گواهیِ رایگانِ CDN «a.b.دامنه» را پوشش نمی‌دهد",
                  "the subdomain must be one label with no dot — the CDN's free certificate does not cover 'a.b.domain'")
    if not _CDN_LABEL_RE.match(label):
        raise Bad("bad_cdn_label", "زیردامنه فقط حروفِ کوچکِ انگلیسی، عدد و خطِ تیره می‌گیرد و با خطِ تیره شروع یا تمام نمی‌شود",
                  "the subdomain takes only lowercase letters, digits and hyphens and cannot start or end with a hyphen")
    host = label + "." + zone
    if len(host) > 253:
        raise Bad("bad_cdn_label", "نامِ کامل بیش از 253 نویسه است", "the full name is longer than 253 characters")
    return {"provider": prov, "zone": zone, "host": host}


def _cdn_same(cur, want):
    return bool(cur) and all(cur.get(k) == want[k] for k in ("provider", "zone", "host"))


def _cdn_prepare(d, L):
    cur = (L or {}).get("cdn")
    pool = d["ws_pool"] if "ws_pool" in d else (L or {}).get("ws_pool")
    if "cdn" in d:
        raw = d["cdn"]
    elif cur and not cur.get("pool") and not pool:
        raw = {"provider": cur["provider"], "zone": cur["zone"], "label": cur["host"][: -len(cur["zone"]) - 1]}
    else:
        raw = None
    if not raw:
        return d, None
    if _shape_of(d, L or {})[0] != "ws":
        if "cdn" in d:
            raise Bad("cdn_needs_ws", "ساختِ خودکار در CDN فقط برای حاملِ CDN (ws) است",
                      "the CDN setup is only for the CDN (ws) carrier")
        return d, None
    want = _cdn_want(raw)
    if pool:
        raise Bad("cdn_no_pool", "ساختِ خودکار در CDN با استخرِ لبه جور نیست — استخر را خاموش کن یا CDN را دستی بساز",
                  "the CDN setup does not work with an edge pool — turn the pool off or set the CDN up by hand")
    if _edges_asked(d, L):
        raise Bad("edge_vs_cdn",
                  "لبهٔ اختصاصی با ساختِ خودکار در کلودفلر/آروان جمع نمی‌شود — تونل یا از لبهٔ خودت رد می‌شود یا از CDNِ عمومی",
                  "a private-CDN edge doesn't combine with the Cloudflare/ArvanCloud setup — the tunnel goes through "
                  "your own edge or a public CDN, not both")
    if want["provider"] != "cf" and (d["ech"] if "ech" in d else (L or {}).get("ech")):
        raise _cdn_no_ech(want["provider"])
    e = _cdn_hosts().get(want["host"])
    if not e or e.get("provider") != want["provider"]:
        raise Bad("cdn_host_unknown", "این زیردامنه را پنل نساخته — از «ساخت در CDN» بسازش یا از «آماده» انتخاب کن",
                  "the panel did not make this subdomain — make it under 'make in CDN' or pick a ready one")
    if e.get("link") and e["link"] != (L or {}).get("id"):
        raise _cdn_taken(want["host"], _cdn_link_name(e["link"]))
    out = dict(d, ws_host=want["host"])
    edge = str((d["edge_ip"] if "edge_ip" in d else (L or {}).get("edge_ip")) or "").strip()
    if not edge or (cur and edge == cur.get("host")):
        out["edge_ip"] = want["host"]
    return out, want


def _cdn_check(wants, extra, srv_ip, lid):
    if not wants:
        return
    if extra.get("ws_tls") and (not extra.get("http_direct_return") or extra.get("cdn_carrier") == "grpc") and any(w["provider"] == "cf" for w in wants):
        groups = extra.get("ws_edge_ip_groups") or {}
        for edge in extra.get("ws_edge_ips") or [extra.get("edge_ip")]:
            if groups.get(edge, "cf") != "cf":
                continue
            _h, sep, p = str(edge or "").rpartition(":")
            if sep and p.isdigit() and int(p) != 443:
                if extra.get("cdn_carrier") == "grpc":
                    raise Bad("cdn_cf_443", "برای اتصال gRPC به لبهٔ کلودفلر، پورت ۴۴۳ را انتخاب کنید.")
                raise Bad("cdn_cf_443", "با کلودفلر، wss فقط روی پورتِ لبهٔ 443 کار می‌کند؛ Flexible روی {0} به Full برمی‌گردد و تونل بالا نمی‌آید",
                          "with Cloudflare, wss works only on edge port 443; Flexible falls back to Full on {0} and the tunnel never comes up",
                          p)
    _cdn_public_ip(srv_ip)
    for w in wants:
        u = _cdn_host_user(w["host"], lid)
        if u:
            raise _cdn_taken(w["host"], u["name"])


def _cdn_no_ech(prov):
    return Bad("cdn_no_ech", "ECH فقط روی کلودفلر کار می‌کند — برای {0} ECH را خاموش کن",
               "ECH works on Cloudflare only — turn ECH off for {0}", CDN_NAMES[prov])


def _cdn_pool_wants(extra):
    if not extra.get("ws_pool"):
        return []
    reg = _cdn_hosts()
    return [{"provider": reg[s["host"]]["provider"], "zone": reg[s["host"]]["zone"], "host": s["host"]}
            for s in extra["ws_edge_snis"] if s["host"] in reg]


def _cdn_public_ip(v):
    v = str(v or "")
    if not _global_v4(v):
        raise Bad("cdn_private_ip", "آی‌پیِ سرور ({0}) عمومی نیست و CDN به آن نمی‌رسد — یک آی‌پیِ عمومیِ IPv4 انتخاب کن",
                  "the server IP ({0}) is not public and the CDN cannot reach it — pick a public IPv4", v or "?")
    return str(ipaddress.ip_address(v))


def _cdn_taken(host, name):
    return Bad("cdn_host_taken", "«{0}» را تونلِ «{1}» استفاده می‌کند — هر دامنه فقط به یک سرور و یک پورت اشاره می‌کند",
               "'{0}' is used by tunnel '{1}' — a name points at one server and one port only", host, name)


def _cdn_link_hosts(L):
    c = L.get("cdn") or {}
    hosts = {str(L.get("ws_host") or "").lower(), str(c.get("host") or ""), str((c.get("applied") or {}).get("host") or "")}
    return hosts | {s["host"] for s in L.get("ws_edge_snis") or []}


def _cdn_host_user(host, skip=""):
    return next((L2 for L2 in load_links() if L2["id"] != skip and host in _cdn_link_hosts(L2)), None)


def _cdn_hosts():
    _store_ready()
    return dict(_M.cdn_hosts)


def _cdn_link_name(lid):
    return (get_link(lid) or {}).get("name") or "?"


_CDN_SAME_KEYS = ("provider", "zone", "host", "ip", "port", "tls", "carrier")


def _cdn_wire(ip, port, extra):
    return {"ip": ip, "port": int(port), "tls": bool(extra.get("ws_tls")), "carrier": extra.get("cdn_carrier") or "ws",
            "http_direct_return": bool(extra.get("http_direct_return"))}


def _cdn_state(want, ip, port, extra, cur=None):
    if (cur or {}).get("pool"):
        cur = next((s for s in cur["hosts"] if s["host"] == want["host"]), None)
    st = {"provider": want["provider"], "zone": want["zone"], "host": want["host"], **_cdn_wire(ip, port, extra),
          "ok": False, "code": "", "error": "", "error_en": "", "applied": (cur or {}).get("applied")}
    if _cdn_uptodate(dict(st, ok=bool((cur or {}).get("ok")))):
        st["ok"] = True
    return st


def _cdn_states(c):
    return list((c or {}).get("hosts") or []) if (c or {}).get("pool") else [c] if c else []


def _cdn_pool_top(base, hosts):
    bad = next((s for s in hosts if not s.get("ok")), None) or {}
    return dict(base, hosts=hosts, ok=not bad, code=bad.get("code", ""), error=bad.get("error", ""),
                error_en=bad.get("error_en", ""))


def _cdn_bad(c):
    return next(s for s in _cdn_states(c) if not s.get("ok"))


def _cdn_new_state(wants, extra, srv_ip, old):
    if not wants:
        return None
    if not extra.get("ws_pool"):
        return _cdn_state(wants[0], srv_ip, extra["port"], extra, old)
    olds = {s["host"]: s for s in _cdn_states(old)}
    return _cdn_pool_top({"pool": True, **_cdn_wire(srv_ip, extra["port"], extra)},
                         [_cdn_state(w, srv_ip, extra["port"], extra, olds.get(w["host"])) for w in wants])


def _cdn_moved(c, ip, port):
    if c.get("pool"):
        return _cdn_pool_top(dict(c, ip=ip, port=port), [dict(s, ip=ip, port=port, ok=False) for s in c["hosts"]])
    return dict(c, ip=ip, port=port, ok=False)


def _cdn_ssl_mode():
    return (_cdn_keys().get("cf") or {}).get("ssl_mode") or "host"


def _cf_ssl_ref(st):
    if st.get("http_direct_return"):
        return _CF_FULL_REF
    if st.get("tls") and _cdn_ssl_mode() == "host":
        return _CF_SSL_REF
    return None


def _cdn_uptodate(st):
    if st.get("pool"):
        return all(map(_cdn_uptodate, st["hosts"]))
    a = st.get("applied") or {}
    return (bool(st.get("ok")) and bool(a) and all(a.get(k) == st.get(k) for k in _CDN_SAME_KEYS)
            and (a.get("provider") != "cf" or a.get("ssl_ref") == _cf_ssl_ref(st)))


class _CdnJournal:
    def __init__(self, h=None):
        self.h, self.undo, self.items, self.fixed, self.cur = h, [], [], {}, ""

    def doing(self, label):
        self.cur = label
        if self.h is not None:
            with _act_lock:
                self.h["step"] = label

    def did(self, text, undo):
        self.items.append({"t": text, "st": "ok"})
        self.undo.append((self.cur, undo))

    def note(self, text):
        self.items.append({"t": text, "st": "info"})

    def notes(self):
        return [x["t"] for x in self.items if x["st"] == "info"]

    def keep(self):
        self.undo = []

    def rollback(self):
        undone, left = [], []
        for what, fn in reversed(self.undo):
            try:
                fn()
                undone.insert(0, what)
            except Exception as e:
                left.append(_why(e))
        self.undo = []
        return list(dict.fromkeys(undone)), left


def _cdn_undo_tail(where, undone, left):
    parts = []
    if left:
        parts.append(tx("برگرداندنِ بخشی در {0} نشد: {1}", "undoing part of it in {0} failed: {1}", where, tx_join("؛ ", left, "; ")))
    if undone:
        parts.append(tx("در {0} برگردانده شد: {1}", "undone in {0}: {1}", where, tx_join("، ", undone, ", ")))
    return tx(" ({0})", " ({0})", tx_join("؛ ", parts, "; ")) if parts else ""


def _cdn_notes_tail(notes):
    return tx(" — {0}", " — {0}", tx_join("؛ ", notes, "; ")) if notes else ""


_DO_REC_NEW = tx("ساختنِ رکوردِ زیردامنه", "creating the subdomain record")
_DO_REC_SET = tx("به‌روزکردنِ رکوردِ زیردامنه", "updating the subdomain record")
_DO_SSL_RULE = tx("گذاشتنِ قانونِ SSL", "setting the SSL rule")


def _do_read(prov):
    return tx("خواندن از {0}", "reading from {0}", CDN_NAMES[prov])


def _cf_ssl_said(names, ref=_CF_SSL_REF):
    return f"حالت رمزنگاری مبدأ برای {names} روی {_cf_ssl_mode(ref)} تنظیم شد"


def _rec_show(prov, r):
    kind = str(r.get("type") or "").upper()
    if prov == "cf":
        return "%s %s" % (kind, r.get("content") or "")
    v = r.get("value")
    if isinstance(v, list):
        return "%s %s" % (kind, ", ".join(str(x.get("ip") or "") for x in v if isinstance(x, dict)))
    if isinstance(v, dict):
        return "%s %s" % (kind, v.get("host") or v.get("ip") or "")
    return kind


def _cdn_records(cred, zone_row, host):
    prov = cred["prov"]
    if prov == "cf":
        name = host
        rows = _cdn_pages(cred, "/zones/%s/dns_records?per_page=100&name=%s" % (zone_row["id"], urllib.parse.quote(host)))
    else:
        name = host[: -len(zone_row["name"]) - 1]
        rows = _cdn_pages(cred, "/domains/%s/dns-records?per_page=100&type=%s&search=%s" % (
            urllib.parse.quote(zone_row["name"]), ",".join(t.lower() for t in _CDN_NAME_TYPES[prov]), urllib.parse.quote(name)))
    return [r for r in rows if str(r.get("type") or "").upper() in _CDN_NAME_TYPES[prov]
            and str(r.get("name") or "").lower() == name]


def _cdn_no_others(prov, host, recs, rid):
    others = [r for r in recs if r.get("id") != rid]
    if others:
        raise Bad("cdn_record_extra", "کنارِ رکوردِ پنل برای «{0}» رکوردِ دیگری هم هست ({1}) — پاکش کن تا ترافیک بینِ دو سرور پخش نشود",
                  "besides the panel's record '{0}' has another record ({1}) — delete it so the traffic is not split between two servers",
                  host, tx_join("، ", [_rec_show(prov, r) for r in others], ", "))


def _cdn_mine(prov, items, got):
    mine = {}
    for w, cur in items:
        host, recs = w["host"], got["recs"][w["host"]]
        rid = cur.get("record_id", "") if _cdn_same(cur, w) else ""
        m = next((r for r in recs if rid and r.get("id") == rid), None)
        _cdn_no_others(prov, host, recs, rid if m else "")
        mine[host] = (rid if m else "", m)
    return mine


def _cf_setting(cred, zid, key, soft=False):
    try:
        js = _cf(cred, "GET", "/zones/%s/settings/%s" % (zid, key), ok404=soft)
    except Bad:
        if soft:
            return None
        raise
    return None if js is None else (js.get("result") or {}).get("value")


def _cf_set(cred, zid, key, value):
    _cf(cred, "PATCH", "/zones/%s/settings/%s" % (zid, key), {"value": value})


def _cf_phase_path(zid, phase):
    return "/zones/%s/rulesets/phases/%s/entrypoint" % (zid, phase)


def _cf_entry(cred, zid, phase=_CF_ORIGIN):
    js = _cf(cred, "GET", _cf_phase_path(zid, phase), ok404=True)
    return None if js is None else js.get("result") or {}


def _cf_rule(rs, ref):
    return next((r for r in (rs or {}).get("rules") or [] if isinstance(r, dict) and r.get("ref") == ref), None)


def _cf_hosts(rule):
    return set(_CF_HOST_RE.findall(str((rule or {}).get("expression") or "")))


def _cf_host_expr(hosts):
    hs = sorted(hosts)
    return 'http.host eq "%s"' % hs[0] if len(hs) == 1 else "http.host in {%s}" % " ".join('"%s"' % h for h in hs)


def _cf_rule_body(port, hosts):
    return {"ref": _cf_rule_ref(port), "description": "%s port %d" % (CDN_MARK, port), "expression": _cf_host_expr(hosts),
            "action": "route", "action_parameters": {"origin": {"port": int(port)}}, "enabled": True}


def _cf_ssl_mode(ref):
    return "full" if ref == _CF_FULL_REF else "flexible"


def _cf_ssl_body(hosts, ref=_CF_SSL_REF):
    return {"ref": ref, "description": CDN_MARK + " ssl " + _cf_ssl_mode(ref), "expression": _cf_host_expr(hosts), "action": "set_config",
            "action_parameters": {"ssl": _cf_ssl_mode(ref)}, "enabled": True}


def _cf_put_rule(cred, zid, phase, rs, rule, body, jr, label, said):
    if not rule:
        jr.doing(label)
        if rs is not None:
            js = _cf(cred, "POST", _cf_rules_path(zid, rs), body)
        else:
            js = _cf(cred, "PUT", _cf_phase_path(zid, phase), {"rules": [body]})
        made_rs = js.get("result") or {}
        made = _cf_rule(made_rs, body["ref"])
        if not made or not made_rs.get("id"):
            raise Bad("cdn_api", "{0} قانونِ تازه را در پاسخش برنگرداند", "{0} did not return the new rule in its answer",
                      CDN_NAMES["cf"])
        jr.did(said, lambda: _cf(cred, "DELETE", _cf_rules_path(zid, made_rs, made), ok404=True))
    elif any(rule.get(k) != body[k] for k in ("expression", "action", "action_parameters", "enabled")):
        old = {k: rule[k] for k in _CF_RULE_KEEP if k in rule}
        path = _cf_rules_path(zid, rs, rule)
        jr.doing(label)
        _cf(cred, "PATCH", path, body)
        jr.did(said, lambda: _cf(cred, "PATCH", path, old))


def _cf_config_room(z, cfg, srule):
    cap = CF_RULE_CAPS.get(z["plan"])
    if not srule and cap and len((cfg or {}).get("rules") or []) >= cap:
        raise Bad("cdn_config_rules_full",
                  "جای Configuration Rule تازه در «{0}» نیست — {1} از {1} قانونِ تنظیماتِ پلن پر است؛ برای ساخت این قانون یک جای خالی لازم است",
                  "there is no room for a Configuration Rule on '{0}' — {1} of {1} config rules of the plan are used; one free slot is needed to create this rule",
                  z["name"], cap)


def _cf_rule_ref(port):
    return "%s%d" % (_CF_PORT, port)


def _cf_ref_port(rule):
    m = _CF_PORT_RE.match(str(rule.get("ref") or ""))
    return int(m.group(1)) if m else 0


def _cf_wants_rule(port, flexible):
    return not (flexible and int(port) == 80)


def _cf_rules_path(zid, rs, rule=None):
    return "/zones/%s/rulesets/%s/rules%s" % (zid, rs["id"], "/" + rule["id"] if rule else "")


def _cdn_replacer(cred, base, keep):
    call = _cf if cred["prov"] == "cf" else _ar

    def replace(r, jr):
        back = {k: r[k] for k in keep if r.get(k) is not None}
        jr.doing(tx("برداشتنِ رکوردِ قبلی", "removing the old record"))
        call(cred, "DELETE", "%s/%s" % (base, r["id"]))
        jr.did(tx("رکوردِ قبلیِ «{0}» ({1}) برداشته شد", "the old record of '{0}' ({1}) was removed", r.get("name"),
                  _rec_show(cred["prov"], r)), lambda: call(cred, "POST", base, back))
    return replace


def _cdn_gather(jobs):
    keys = [k for k, fn in jobs.items() if fn]
    return dict(zip(keys, parallel_map(lambda k: jobs[k](), keys, workers=8)))


def _cdn_read(cred, z, hosts, jobs):
    got = _cdn_gather({**jobs, **{("recs", h): (lambda h=h: _cdn_records(cred, z, h)) for h in hosts}})
    got["recs"] = {h: got.pop(("recs", h)) for h in hosts}
    return got


def _cf_zone_jobs(cred, zid, tls, carrier, host_ssl):
    zone_ssl = tls and not host_ssl
    return {
        "always": (lambda: _cf_setting(cred, zid, "always_use_https", soft=True)) if not tls else None,
        "ssl": (lambda: _cf_setting(cred, zid, "ssl")) if zone_ssl else None,
        "auto": (lambda: _cf_setting(cred, zid, "ssl_automatic_mode", soft=True)) if zone_ssl else None,
        "ws": (lambda: _cf_setting(cred, zid, "websockets")) if carrier == "ws" else None}


def _ar_get(cred, path, soft=False):
    try:
        js = _ar(cred, "GET", path, ok404=soft)
    except Bad:
        if soft:
            return None
        raise
    return None if js is None else js.get("data") or {}


def _ar_zone_jobs(cred, z, tls, carrier):
    dz = urllib.parse.quote(z["name"])
    return {
        "cert": lambda: _ar_get(cred, "/domains/%s/ssl" % dz, soft=not tls),
        "ddos": lambda: _ar_get(cred, "/domains/%s/ddos/settings" % dz, soft=True),
        "lb": (lambda: _ar_get(cred, "/domains/%s/load-balancers/settings" % dz)) if carrier == "grpc" else None}


def _cdn_blocks(prov, zn, got, tls):
    if prov == "cf":
        redirect = not tls and got.get("always") == "on"
    else:
        redirect = not tls and bool((got.get("cert") or {}).get("https_redirect"))
    mode = str((got.get("ddos") or {}).get("protection_mode") or "")
    out = []
    if redirect:
        out.append(tx("«{0}» در «{1}» روشن است؛ ws بدونِ TLS به https برگردانده می‌شود و تونل بالا نمی‌آید — wss را روشن کن یا این گزینه را خاموش کن",
                      "'{0}' is on in '{1}'; ws without TLS is sent to https and the tunnel never comes up — turn wss on or that option off",
                      "Always Use HTTPS" if prov == "cf" else "HTTPS redirect", zn))
    if mode in ("cookie", "javascript", "captcha"):
        out.append(tx("حفاظتِ DDoS در «{0}» روی «{1}» است؛ چالشِ آن جلوی اتصالِ تونل را می‌گیرد",
                      "the DDoS protection of '{0}' is '{1}'; its challenge blocks the tunnel", zn, mode))
    return out


def _cdn_unblocked(prov, zn, got, tls):
    blocks = _cdn_blocks(prov, zn, got, tls)
    if blocks:
        raise Bad("cdn_zone_blocks", tx_join("؛ ", blocks, "; "))


def _cf_apply(cred, zone, items, ctx, jr):
    z = _cdn_zone(cred, zone)
    zid, ip, port = z["id"], ctx["ip"], ctx["port"]
    hosts = [w["host"] for w, _cur in items]
    names = tx_join("، ", hosts, ", ")
    ssl_ref = _cf_ssl_ref(ctx)
    host_ssl = bool(ssl_ref)
    read_config = host_ssl or any((cur or {}).get("ssl_ref") or (_M.cdn_hosts.get(want["host"]) or {}).get("ssl")
                                  for want, cur in items)
    got = _cdn_read(cred, z, hosts, dict(_cf_zone_jobs(cred, zid, ctx["tls"], ctx["carrier"], host_ssl),
                                         rs=lambda: _cf_entry(cred, zid),
                                         cfg=(lambda: _cf_entry(cred, zid, _CF_CONFIG)) if read_config else None))
    _cdn_unblocked("cf", z["name"], got, ctx["tls"])
    rs = got["rs"]
    need = _cf_wants_rule(port, ctx["tls"] and ssl_ref != _CF_FULL_REF)
    rule = _cf_rule(rs, _cf_rule_ref(port)) if need else None
    moved = _cf_port_rules(rs, set(hosts), rule)
    cap = CF_RULE_CAPS.get(z["plan"])
    if need and not rule and cap and len((rs or {}).get("rules") or []) - sum(_cf_hosts(r) <= set(hosts) for r in moved) >= cap:
        raise Bad("cdn_rules_full", "جای Origin Rule تازه در «{0}» نیست — {1} از {1} قانونِ پلن پر است؛ یکی را پاک کن یا پورتی بده که پنل از قبل برایش قانون دارد",
                  "there is no room for another Origin Rule on '{0}' — {1} of {1} rules of the plan are used; delete one or use a port the panel already has a rule for",
                  z["name"], cap)
    cfg = got.get("cfg")
    srule = _cf_rule(cfg, ssl_ref) if host_ssl else None
    other = _cf_rule(cfg, _CF_SSL_REF if ssl_ref == _CF_FULL_REF else _CF_FULL_REF)
    if host_ssl:
        releases_slot = other and _cf_hosts(other) <= set(hosts)
        if not releases_slot:
            _cf_config_room(z, cfg, srule)
    mine = _cdn_mine("cf", items, got)
    rids = {}
    for host in hosts:
        rid, m = mine[host]
        if not m:
            jr.doing(_DO_REC_NEW)
            js = _cf(cred, "POST", "/zones/%s/dns_records" % zid,
                     {"type": "A", "name": host, "content": ip, "ttl": 1, "proxied": True, "comment": CDN_MARK + " " + ctx["name"]})
            rid = str((js.get("result") or {}).get("id") or "")
            jr.did(tx("رکوردِ {0} ← {1}", "record {0} → {1}", host, ip),
                   lambda rid=rid: _cf(cred, "DELETE", "/zones/%s/dns_records/%s" % (zid, rid), ok404=True))
        elif m.get("content") != ip or not m.get("proxied"):
            old = {"content": m.get("content"), "proxied": bool(m.get("proxied"))}
            jr.doing(_DO_REC_SET)
            _cf(cred, "PATCH", "/zones/%s/dns_records/%s" % (zid, rid), {"content": ip, "proxied": True})
            jr.did(tx("رکوردِ {0} ← {1}", "record {0} → {1}", host, ip),
                   lambda rid=rid, old=old: _cf(cred, "PATCH", "/zones/%s/dns_records/%s" % (zid, rid), old))
        rids[host] = rid
    _cf_take_out(cred, zid, cfg, other, set(hosts), jr)
    if host_ssl:
        _cf_put_rule(cred, zid, _CF_CONFIG, cfg, srule, _cf_ssl_body(_cf_hosts(srule) | set(hosts), ssl_ref), jr, _DO_SSL_RULE,
                     _cf_ssl_said(names, ssl_ref))
    elif ctx["tls"]:
        if got["auto"] == "auto":
            jr.doing(tx("خاموش‌کردنِ «SSL خودکار»", "turning Automatic SSL/TLS off"))
            _cf_set(cred, zid, "ssl_automatic_mode", "custom")
            jr.did(tx("«SSL خودکار» خاموش شد", "Automatic SSL/TLS turned off"),
                   lambda: _cf_set(cred, zid, "ssl_automatic_mode", "auto"))
        ssl_now = got["ssl"]
        if ssl_now != "flexible":
            jr.doing(tx("گذاشتنِ SSL/TLS روی Flexible", "setting SSL/TLS to Flexible"))
            _cf_set(cred, zid, "ssl", "flexible")
            jr.did(tx("SSL/TLS: {0} ← Flexible", "SSL/TLS: {0} → Flexible", ssl_now),
                   lambda: _cf_set(cred, zid, "ssl", ssl_now))
    if ctx["carrier"] == "ws" and got["ws"] != "on":
        jr.doing(tx("روشن‌کردنِ WebSockets", "turning WebSockets on"))
        _cf_set(cred, zid, "websockets", "on")
        jr.did(tx("WebSockets روشن شد", "WebSockets turned on"), lambda: _cf_set(cred, zid, "websockets", "off"))
    for r in moved:
        _cf_take_out(cred, zid, rs, r, set(hosts), jr)
    if need:
        _cf_put_rule(cred, zid, _CF_ORIGIN, rs, rule, _cf_rule_body(port, _cf_hosts(rule) | set(hosts)), jr,
                     tx("گذاشتنِ قانونِ پورت", "setting the port rule"),
                     tx("Origin Rule: {0} در قانونِ پورتِ {1}", "Origin Rule: {0} in the rule of port {1}", names, port))
    return [{"provider": "cf", "zone": z["name"], "zone_id": zid, "host": host, "record_id": rids[host], "ip": ip, "port": port,
             "tls": ctx["tls"], "carrier": ctx["carrier"], **({"ssl_ref": ssl_ref} if host_ssl else {})} for host in hosts]


def _ar_body(label, ip, port):
    return {"type": "a", "name": label, "value": [{"ip": ip, "port": int(port)}], "cloud": True,
            "upstream_https": "http", "ttl": 120, "ip_filter_mode": dict(_AR_FILTER)}


def _ar_ready(r, ip, port):
    v = r.get("value")
    return (isinstance(v, list) and len(v) == 1 and isinstance(v[0], dict) and v[0].get("ip") == ip
            and _sint(v[0].get("port")) == port and bool(r.get("cloud")) and r.get("upstream_https") == "http")


def _ar_apply(cred, zone, items, ctx, jr):
    z = _cdn_zone(cred, zone)
    ip, port = ctx["ip"], ctx["port"]
    dz = urllib.parse.quote(z["name"])
    hosts = [w["host"] for w, _cur in items]
    got = _cdn_read(cred, z, hosts, _ar_zone_jobs(cred, z, ctx["tls"], ctx["carrier"]))
    _cdn_unblocked("ar", z["name"], got, ctx["tls"])
    mine = _cdn_mine("ar", items, got)
    rids = {}
    for host in hosts:
        rid, m = mine[host]
        body = _ar_body(host[: -len(z["name"]) - 1], ip, port)
        if not m:
            jr.doing(_DO_REC_NEW)
            js = _ar(cred, "POST", "/domains/%s/dns-records" % dz, body)
            rid = str((js.get("data") or {}).get("id") or "")
            jr.did(tx("رکوردِ {0} ← {1}:{2}", "record {0} → {1}:{2}", host, ip, port),
                   lambda rid=rid: _ar(cred, "DELETE", "/domains/%s/dns-records/%s" % (dz, rid), ok404=True))
        elif not _ar_ready(m, ip, port):
            old = {k: m[k] for k in _AR_KEEP if m.get(k) is not None}
            jr.doing(_DO_REC_SET)
            _ar(cred, "PUT", "/domains/%s/dns-records/%s" % (dz, rid), body)
            jr.did(tx("رکوردِ {0} ← {1}:{2}", "record {0} → {1}:{2}", host, ip, port),
                   lambda rid=rid, old=old: _ar(cred, "PUT", "/domains/%s/dns-records/%s" % (dz, rid), old))
        rids[host] = rid
    if ctx["tls"]:
        cert = got["cert"]
        if not cert.get("ssl_status"):
            jr.doing(tx("روشن‌کردنِ HTTPSِ لبه", "turning edge HTTPS on"))
            _ar(cred, "PATCH", "/domains/%s/ssl" % dz, {"ssl_status": True})
            jr.did(tx("HTTPS لبه روشن شد", "edge HTTPS turned on"),
                   lambda: _ar(cred, "PATCH", "/domains/%s/ssl" % dz, {"ssl_status": False}))
        if not cert.get("certificates") and not cert.get("orders"):
            jr.doing(tx("درخواستِ گواهیِ رایگان", "requesting a free certificate"))
            _ar(cred, "POST", "/domains/%s/ssl/issue" % dz)
            jr.note(tx("گواهیِ رایگان درخواست شد — صدورش چند دقیقه طول می‌کشد",
                       "a free certificate was requested — it takes a few minutes to issue"))
    if ctx["carrier"] == "grpc":
        if not got["lb"].get("grpc_status"):
            jr.doing(tx("روشن‌کردنِ gRPC", "turning gRPC on"))
            _ar(cred, "PATCH", "/domains/%s/load-balancers/settings" % dz, {"grpc_status": True})
            jr.did(tx("gRPC «{0}» روشن شد", "gRPC on '{0}' turned on", z["name"]),
                   lambda: _ar(cred, "PATCH", "/domains/%s/load-balancers/settings" % dz, {"grpc_status": False}))
    return [{"provider": "ar", "zone": z["name"], "host": host, "record_id": rids[host], "ip": ip, "port": port,
             "tls": ctx["tls"], "carrier": ctx["carrier"]} for host in hosts]


@contextlib.contextmanager
def _cdn_undo_on_fail(prov, jr):
    try:
        yield
    except BaseException as e:
        if not jr.undo:
            raise
        undone, left = jr.rollback()
        if isinstance(e, ValueError):
            raise Bad(_code(e), tx_join("", [_why(e), _cdn_undo_tail(CDN_NAMES[prov], undone, left)])) from None
        raise


def _cdn_apply(prov, zone, items, ctx, jr):
    cred = _cdn_cred(prov)
    with _cdn_lock(prov, zone), _cdn_undo_on_fail(prov, jr):
        jr.doing(_do_read(prov))
        return (_cf_apply if prov == "cf" else _ar_apply)(cred, zone, items, ctx, jr)


def _dns_skip(msg, i):
    while msg[i] and msg[i] < 0xC0:
        i += 1 + msg[i]
    return i + (2 if msg[i] else 1)


def _ech_ask_ns(ns, host, proxy):
    qid = secrets.token_bytes(2)
    q = (qid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
         + b"".join(bytes([len(p)]) + p.encode() for p in host.split(".")) + b"\x00\x00\x41\x00\x01")
    s = (_proxy_socket(proxy, ns, CDN_NS_PORT, CDN_NS_TIMEOUT) if proxy
         else socket.create_connection((ns, CDN_NS_PORT), CDN_NS_TIMEOUT))
    with s:
        s.sendall(len(q).to_bytes(2, "big") + q)
        msg = _recvn(s, int.from_bytes(_recvn(s, 2), "big"))
    if msg[:2] != qid or msg[3] & 0x0F not in (0, 3):
        raise OSError()
    i = 12
    for _ in range(int.from_bytes(msg[4:6], "big")):
        i = _dns_skip(msg, i) + 4
    for _ in range(int.from_bytes(msg[6:8], "big")):
        i = _dns_skip(msg, i)
        kind, ln = int.from_bytes(msg[i:i + 2], "big"), int.from_bytes(msg[i + 8:i + 10], "big")
        key = _ech_from_svcb(msg[i + 10:i + 10 + ln]) if kind == 65 else ""
        if key:
            return key
        i += 10 + ln
    return ""


def _ech_from_ns(host, ns, proxy):
    heard = False
    for n in ns:
        try:
            key = _ech_ask_ns(n, host, proxy)
        except (OSError, IndexError):
            continue
        if key:
            return key, True
        heard = True
    return "", heard


def _cdn_ech_key(cred, want, proxy, tick, known):
    ns, host = _cdn_zone(cred, want["zone"])["ns"], want["host"]
    end, heard = time.monotonic() + CDN_ECH_WAIT, False
    while True:
        tick()
        key, got = _ech_from_ns(host, ns, proxy)
        if not got:
            key = _fetch_ech(host, proxy)
            got = key is not None
        heard = heard or got
        if key:
            return key
        if time.monotonic() + CDN_ECH_STEP >= end:
            break
        time.sleep(CDN_ECH_STEP)
    if host in known:
        return _ech_or_stored(host, "" if heard else None, known[host])
    raise Bad("cdn_ech_missing", "کلیدِ ECH برای «{0}» تا {1} ثانیه نیامد — {2}", "no ECH key for '{0}' within {1} seconds — {2}",
              host, CDN_ECH_WAIT,
              tx("Encrypted ClientHello در کلودفلر (SSL/TLS › Edge Certificates) روشن است؟",
                 "is Encrypted ClientHello on in Cloudflare (SSL/TLS › Edge Certificates)?") if heard
              else tx("نه NSهای دامنه جواب دادند نه DoH — DNS یا پروکسیِ ECHِ پنل قطع است",
                      "neither the domain's name servers nor DoH answered — the panel's DNS or ECH proxy is down"))


def _cdn_first(h, name, st, extra, jr, n, known):
    want, ctx = _cdn_args(name, st)
    _cdn_step(h, CDN_NAMES[st["provider"]], 1, n)
    new = st["applied"] if _cdn_uptodate(st) else _cdn_apply(st["provider"], st["zone"], [(want, _cdn_base(st, want))], ctx, jr)[0]

    def tick():
        act_step(h, tx("منتظرِ کلیدِ ECH", "waiting for the ECH key"), 2, n)
    extra["ws_ech"] = _cdn_ech_key(_cdn_cred(st["provider"]), want, _ech_px(extra), tick, known)
    return dict(st, ok=True, code="", error="", error_en="", applied=new)


@contextlib.contextmanager
def _cdn_hold(wants, lid, jr, early):
    got = []
    try:
        for w in sorted(wants, key=lambda w: w["host"]):
            _cdn_claim(w["host"], lid)
            got.append(w["host"])
        for w in wants:
            u = _cdn_host_user(w["host"], lid)
            if u:
                raise _cdn_taken(w["host"], u["name"])
        if early:
            with _cdn_lock(wants[0]["provider"], wants[0]["zone"]), _cdn_undo_on_fail(wants[0]["provider"], jr):
                yield
        else:
            yield
    finally:
        for host in got:
            _cdn_unclaim(host, lid)


def _cdn_strip_record(cred, st, jr):
    prov, host, rid = cred["prov"], st.get("host"), st.get("record_id")
    if prov == "cf":
        call, base, keep, key = _cf, "/zones/%s/dns_records" % st.get("zone_id"), _CF_KEEP, "result"
    else:
        call, base, keep, key = _ar, "/domains/%s/dns-records" % urllib.parse.quote(st.get("zone") or ""), _AR_KEEP, "data"
    jr.doing(tx("پاک‌کردنِ رکوردِ زیردامنه", "removing the subdomain record"))
    rec = (call(cred, "GET", "%s/%s" % (base, rid), ok404=True) or {}).get(key)
    if not isinstance(rec, dict):
        return
    back = {k: rec[k] for k in keep if rec.get(k) is not None}
    call(cred, "DELETE", "%s/%s" % (base, rid), ok404=True)

    def undo():
        jr.fixed[host] = str((call(cred, "POST", base, back).get(key) or {}).get("id") or "")
    jr.did(tx("رکوردِ {0} پاک شد", "record {0} removed", host), undo)


def _cf_port_rules(rs, hosts, keep=None):
    return [r for r in (rs or {}).get("rules") or [] if isinstance(r, dict) and r is not keep
            and _cf_ref_port(r) and _cf_hosts(r) & hosts]


def _cdn_unport(cred, st, jr):
    zid, host = st.get("zone_id"), st.get("host")
    jr.doing(tx("خواندنِ قانون‌های پورت", "reading the port rules"))
    rs = _cf_entry(cred, zid)
    for r in _cf_port_rules(rs, {host}):
        _cf_take_out(cred, zid, rs, r, {host}, jr)


def _cdn_strip_ssl(cred, st, jr):
    zid = st.get("zone_id")
    jr.doing(tx("خواندنِ قانونِ SSL", "reading the SSL rule"))
    rs = _cf_entry(cred, zid, _CF_CONFIG)
    for ref in (_CF_SSL_REF, _CF_FULL_REF):
        _cf_take_out(cred, zid, rs, _cf_rule(rs, ref), {st.get("host")}, jr)


def _cf_take_out(cred, zid, rs, rule, gone, jr):
    hosts = _cf_hosts(rule)
    gone = hosts & gone
    if not gone:
        return
    ssl = rule.get("ref") in (_CF_SSL_REF, _CF_FULL_REF)
    path = _cf_rules_path(zid, rs, rule)
    old = {k: rule[k] for k in _CF_RULE_KEEP if k in rule}
    left = hosts - gone
    port = ((rule.get("action_parameters") or {}).get("origin") or {}).get("port")
    names = tx_join("، ", sorted(gone), ", ")
    if not left:
        jr.doing(tx("پاک‌کردنِ قانونِ SSL", "removing the SSL rule") if ssl else tx("پاک‌کردنِ قانونِ پورت", "removing the port rule"))
        _cf(cred, "DELETE", path, ok404=True)
        jr.did(tx("قانونِ SSL برای {0} پاک شد", "the SSL rule for {0} removed", names) if ssl
               else tx("قانونِ پورتِ {1} پاک شد ({0} آخرینش بود)", "the rule of port {1} removed ({0} was its last host)", names, port),
               lambda: _cf_put_back(cred, zid, ssl, old))
        return
    if ssl:
        jr.doing(tx("برداشتن از قانونِ SSL", "taking it out of the SSL rule"))
        _cf(cred, "PATCH", path, _cf_ssl_body(left, rule["ref"]))
        said = tx("{0} از قانونِ SSL برداشته شد", "{0} taken out of the SSL rule", names)
    else:
        jr.doing(tx("برداشتن از قانونِ پورت", "taking it out of the port rule"))
        _cf(cred, "PATCH", path, _cf_rule_body(port, left))
        said = tx("{0} از قانونِ پورتِ {1} برداشته شد", "{0} taken out of the rule of port {1}", names, port)
    jr.did(said, lambda: _cf_put_back(cred, zid, ssl, old))


def _cf_put_back(cred, zid, ssl, old):
    phase = _CF_CONFIG if ssl else _CF_ORIGIN
    rs = _cf_entry(cred, zid, phase)
    if rs is None:
        _cf(cred, "PUT", _cf_phase_path(zid, phase), {"rules": [old]})
        return
    cur = _cf_rule(rs, old["ref"])
    _cf(cred, "PATCH" if cur else "POST", _cf_rules_path(zid, rs, cur), old)


def _cdn_full(st):
    if (_M.cdn_hosts.get(st.get("host")) or {}).get("ssl"):
        return dict(st, ssl_ref=_CF_SSL_REF)
    return st


def _cdn_strip(st, jr):
    prov = st.get("provider")
    cred = _cdn_cred(prov)
    if st.get("record_id"):
        _cdn_strip_record(cred, st, jr)
    if prov == "cf":
        _cdn_unport(cred, st, jr)
    if st.get("ssl_ref"):
        _cdn_strip_ssl(cred, st, jr)


def _cdn_detach(st, jr):
    with _cdn_lock(st["provider"], st.get("zone")):
        _cdn_unport(_cdn_cred(st["provider"]), st, jr)


def _cdn_teardown(lid, c, keep):
    jobs = []
    for s in _cdn_states(c):
        a, host = s.get("applied"), s.get("host")
        if a and a["provider"] == "cf" and (keep or a["host"] != host):
            jobs.append((lid, a, True))
        if not keep:
            st = a if a and a["host"] == host else _cdn_host_base(host)
            if st:
                jobs.append((lid, _cdn_full(st), False))
    return jobs


def _cdn_strip_all(jobs, jr):
    prov = ""
    with _cdn_zones_locked((st.get("provider"), st.get("zone")) for _lid, st, _d in jobs):
        try:
            for _lid, st, detach in jobs:
                prov = st.get("provider")
                (_cdn_detach if detach else _cdn_strip)(st, jr)
        except Exception as e:
            return prov, tx_join("", [_cdn_why(e), _cdn_unstrip(jobs, jr)])
    return prov, None


def _cdn_refixed(jobs, jr):
    for lid, st, _d in jobs:
        host = st.get("host")
        rid = jr.fixed.get(host)
        if not rid:
            continue
        e = _M.cdn_hosts.get(host)

        def fix(x, rid=rid, host=host):
            for c in _cdn_states(x.get("cdn")):
                a = c.get("applied")
                if a and a.get("host") == host:
                    a.update(record_id=rid)
        _cdn_store(lid, fix, {host: dict(e, record_id=rid)} if e else {})


def _cdn_unstrip(jobs, jr):
    where = _cdn_where([st for _lid, st, _d in jobs])
    if jr.undo:
        jr.doing(tx("برگرداندن در {0}", "putting back in {0}", where))
    undone, left = jr.rollback()
    _cdn_refixed(jobs, jr)
    for lid in {lid for lid, _st, _d in jobs if lid} if left else ():
        _cdn_unsynced(lid, left)
    return _cdn_undo_tail(where, undone, left)


@contextlib.contextmanager
def _cdn_strip_hold(jobs, jr):
    with _cdn_zones_locked((st.get("provider"), st.get("zone")) for _lid, st, _d in jobs):
        try:
            yield
        except StoreUnknown:
            raise
        except BaseException as e:
            tail = _cdn_unstrip(jobs, jr)
            if tail and isinstance(e, ValueError):
                raise Bad(_code(e), tx_join("", [_why(e), tail])) from None
            raise


def _cdn_store(lid, fn, hosts):
    with _reg_lock:
        cur = _LINKS.snap.by_id.get(lid) if lid else None
        with store_tx() as t:
            if cur is not None:
                new = _thaw(cur)
                fn(new)
                if new != cur:
                    t.put(_LINKS, new)
            for host, val in hosts.items():
                t.cdn_host(host, val)


def _cdn_host_base(host):
    e = _M.cdn_hosts.get(host)
    if not e:
        return None
    return {"provider": e["provider"], "zone": e["zone"], "zone_id": e.get("zone_id", ""), "host": host,
            "record_id": e.get("record_id", "")}


def _cdn_host_after(new, lid):
    e = dict(_M.cdn_hosts.get(new["host"]) or {"host": new["host"], "made": int(time.time()), "ssl": False})
    e.update(provider=new["provider"], zone=new["zone"], zone_id=new.get("zone_id", ""), record_id=new["record_id"],
             ssl=bool(e.get("ssl") or new.get("ssl_ref")), link=lid)
    return e


def _cdn_host_gone(host, lid, stripped):
    if stripped:
        return {host: None} if host in _M.cdn_hosts else {}
    return _cdn_host_link(host, "", only=lid)


def _cdn_owned(st, lid):
    out = {}
    for s in _cdn_states(st):
        a = s.get("applied")
        if s.get("ok") and a and a.get("host") == s["host"]:
            out[s["host"]] = _cdn_host_after(a, lid)
        else:
            out.update(_cdn_host_link(s["host"], lid))
    return out


def _cdn_host_link(host, lid, only=None):
    e = _M.cdn_hosts.get(host)
    if not e or (only is not None and e.get("link") != only):
        return {}
    return {host: dict(e, link=lid)}


def _cdn_unsynced(lid, left):
    why = tx("برگرداندنِ CDN بعد از حذفِ ناتمام کامل نشد ({0}) — پنل دوباره می‌سازدش",
             "putting the CDN back after an unfinished delete did not finish ({0}) — the panel sets it up again",
             tx_join("؛ ", left, "; "))

    def one(c):
        return dict(c, ok=False, code="cdn_undo_failed", error=str(why), error_en=str(_en(why)))

    def mark(x):
        c = x.get("cdn")
        if c:
            x["cdn"] = _cdn_pool_top(c, [one(s) for s in c["hosts"]]) if c.get("pool") else one(c)
    _cdn_store(lid, mark, {})


def _cdn_untouched(jr, st):
    jr.note(tx("در {0} دست نخورد: {1}", "left untouched in {0}: {1}", CDN_NAMES[st["provider"]], st.get("host")))


def _cdn_left_by_operator(st):
    log_event("warn", "cdn-left", tx("چیزی در CDN پاک نشد", "something was not removed from the CDN"),
              tx("{0} · {1} — اپراتور بعد از خطای CDN فقط تونل را حذف کرد", "{0} · {1} — the operator deleted only the tunnel after a CDN error",
                 CDN_NAMES[st["provider"]], st.get("host")))


def _cdn_release(old, new, lid, h=None):
    keep = set()
    for s in _cdn_states(new):
        keep |= {s["host"], (s.get("applied") or {}).get("host")}
    left = []
    for s in _cdn_states(old):
        a = s.get("applied")
        if not a or a["provider"] != "cf" or a["host"] in keep:
            continue
        if (_M.cdn_hosts.get(a["host"]) or {}).get("link") not in ("", lid, None):
            continue
        try:
            _cdn_detach(a, _CdnJournal(h))
        except Exception as e:
            left.append(tx("{0} در قانونِ پورتِ {1} ({2})", "{0} in the rule of port {1} ({2})", a["host"], a["port"], _cdn_why(e)))
    return left


def _cdn_why(e):
    if isinstance(e, ValueError):
        return _why(e)
    log_internal("cdn")
    return tx("خطای داخلی در مرحلهٔ CDN ({0})", "internal error in the CDN step ({0})", type(e).__name__)


def _cdn_left_note(left):
    if not left:
        return ""
    log_event("warn", "cdn-left", tx("چیزی در CDN پاک نشد", "something was not removed from the CDN"),
              tx_join("؛ ", left, "; "))
    return tx(" — این‌ها در CDN پاک نشد و باید دستی برشان داری: {0}", " — these were not removed from the CDN and need removing by hand: {0}",
              tx_join("؛ ", left, "; "))


def _cdn_claim(host, lid):
    with _cdn_claims_lock:
        owner = next((L2 for L2 in load_links() if L2["id"] != lid
                      and host in {(s.get("applied") or {}).get("host") for s in _cdn_states(L2.get("cdn"))}), None)
        held = _cdn_claims.get(host)
        other = get_link(held) if held and held != lid else None
        if held and held != lid and not other:
            raise Bad("cdn_host_busy", "«{0}» همین الان برای تونلِ دیگری ساخته می‌شود — کمی بعد دوباره بزن",
                      "'{0}' is being set up for another tunnel right now — try again in a moment", host)
        if other and host not in {s["host"] for s in _cdn_states(other.get("cdn"))}:
            other = None
        if owner or other:
            raise _cdn_taken(host, (owner or other)["name"])
        _cdn_claims[host] = lid


def _cdn_unclaim(host, lid):
    with _cdn_claims_lock:
        if _cdn_claims.get(host) == lid:
            del _cdn_claims[host]


def _cdn_args(name, st):
    return ({"provider": st["provider"], "zone": st["zone"], "host": st["host"]},
            {"name": name, "ip": st["ip"], "port": st["port"], "tls": st["tls"], "carrier": st["carrier"],
              "http_direct_return": bool(st.get("http_direct_return"))})


def _cdn_base(st, want):
    cur = st.get("applied")
    return cur if _cdn_same(cur, want) else _cdn_host_base(want["host"])


def _cdn_run(L, st, h=None):
    states = _cdn_states(st)
    groups = {}
    for i, s in enumerate(states):
        groups.setdefault((s["provider"], s["zone"]), []).append(i)
    out, hosts, notes = list(states), {}, []
    for (prov, zone), idx in groups.items():
        args = [_cdn_args(L["name"], states[i]) for i in idx]
        jr = _CdnJournal(h)
        try:
            for i in idx:
                _cdn_claim(states[i]["host"], L["id"])
            news = _cdn_apply(prov, zone, [(w, _cdn_base(states[i], w)) for i, (w, _ctx) in zip(idx, args)], args[0][1], jr)
        except Exception as e:
            why = _cdn_why(e)
            for i in idx:
                out[i] = dict(states[i], ok=False, code=_code(e), error=str(why), error_en=str(_en(why)))
            continue
        finally:
            notes += jr.notes()
        for i, new in zip(idx, news):
            out[i] = dict(states[i], ok=True, code="", error="", error_en="", applied=new)
            hosts[new["host"]] = _cdn_host_after(new, L["id"])
    done = _cdn_pool_top(st, out) if st.get("pool") else out[0]
    return done, _cdn_release(st, done, L["id"], h), hosts, notes


def _cdn_sync_link(lid, h=None):
    with _CdnLinkLock(lid):
        L = get_link(lid)
        st = (L or {}).get("cdn")
        if not st:
            return None, ""
        try:
            new, left, hosts, notes = _cdn_run(L, st, h)
            _cdn_store(lid, lambda x: x.update(cdn=new) if x.get("cdn") else None, hosts)
        finally:
            for s in _cdn_states(st):
                _cdn_unclaim(s["host"], lid)
    if not new["ok"] and (st.get("ok") or not st.get("error")):
        log_event("warn", "cdn-drift", tx("CDN تونلِ «{0}» هماهنگ نشد", "the CDN of tunnel '{0}' is not in sync", L["name"]),
                  Tx(new["error"], new["error_en"]))
    elif new["ok"] and st.get("error"):
        log_event("ok", "cdn-fixed", tx("CDN تونلِ «{0}» دوباره هماهنگ شد", "the CDN of tunnel '{0}' is back in sync", L["name"]))
    return new, tx_join("", [_cdn_left_note(left), _cdn_notes_tail(notes)])


def _cdn_outcome(done, new, tail):
    if new and not new["ok"]:
        return tx("{0} ولی مرحلهٔ {1} انجام نشد: {2} — روی کارت «تلاشِ دوباره» را بزن{3}",
                  "{0} but the {1} step did not finish: {2} — press retry on the card{3}",
                  done, CDN_NAMES[_cdn_bad(new)["provider"]], Tx(new["error"], new["error_en"]), tail)
    return tx_join("", [done, tail]) if tail else ""


def _cdn_step(h, where, i, n):
    act_step(h, tx("ساختن در {0}", "setting up {0}", where), i, n, stop=False)


def _cdn_where(items):
    provs = {x["provider"] for x in items}
    return CDN_NAMES[provs.pop()] if len(provs) == 1 else tx("CDN", "the CDN")


def _cdn_follow_build(lid, srv_ip, h, i, n):
    with _CdnLinkLock(lid):
        L = get_link(lid)
        st = (L or {}).get("cdn")
        if not st:
            return ""
        port = _sint(L.get("port"))
        if st.get("ip") != srv_ip or st.get("port") != port:
            _cdn_store(lid, lambda x: x.update(cdn=_cdn_moved(x["cdn"], srv_ip, port)) if x.get("cdn") else None, {})
            st = _cdn_moved(st, srv_ip, port)
        _cdn_step(h, _cdn_where(_cdn_states(st)), i, n)
        return _cdn_outcome(tx("تونل بازسازی شد", "the tunnel was rebuilt"), *_cdn_sync_link(lid, h))


def _cdn_retry():
    down = set()
    for L in load_links():
        st = L.get("cdn")
        if not st or st.get("ok") or {s["provider"] for s in _cdn_states(st)} <= down:
            continue
        try:
            new, _left = _cdn_sync_link(L["id"])
        except RegistryError as e:
            log_warn("cdn", str(e))
            continue
        if new and new.get("code") in _CDN_DOWN:
            down.add(_cdn_bad(new)["provider"])


def cdn_retry_loop():
    while True:
        time.sleep(CDN_RETRY_SECS)
        try:
            _cdn_retry()
        except Exception:
            log_internal("cdn retry")


def _cdn_public():
    keys = _cdn_keys()
    used = {p: 0 for p in CDN_PROVIDERS}
    for L in load_links():
        for p in {s["provider"] for s in _cdn_states(L.get("cdn"))}:
            used[p] += 1
    out = {}
    for p in CDN_PROVIDERS:
        c = keys.get(p) or {}
        k = str(c.get("key") or "")
        out[p] = {"set": bool(k), "tail": k[-4:] if len(k) >= 12 else "", "proxy_id": str(c.get("proxy_id") or ""),
                  "used": used[p], **({"ssl_mode": c.get("ssl_mode") or "host"} if p == "cf" else {})}
    out["edges"] = list(get_settings().get("cdn_edges") or [])
    out["fronts"] = [x for x in _edge_list() if x["on"]]
    rows = sorted(_cdn_hosts().values(), key=lambda e: (-_sint(e.get("made")), e["host"]))
    users = {h: L["id"] for L in load_links() for h in _cdn_link_hosts(L)}
    out["hosts"] = [{"host": e["host"], "provider": e["provider"], "zone": e["zone"], "made": _sint(e.get("made")),
                     "link": users.get(e["host"], "")}
                    for e in rows]
    return out


def _token_pool_cdn(cmd, d):
    snis = d.get("ws_edge_snis")
    if not isinstance(snis, list) or d.get("ws_pool") is False:
        return False
    own = {c["host"] for c in _cdn_states((get_link(str(d.get("id") or "")) or {}).get("cdn"))} if cmd == "edit-link" else set()
    names = (str((x.get("host") if isinstance(x, dict) else x) or "").strip().lower() for x in snis)
    return any(h in _M.cdn_hosts and h not in own for h in names)


def api_cdn(d):
    return {"ok": True, "cdn": _cdn_public()}


def api_cdn_key(d):
    return {"ok": True, "key": _cdn_saved(_cdn_prov(d.get("provider")))["key"]}


def api_cdn_set(d):
    prov = _cdn_prov(d.get("provider"))
    with _reg_lock:
        cur = dict(_cdn_keys().get(prov) or {})
        if d.get("clear"):
            n = sum(1 for L in load_links() if prov in {s["provider"] for s in _cdn_states(L.get("cdn"))})
            if n:
                raise Bad("cdn_key_in_use", "{0} تونل هنوز با کلیدِ {1} ساخته و نگه داشته می‌شود — اول آن‌ها را دستی کن یا پاکشان کن",
                          "tunnels still set up with the {1} key: {0} — switch them to manual or delete them first",
                          n, CDN_NAMES[prov])
            m = [h for h, e in _M.cdn_hosts.items() if e.get("provider") == prov]
            if m:
                u = next(filter(None, map(_cdn_host_user, m)), None)
                raise Bad("cdn_key_hosts", "{0} زیردامنهٔ ساختِ پنل هنوز در {1} است — اول از «زیردامنه‌های بی‌تونل» پاکشان کن{2}",
                          "{0} panel-made subdomains are still in {1} — drop them under the subdomains without a tunnel first{2}",
                          len(m), CDN_NAMES[prov], tx("؛ تونلِ «{0}» هنوز یکی از آن‌ها را به کار می‌برد و اول باید عوضش کنی",
                                                      "; tunnel '{0}' still uses one of them and has to be changed first", u["name"])
                          if u else "")
            with store_tx() as t:
                t.cdn(prov, None)
            return {"ok": True, "cdn": _cdn_public()}
        key = str(d.get("key") or "").strip()
        if key:
            if len(key) > CDN_KEY_MAX or not _CDN_KEY_RE.match(key):
                raise Bad("bad_cdn_key", "کلید شکلِ درستی ندارد — همان رشته را بی‌کم‌وکاست بچسبان",
                          "the key does not look right — paste the exact string")
            cur["key"] = key
        if "proxy_id" in d:
            pid = str(d.get("proxy_id") or "").strip()
            if pid and not get_proxy(pid):
                raise _no_proxy()
            cur["proxy_id"] = pid
        if "ssl_mode" in d:
            mode = str(d.get("ssl_mode") or "").strip().lower()
            if prov != "cf" or mode not in _CDN_SSL_MODES:
                raise Bad("bad_cdn_ssl_mode", "حالتِ SSL فقط برای کلودفلر است و باید host (فقط زیردامنه) یا zone (کلِ دامنه) باشد",
                          "the SSL mode is for Cloudflare only and must be host (the subdomain only) or zone (the whole zone)")
            cur["ssl_mode"] = mode
        if not cur.get("key"):
            raise Bad("cdn_key_missing", "اول کلید را وارد کن", "enter the key first")
        with store_tx() as t:
            t.cdn(prov, cur)
    return {"ok": True, "cdn": _cdn_public()}


EDGE_DECOY_DEFAULT = "www.google.com"
_EDGE_PORT_DEFAULT = 443


def _edge_of(node):
    e = node.get("edge")
    return dict(e) if isinstance(e, dict) else {}


def _edge_port(e):
    return int(e.get("port") or _EDGE_PORT_DEFAULT)


def _edge_buf(e):
    return int(e.get("buf_mb", _TUNING_DEFAULTS["tcp_buf_mb"]))


def _edge_table(nid):
    routes, relays, watch = [], [], {}
    for L in load_links():
        for e in L.get("edges") or [] if L.get("enabled", True) else ():
            if e["node"] != nid:
                continue
            if L["transport"] == "ws":
                routes.append({k: e[k] for k in ("inner", "backend", "cert", "key")})
                watch[e["server"]] = int(L["port"])
            else:
                up, down = _edge_wires(L, e)
                relays.append({"client": e["client"], "server": e["server"], "edge": e["front"], "up": up, "down": down})
    return routes, relays, [[ip, port] for ip, port in watch.items()]


_EDGE_STEP = tx("به‌روزکردنِ لبهٔ اختصاصی", "updating the private-CDN edge")


def _edge_users(node_id):
    return [L for L in load_links() if node_id in _edge_ids(L)]


def _edge_idle(node):
    holders = _edge_holds.get(node["id"]) or ()
    if ("save", node["id"]) in holders:
        raise _edge_saving(node)
    if holders:
        raise Bad("edge_busy",
                  "همین حالا یک ساخت یا ویرایشِ تونل روی لبهٔ «{0}» در جریان است — بگذار تمام شود، بعد دوباره بزن",
                  "a tunnel build or edit on edge '{0}' is running right now — let it finish, then try again", node["name"])


def _edge_unused(node, what=None):
    _edge_idle(node)
    users = _edge_users(node["id"])
    if users:
        raise Bad("edge_in_use",
                  "«{0}» لبهٔ اختصاصیِ {1} تونل است («{2}») — {3}؛ اول آن تونل‌ها را از این لبه جدا کن",
                  "'{0}' is the private-CDN edge of {1} tunnels ('{2}') — {3}; take those tunnels off this edge first",
                  node["name"], len(users), tx_join("»، «", [L["name"] for L in users[:3]], "', '"),
                  what or tx("پاک‌کردنش همه را قطع می‌کند", "deleting it cuts them all"))


def _edge_port_free(node, port):
    if int(node.get("port") or 0) == port:
        raise Bad("edge_port_agent", "پورتِ {0} پورتِ ایجنتِ همین نود است — برای لبه پورتِ دیگری بگذار",
                  "port {0} is this node's agent port — pick another port for the edge", port)
    owner = _ports_held_on(node["id"], None, None).get(port)
    if owner is not None:
        raise Bad("edge_port_held", "پورتِ {0}/TCP روی این نود مالِ «{1}» است — برای لبه پورتِ دیگری بگذار",
                  "port {0}/TCP on this node belongs to '{1}' — pick another port for the edge", port, owner)


def _edge_follow(L, want):
    if any(e.get(k) != v for e in L["edges"] for k, v in want.get(e["node"], {}).items()):
        with _reg_lock:
            store_edit(_LINKS, L["id"], lambda x: x.update(edges=[dict(e, **want.get(e["node"], {})) for e in x["edges"]]))


def _edge_mark(e):
    return hashlib.sha256(str(e.get("ws_ech") or "").encode()).hexdigest()[:16]


def _edge_fresh(transport, e, N):
    if transport != "ws":
        return {"front": _edge_hosts(N, e.get("ips"))}
    return {"front": _edge_dials(N, e.get("ips")), "ech": _edge_mark(_edge_of(N))}


def _edge_stale(L, e, N):
    try:
        return any(e.get(k) != v for k, v in _edge_fresh(L["transport"], e, N).items())
    except Bad:
        return True


def _edge_current(L):
    for e in L.get("edges") or []:
        N = get_node(e["node"])
        if N and _node_answered(N["id"]) and _edge_stale(L, e, N):
            return False
    return True


def _edge_reseat(nid):
    N = get_node(nid)

    def entry(L):
        return next((e for e in L.get("edges") or [] if e["node"] == nid), None)

    def stale(L):
        e = entry(L)
        return bool(e) and L["transport"] == "ws" and _edge_stale(L, e, N)

    def one(lid):
        L = get_link(lid)
        if not L:
            return None
        with _PairLock(L["a_node"], L["b_node"]):
            L = get_link(lid)
            if not L or not stale(L):
                return None
            try:
                A, B = get_node(L["a_node"]), get_node(L["b_node"])
                if not A or not B:
                    return L["name"], False
                fresh = _edge_fresh(L["transport"], entry(L), N)
                a_body, b_body = _stored_bodies(A, B, L)
                C, body = (A, a_body) if a_body.get("role") == "client" else (B, b_body)
                if not _put_back(C, body):
                    return L["name"], False
                _edge_follow(L, {nid: fresh})
                return L["name"], True
            except Exception:
                return L["name"], False

    done = [x for x in parallel_map(one, [L["id"] for L in _edge_users(nid) if stale(L)], workers=8) if x]
    return [n for n, ok in done if ok], [n for n, ok in done if not ok]


def _front_push(N, e=None):
    try:
        r = _front_sync(N, e)
    except Exception as ex:
        r = {"error": _why(ex)}
    if r.get("ok"):
        return ""
    return _node_why(r)


def _front_named(N, why):
    return tx("«{0}»: {1}", "'{0}': {1}", N["name"], why)


def _edge_sync(*nids):
    nodes = [N for N in map(get_node, dict.fromkeys(n for n in nids if n)) if N]
    return _edge_tail([_front_named(N, why) for N, why in ((N, _front_push(N)) for N in nodes) if why])


def _edge_tail(bad):
    if not bad:
        return ""
    return tx(" — ولی جدولِ مسیرِ لبه به‌روز نشد ({0})؛ وقتی لبه در دسترس شد در «تنظیمات › CDN › CDNِ اختصاصی» دوباره ذخیره‌اش کن",
              " — but the edge route table was not updated ({0}); when the edge is reachable, save it again under "
              "Settings › CDN › private CDN", tx_join("؛ ", bad, "; "))


_edge_locks_guard = threading.Lock()
_edge_locks = {}


def _edge_lock(nid):
    with _edge_locks_guard:
        return _edge_locks.setdefault(nid, threading.Lock())


def _front_sync(node, e=None):
    with _edge_lock(node["id"]):
        node = get_node(node["id"]) or node
        e = _edge_of(node) if e is None else e
        routes, relays, watch = _edge_table(node["id"]) if e.get("on") else ([], [], [])
        body = ({"port": _edge_port(e), "routes": routes, "srv_ech_key": e["srv_ech_key"],
                 "srv_ech_conf": e["srv_ech_conf"], "tcp_buf": _buf_bytes(_edge_buf(e))} if routes else {"stop": True})
        return node_call(node, "front", body=dict(body, relays=relays, watch=watch), timeout=NODE_OP_TIMEOUT)


def _edge_row(L, e, reach):
    return {"id": L["id"], "name": L["name"], "transport": L["transport"], "family": L.get("cdn_carrier") or L["transport"],
            "raw_profile": L.get("raw_profile"), "raw_profile_down": L.get("raw_profile_down"), "raw_proto": L.get("raw_proto"),
            "raw_gre_ptype": L.get("raw_gre_ptype"), "raw_gre_ptype_down": L.get("raw_gre_ptype_down"),
            "port": L.get("port"), "client": e["client"], "server": e["server"], "front": e["front"],
            "enabled": L.get("enabled", True), "reach": reach.get(e["server"])}


def _edge_list():
    used = {}
    for L in load_links():
        for x in L.get("edges") or []:
            used.setdefault(x["node"], []).append((L, x))
    out = []
    for n in load_nodes():
        e, ping = _edge_of(n), _cached_ping(n["id"])
        relay = ping.get("relay") or {}
        rows = [_edge_row(L, x, relay.get("reach") or {}) for L, x in used.get(n["id"], ())]
        out.append({"id": n["id"], "name": n["name"], "host": n["host"], "on": bool(e.get("on")),
                    "port": _edge_port(e), "decoy": e.get("decoy") or "", "buf_mb": _edge_buf(e),
                    "routes": sum(r["transport"] == "ws" and r["enabled"] for r in rows),
                    "relays": sum(r["transport"] != "ws" and r["enabled"] for r in rows),
                    "tunnels": rows, "online": _node_answered(n["id"]), "front": bool(ping.get("front")),
                    "relay_live": int(relay.get("rules") or 0),
                    "hidden": bool(n.get("disabled")), "ips": _edge_choices(n)})
    return out


def api_cdn_edge(d):
    act = str(d.get("act") or "state").strip().lower()
    if act == "state":
        return {"ok": True, "edges": _edge_list()}
    _require(d, ["id"])
    with _reg_lock:
        node = get_node(d["id"])
        if not node:
            raise _no_node()
        n2 = _thaw(node)
        e = _edge_of(n2)
        if act == "on":
            was = _edge_port(e)
            port = _int_in(d.get("port") or was, 1, 65535,
                           Bad("bad_edge_port", "پورتِ لبه باید بین 1 و 65535 باشد", "the edge port must be 1..65535"))
            decoy = str(d.get("decoy") or e.get("decoy") or EDGE_DECOY_DEFAULT).strip().lower()
            if not re.match(_DOMAIN_RE, decoy):
                raise Bad("bad_edge_decoy", "نامِ طعمه نامعتبر است", "the decoy name is invalid")
            lo, hi = _TUNING_RANGES["tcp_buf_mb"]
            buf = _int_in(_edge_buf(e) if d.get("buf_mb") in (None, "") else d["buf_mb"], lo, hi,
                          Bad("bad_edge_buf", "بافرِ لبه باید بین {0} و {1} مگابایت باشد",
                              "the edge buffer must be from {0} to {1} MB", lo, hi))
            _edge_idle(n2)
            if not e.get("on") or port != was:
                _edge_port_free(n2, port)
            if not e.get("srv_ech_key") or e.get("decoy") != decoy:
                mat = _gen_ech_key(decoy)
                e["srv_ech_key"] = mat["srv_ech_key"]
                e["srv_ech_conf"] = mat["srv_ech_conf"]
                e["ws_ech"] = mat["ws_ech"]
            e["on"] = True
            e["port"] = port
            e["decoy"] = decoy
            e["buf_mb"] = buf
            _edge_holds.setdefault(n2["id"], set()).add(("save", n2["id"]))
        elif act == "off":
            _edge_unused(n2, tx("خاموش‌کردنش همه را قطع می‌کند", "turning it off cuts them all"))
            e["on"] = False
            n2["edge"] = e
            with store_tx() as t:
                t.put(_NODES, n2)
        else:
            raise Bad("bad_edge_act", "عملِ لبهٔ ناشناخته: {0}", "unknown edge action: {0}", act)
    if act == "off":
        return _edge_saved(_edge_sync(n2["id"]))
    try:
        return _edge_save(n2, e)
    finally:
        _release_edges(("save", n2["id"]))


def _edge_saved(tail):
    out = {"ok": True, "edges": _edge_list()}
    if tail:
        out["msg"] = tx_join("", [tx("لبه ذخیره شد", "the edge was saved"), tail])
    return out


def _edge_save(node, e):
    bad = _front_push(node, e)
    if bad and _edge_users(node["id"]):
        raise Bad("edge_not_taken", "لبه تنظیماتِ تازه را نگرفت ({0}) — چیزی ذخیره نشد و تونل‌های روی آن دست نخوردند",
                  "the edge did not take the new settings ({0}) — nothing was saved and its tunnels were left alone", bad)
    with _reg_lock:
        cur = get_node(node["id"])
        if not cur:
            raise _no_node()
        n2 = _thaw(cur)
        n2["edge"] = e
        with store_tx() as t:
            t.put(_NODES, n2)
    if bad:
        return _edge_saved(_edge_tail([_front_named(node, bad)]))
    moved, stuck = _edge_reseat(node["id"])
    out = _edge_saved("")
    if stuck:
        out["msg"] = tx("لبه ذخیره شد، ولی کلاینتِ {0} تونل از {1} تونلِ روی آن به‌روز نشد («{2}») — آن‌ها «نیازمندِ بازسازی» "
                        "نشان داده می‌شوند؛ وقتی نودشان در دسترس شد لبه را دوباره ذخیره کن یا بازسازی‌شان کن",
                        "the edge was saved, but the client of {0} of its {1} tunnels was not updated ('{2}') — they show "
                        "as needing a rebuild; when their node is reachable, save the edge again or rebuild them",
                        len(stuck), len(moved) + len(stuck), tx_join("»، «", stuck[:3], "', '"))
    elif moved:
        out["note"] = tx("لبه ذخیره شد و {0} تونلِ روی آن تنظیماتِ تازه را گرفتند",
                         "the edge was saved and its {0} tunnels took the new settings", len(moved))
    return out


def api_cdn_test(d):
    prov = _cdn_prov(d.get("provider"))
    cred = _cdn_cred(prov)
    zones = _cdn_zones(cred)
    usable = [z for z in zones if z["ok"]]
    checks = []
    if prov == "cf" and usable:
        zid = usable[0]["id"]
        for k, path, soft in (("dns", "/zones/%s/dns_records?per_page=5" % zid, False),
                              ("settings", "/zones/%s/settings/ssl" % zid, False),
                              ("rules", _cf_phase_path(zid, _CF_ORIGIN), True),
                              ("config", _cf_phase_path(zid, _CF_CONFIG), True)):
            try:
                _cf(cred, "GET", path, ok404=soft)
                checks.append({"k": k, "ok": True, "why": ""})
            except Bad as e:
                checks.append({"k": k, "ok": False, "why": _why(e)})
    return {"ok": True, "zones": len(zones), "usable": len(usable), "checks": checks,
            "zone": usable[0]["name"] if usable else "", "via": "proxy" if cred["proxy"] else "direct"}


def api_cdn_zones(d):
    prov = _cdn_prov(d.get("provider"))
    zones = sorted(_cdn_zones(_cdn_cred(prov)), key=lambda z: (not z["ok"], z["name"]))
    return {"ok": True, "zones": [{k: z[k] for k in ("name", "plan", "ok", "why")} for z in zones]}


def _cdn_host_state(host):
    u = _cdn_host_user(host)
    if u:
        return "tunnel", u["name"]
    return ("ready" if host in _M.cdn_hosts else "free"), ""


def _cdn_label():
    return secrets.choice("abcdefghijklmnopqrstuvwxyz") + "".join(
        secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(CDN_LABEL_LEN - 1))


def _cdn_pick(cred, z, n):
    got = []
    for _ in range(CDN_PICK_TRIES):
        cands = [h for h in dict.fromkeys(_cdn_label() + "." + z["name"] for _ in range(n - len(got)))
                 if h not in got and _cdn_host_state(h)[0] == "free"]
        recs = parallel_map(lambda h: _cdn_records(cred, z, h), cands, workers=8)
        got += [h for h, r in zip(cands, recs) if not r]
        if len(got) == n:
            return got
    raise Bad("cdn_no_free_names", "{0} اسمِ آزاد در «{1}» پیدا نشد — دوباره بزن", "could not find {0} free names in '{1}' — try again",
              n, z["name"])


def _cdn_notes(cred, z, tls, carrier, direct):
    prov, zn = cred["prov"], z["name"]
    notes = []
    if prov == "cf":
        host_ssl = _cf_ssl_ref({"tls": tls, "http_direct_return": direct})
        got = _cdn_gather(_cf_zone_jobs(cred, z["id"], tls, carrier, host_ssl))
        if tls and not host_ssl and (got["ssl"] != "flexible" or got["auto"] == "auto"):
            notes.append(tx("SSLِ کلِ «{0}» الان {1} است و موقعِ ذخیرهٔ تونل Flexible می‌شود{2} — هر سایتِ دیگری روی این دامنه هم Flexible می‌شود",
                            "the whole-zone SSL of '{0}' is {1} now and becomes Flexible when the tunnel is saved{2} — every other site on this domain becomes Flexible too",
                            zn, got["ssl"] or "?", tx("، و «SSL خودکار» هم خاموش می‌شود", ", and Automatic SSL is turned off")
                            if got["auto"] == "auto" else ""))
        if carrier == "ws" and got["ws"] != "on":
            notes.append(tx("WebSockets در «{0}» خاموش است و موقعِ ذخیرهٔ تونل روشن می‌شود",
                            "WebSockets is off in '{0}' and is turned on when the tunnel is saved", zn))
        if carrier == "grpc":
            notes.append(tx("gRPC در کلودفلر فقط از داشبورد روشن می‌شود (Network › gRPC) — پنل نمی‌تواند روشنش کند",
                            "gRPC on Cloudflare is turned on only in the dashboard (Network › gRPC) — the panel cannot do it"))
    else:
        got = _cdn_gather(_ar_zone_jobs(cred, z, tls, carrier))
        if carrier == "grpc" and not got["lb"].get("grpc_status"):
            notes.append(tx("gRPC در «{0}» خاموش است و موقعِ ذخیرهٔ تونل روشن می‌شود",
                            "gRPC is off in '{0}' and is turned on when the tunnel is saved", zn))
        if tls and not got["cert"].get("certificates") and not got["cert"].get("orders"):
            notes.append(tx("«{0}» هنوز گواهی ندارد؛ موقعِ ذخیرهٔ تونل درخواست می‌شود و صدورش چند دقیقه طول می‌کشد",
                            "'{0}' has no certificate yet; it is requested when the tunnel is saved and takes a few minutes", zn))
    return [{"t": t, "block": True} for t in _cdn_blocks(prov, zn, got, tls)] + [{"t": t} for t in notes]


def api_cdn_notes(d):
    cred = _cdn_cred(_cdn_prov(d.get("provider")))
    carrier = _cdn_carrier(d, None)
    return {"ok": True, "notes": _cdn_notes(cred, _cdn_zone(cred, _cdn_zone_name(d.get("zone"))), bool(d.get("ws_tls")), carrier,
                                           bool(d.get("http_direct_return")))}


def api_cdn_ports(d):
    node = get_node(str(d.get("node") or ""))
    if not node:
        raise _no_node()
    cred = _cdn_cred("cf")
    z = _cdn_zone(cred, _cdn_zone_name(d.get("zone")))
    rules = [r for r in (_cf_entry(cred, z["id"]) or {}).get("rules") or [] if isinstance(r, dict)]
    mine = [r for r in rules if _cf_ref_port(r)]
    return {"ok": True, "zone": z["name"], "cap": CF_RULE_CAPS.get(z["plan"], 0), "hand": len(rules) - len(mine),
            "rules": sorted(({"port": _cf_ref_port(r), "hosts": sorted(_cf_hosts(r))} for r in mine), key=lambda r: r["port"]),
            "taken": _ports_held_on(node["id"], str(d.get("ip") or ""), str(d.get("id") or ""))}


def api_cdn_check(d):
    prov = _cdn_prov(d.get("provider"))
    if "count" in d:
        n = _sint(d.get("count"))
        if not 1 <= n <= CDN_MAKE_MAX:
            raise Bad("bad_cdn_count", "تعدادِ اسم‌ها باید بین 1 تا {0} باشد", "the number of names must be from 1 to {0}", CDN_MAKE_MAX)
        cred = _cdn_cred(prov)
        return {"ok": True, "hosts": _cdn_pick(cred, _cdn_zone(cred, _cdn_zone_name(d.get("zone"))), n)}
    want = _cdn_want(d)
    host = want["host"]
    cred = _cdn_cred(prov)
    z = _cdn_zone(cred, want["zone"])
    state, name = _cdn_host_state(host)
    if state == "tunnel":
        return {"ok": True, "host": host, "state": state, "records": [], "tunnel": name}
    records = [] if state == "ready" else [_rec_show(prov, r) for r in _cdn_records(cred, z, host)]
    return {"ok": True, "host": host, "state": "manual" if records else state, "records": records, "tunnel": ""}


def _cdn_make(cred, zone, hosts, ip, replace, jr):
    prov = cred["prov"]
    with _cdn_lock(prov, zone), _cdn_undo_on_fail(prov, jr):
        jr.doing(_do_read(prov))
        z = _cdn_zone(cred, zone)
        for host in hosts:
            state, name = _cdn_host_state(host)
            if state == "tunnel":
                raise _cdn_taken(host, name)
            if state == "ready":
                raise Bad("cdn_host_ready", "«{0}» را پنل از قبل ساخته و «آماده» است — از «آماده» انتخابش کن",
                          "'{0}' was already made by the panel and is ready — pick it from the ready ones", host)
        recs = dict(zip(hosts, parallel_map(lambda h: _cdn_records(cred, z, h), hosts, workers=8)))
        for host in hosts:
            if recs[host] and not replace:
                raise Bad("cdn_record_exists", "برای «{0}» از قبل رکورد هست ({1}) — «پاک کن و جایگزین کن» را بزن یا اسمِ دیگری بده",
                          "'{0}' already has a record ({1}) — choose delete and replace or pick another name",
                          host, tx_join("، ", [_rec_show(prov, r) for r in recs[host]], ", "))
        if prov == "cf":
            base, keep, key = "/zones/%s/dns_records" % z["id"], _CF_KEEP, "result"
        else:
            base, keep, key = "/domains/%s/dns-records" % urllib.parse.quote(z["name"]), _AR_KEEP, "data"
        call = _cf if prov == "cf" else _ar
        swap = _cdn_replacer(cred, base, keep)
        for r in recs[hosts[0]] if replace else ():
            swap(r, jr)
        now, out = int(time.time()), {}
        for host in hosts:
            if prov == "cf":
                body = {"type": "A", "name": host, "content": ip, "ttl": 1, "proxied": True, "comment": CDN_MARK + " ready"}
                said = tx("رکوردِ {0} ← {1}", "record {0} → {1}", host, ip)
            else:
                body = _ar_body(host[: -len(z["name"]) - 1], ip, 80)
                said = tx("رکوردِ {0} ← {1}:{2}", "record {0} → {1}:{2}", host, ip, 80)
            jr.doing(_DO_REC_NEW)
            rid = str((call(cred, "POST", base, body).get(key) or {}).get("id") or "")
            jr.did(said, lambda rid=rid: call(cred, "DELETE", "%s/%s" % (base, rid), ok404=True))
            out[host] = {"host": host, "provider": prov, "zone": z["name"], "zone_id": z["id"] if prov == "cf" else "",
                         "record_id": rid, "ssl": False, "made": now, "link": ""}
        if prov == "cf" and _cdn_ssl_mode() == "host":
            cfg = _cf_entry(cred, z["id"], _CF_CONFIG)
            srule = _cf_rule(cfg, _CF_SSL_REF)
            _cf_config_room(z, cfg, srule)
            _cf_put_rule(cred, z["id"], _CF_CONFIG, cfg, srule, _cf_ssl_body(_cf_hosts(srule) | set(hosts)), jr, _DO_SSL_RULE,
                         _cf_ssl_said(tx_join("، ", hosts, ", ")))
            for e in out.values():
                e["ssl"] = True
        try:
            with _reg_lock, store_tx() as t:
                for host, e in out.items():
                    t.cdn_host(host, e)
        except StoreUnknown:
            jr.keep()
            raise
    return out


def api_cdn_make(d):
    prov = _cdn_prov(d.get("provider"))
    labels = d.get("labels")
    if not isinstance(labels, list) or not 1 <= len(labels) <= CDN_MAKE_MAX:
        raise Bad("bad_cdn_labels", "بین 1 تا {0} زیردامنه بده", "give 1 to {0} subdomains", CDN_MAKE_MAX)
    wants = [_cdn_want({"provider": prov, "zone": d.get("zone"), "label": x}) for x in labels]
    hosts = [w["host"] for w in wants]
    if len(set(hosts)) != len(hosts):
        raise Bad("bad_cdn_labels", "یک زیردامنه دو بار آمده", "a subdomain is given twice")
    replace = bool(d.get("replace"))
    if replace and len(hosts) != 1:
        raise Bad("cdn_replace_one", "«پاک کن و جایگزین کن» فقط برای یک زیردامنه است", "delete and replace works on one subdomain only")
    ip = _cdn_public_ip(d.get("ip"))
    cred = _cdn_cred(prov)
    jr = _CdnJournal()
    out = _cdn_make(cred, wants[0]["zone"], hosts, ip, replace, jr)
    return {"ok": True, "hosts": [{"host": h, "provider": prov, "zone": e["zone"]} for h, e in out.items()], "steps": jr.items}


def _cdn_attached(host):
    state, name = _cdn_host_state(host)
    if state == "tunnel":
        raise Bad("cdn_host_attached", "«{0}» را تونلِ «{1}» استفاده می‌کند — اول آن تونل را حذف کن یا زیردامنه‌اش را عوض کن",
                  "'{0}' is used by tunnel '{1}' — delete that tunnel or change its subdomain first", host, name)


def _cdn_unknown(host):
    return Bad("cdn_host_unknown", "«{0}» در فهرستِ زیردامنه‌های پنل نیست", "'{0}' is not among the panel's subdomains", host)


def _cdn_drop(host):
    e = _M.cdn_hosts.get(host)
    if not e:
        raise _cdn_unknown(host)
    _cdn_attached(host)
    who = "~drop:" + host
    _cdn_claim(host, who)
    try:
        with _cdn_lock(e["provider"], e["zone"]):
            st = _cdn_host_base(host)
            if not st:
                raise _cdn_unknown(host)
            _cdn_attached(host)
            prov, why = _cdn_strip_all([("", _cdn_full(st), False)], _CdnJournal())
            if why:
                raise Bad("cdn_remove_failed", "پاک‌کردن از {0} انجام نشد: {1}", "removing from {0} did not finish: {1}", CDN_NAMES[prov], why)
            with _reg_lock, store_tx() as t:
                t.cdn_host(host, None)
    finally:
        _cdn_unclaim(host, who)


def api_cdn_drop(d):
    hosts = d.get("hosts")
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= CDN_DROP_MAX:
        raise Bad("bad_cdn_hosts", "بین 1 تا {0} زیردامنه بده", "give 1 to {0} subdomains", CDN_DROP_MAX)
    dropped, failed = [], []
    for host in dict.fromkeys(str(x or "").strip().lower() for x in hosts):
        try:
            _cdn_drop(host)
            dropped.append(host)
        except Exception as e:
            failed.append({"host": host, "error": _cdn_why(e)})
    return {"ok": True, "dropped": dropped, "failed": failed}


def api_cdn_sync(d):
    _require(d, ["id"])
    L = get_link(str(d["id"]))
    if not L:
        raise _no_tunnel()
    if not L.get("cdn"):
        raise Bad("cdn_not_managed", "CDN این تونل را پنل نساخته", "the panel did not set up this tunnel's CDN")
    new, tail = _cdn_sync_link(L["id"])
    if not new:
        raise _no_tunnel()
    if not new["ok"]:
        raise Bad("cdn_sync_failed", "مرحلهٔ {0} باز هم انجام نشد: {1}", "the {0} step did not finish again: {1}",
                  CDN_NAMES[_cdn_bad(new)["provider"]], Tx(new["error"], new["error_en"]))
    note = _cdn_outcome(tx("CDN هماهنگ شد", "the CDN is in sync"), new, tail)
    return {"ok": True, "cdn": new, **({"msg": note} if note else {})}


def settings_public(obj):
    return {k: v for k, v in obj.items() if k != "api_token_hash"}


def api_settings(d):
    return settings_public(get_settings())


def api_settings_set(d):
    with _reg_lock:
        obj = validate_settings(d)
        with store_tx() as t:
            t.settings(obj)
    return {"ok": True, "settings": settings_public(obj)}


def api_token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def api_token_new(d):
    token = secrets.token_urlsafe(32)
    with _reg_lock:
        obj = get_settings()
        obj["api_token_hash"] = api_token_hash(token)
        with store_tx() as t:
            t.settings(obj)
    return {"ok": True, "token": token}


BACKUP_MAX_MB = 32
BACKUP_MAX = BACKUP_MAX_MB * 1024 * 1024
BACKUP_KEYS = "redis/"
BACKUP_SIGN = "sign_key.pem"
BACKUP_PREV = "sign_prev/"
_BACKUP_SNAP = ("local out = {} "
                "for _, k in ipairs(redis.call('keys', 'tnl:*')) do "
                "out[#out + 1] = k "
                "out[#out + 1] = redis.call('dump', k) "
                "end "
                "return out")
_restore_lock = threading.Lock()


def _backup_view(nodes, links, proxies):
    core = sum(1 for L in links if L.get("type") == "core")
    return {"nodes": len(nodes), "core": core, "system": len(links) - core, "proxies": len(proxies)}


def _ev_count(r):
    return len(_ev_prune([{"ts": _sint(f.get("ts"))} for _eid, f in r.xrange(K_EVENTS, "-", "+")]))


def _settings_flat(s):
    out = {k: v for k, v in s.items() if k != "tuning"}
    tun = dict(_TUNING_DEFAULTS)
    tun.update(s.get("tuning") or {})
    out.update(("tuning." + k, v) for k, v in tun.items())
    return out


def _settings_diff(cur, raw, px_now, px_after):
    a, b = _settings_flat(cur), _settings_flat(settings_full(raw))
    names = ({x["id"]: x["name"] for x in px_now}, {x["id"]: x["name"] for x in px_after})
    keys = sorted(set(a) | set(b))
    changed = []
    for k in keys:
        if a.get(k) == b.get(k):
            continue
        if k == "api_token_hash":
            changed.append({"key": k, "secret": True})
        elif k == "dl_proxy_id":
            changed.append({"key": k, "old": names[0].get(a.get(k), a.get(k)), "new": names[1].get(b.get(k), b.get(k))})
        else:
            changed.append({"key": k, "old": a.get(k), "new": b.get(k)})
    return {"changed": changed, "total": len(keys)}


def api_backup(d):
    raw = _redis_client(decode=False)
    try:
        with _reg_lock:
            flat = raw.eval(_BACKUP_SNAP, 0)
            c = _backup_view(load_nodes(), load_links(), load_proxies())
    except Exception as e:
        raise StoreError(_store_msg(e)) from None
    finally:
        raw.close()
    members = []
    with _sign_lock:
        for name, path in [(BACKUP_SIGN, _signing_keys()[0])] + [(BACKUP_PREV + os.path.basename(p), p) for p in _prev_keys()]:
            with open(path, "rb") as f:
                members.append((name, f.read()))
    members += [(BACKUP_KEYS + k.decode(), v) for k, v in zip(flat[0::2], flat[1::2])]
    now = int(time.time())
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime, ti.mode = len(data), now, 0o600
            tar.addfile(ti, io.BytesIO(data))
    blob = buf.getvalue()
    if len(blob) > BACKUP_MAX or sum(len(data) for _name, data in members) > BACKUP_MAX * 4:
        raise Bad("backup_too_big", "بکاپ بیش از حد بزرگ می‌شود و پنل نمی‌تواند بازش گرداند — حداکثر {0} مگابایت",
                  "the backup would be too large for the panel to restore — at most {0} MB", BACKUP_MAX_MB)
    return {"ok": True, "data": base64.b64encode(blob).decode(), **c}


def _backup_open(blob):
    keys, prevs, sign, made, total = {}, {}, None, 0, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            for ti in tar:
                total += ti.size
                if not ti.isfile() or total > BACKUP_MAX * 4:
                    raise ValueError
                name = ti.name
                if name == BACKUP_SIGN:
                    into = None
                elif name.startswith(BACKUP_KEYS + "tnl:"):
                    into, name = keys, name[len(BACKUP_KEYS):]
                elif name.startswith(BACKUP_PREV) and SIGN_PREV_RE.match(name[len(BACKUP_PREV):]):
                    into, name = prevs, name[len(BACKUP_PREV):]
                else:
                    raise ValueError
                data = tar.extractfile(ti).read()
                made = max(made, int(ti.mtime))
                if into is None:
                    sign = data
                else:
                    into[name] = data
    except (tarfile.TarError, OSError, EOFError, zlib.error, ValueError):
        sign = None
    if sign is None:
        raise Bad("bad_backup", "این فایل بکاپِ پنل نیست یا خراب است", "this file is not a panel backup or it is damaged")
    return keys, prevs, sign, made


def _pem_pub(pem):
    r = subprocess.run(["openssl", "rsa", "-pubout"], input=pem, capture_output=True)
    if r.returncode != 0:
        raise Bad("bad_backup", "کلیدِ امضای داخلِ بکاپ خراب است", "the signing key inside the backup is damaged")
    return r.stdout.decode()


def _backup_stage(keys):
    raw, dec = _redis_client(db=1, decode=False), _redis_client(db=1)
    try:
        p = raw.pipeline(transaction=True)
        p.flushdb()
        for k, v in keys.items():
            p.restore(k, 0, v)
        p.execute()
        data = _store_read(dec, _GROUPS)
        data["events"] = _ev_count(dec)
    except RegistryError as e:
        raise Bad("bad_backup", "دادهٔ داخلِ بکاپ خراب است — {0}", "the data inside the backup is damaged — {0}", _why(e)) from None
    except Exception as e:
        if isinstance(e, sys.modules["redis.exceptions"].ResponseError):
            raise Bad("bad_backup", "ردیس دادهٔ این بکاپ را نپذیرفت — فایل خراب است یا با ردیسِ جدیدتری ساخته شده",
                      "Redis refused this backup's data — the file is damaged or was made by a newer Redis") from None
        raise StoreError(_store_msg(e)) from None
    finally:
        raw.close()
        dec.close()
    return data


def _backup_unstage():
    raw = _redis_client(db=1)
    try:
        raw.flushdb()
    except Exception as e:
        log_warn("backup", "staged restore data left in redis db 1: %s" % _store_msg(e))
    finally:
        raw.close()


def _backup_swap():
    for lk in (_reg_lock, _pending_lock, _moved_lock):
        lk.acquire()
    raw = _redis_client(db=1)
    try:
        p = raw.pipeline(transaction=True)
        p.swapdb(0, 1)
        p.flushdb()
        p.execute()
    except Exception as e:
        raise StoreError(tx("بازگردانی کامل نشد ({0}) — پنل دوباره راه می‌افتد؛ بعد از بالا آمدن، فهرست‌ها را ببین",
                            "the restore did not finish ({0}) — the panel restarts; check the lists once it is up",
                            _store_why(e))) from None
    finally:
        raw.close()
        threading.Thread(target=_restart_self, daemon=True).start()


def _restart_self():
    time.sleep(0.5)
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        os.execv(sys.executable, [sys.executable] + sys.argv)
    except OSError:
        os._exit(1)


def api_backup_restore(d):
    _require(d, ["data"])
    try:
        blob = base64.b64decode(d["data"], validate=True)
    except (ValueError, TypeError):
        raise Bad("bad_base64", "فایلِ بکاپ base64 نامعتبر است", "the backup file is not valid base64")
    if len(blob) > BACKUP_MAX:
        raise Bad("backup_too_big", "فایلِ بکاپ بیش از حد بزرگ است — حداکثر {0} مگابایت", "the backup file is too large — at most {0} MB",
                  BACKUP_MAX_MB)
    keys, prevs, sign, made = _backup_open(blob)
    pub = _pem_pub(sign)
    if not _restore_lock.acquire(blocking=False):
        raise Bad("restore_running", "یک بازگردانیِ دیگر در جریان است", "another restore is running")
    swapping = False
    try:
        got = _backup_stage(keys)
        nodes = load_nodes()
        after = dict(_backup_view(got["nodes"][0], got["links"][0], got["proxies"][0]), events=got["events"])
        out = {"ok": True, "made": made, "same_key": pub == _signing_keys()[1], "boot": _BOOT_ID,
               "now": dict(_backup_view(nodes, load_links(), load_proxies()), events=_ev_count(_redis())),
               "after": after,
               "portfw": sum(len(_pf_node_configs(n["id"])[0]) for n in nodes),
               "settings": _settings_diff(get_settings(), got["settings"], load_proxies(), got["proxies"][0])}
        if not d.get("apply"):
            return out
        try:
            with _sign_lock:
                for name, data in prevs.items():
                    _keep_prev(name, data)
                if pub != _signing_keys()[1]:
                    _retire_sign_key()
                save_bytes(_signing_keys()[0], sign, 0o600)
        except OSError:
            raise Bad("backup_key_write", "کلیدِ امضای بکاپ روی دیسک نوشته نشد — چیزی عوض نشد",
                      "the backup's signing key could not be written to disk — nothing changed") from None
        swapping = True
        _backup_swap()
        return dict(out, restarting=True)
    finally:
        if not swapping:
            _backup_unstage()
            _restore_lock.release()


CHECKIN_CTR_PERSIST_MS = 60000
CHECKIN_SKEW_MS = 600000

_checkin_ctr = {}
_checkin_ctr_saved = {}
_checkin_ctr_lock = threading.Lock()


def checkin_ctr_accept(nid, ctr):
    with _checkin_ctr_lock:
        if ctr <= _checkin_ctr.get(nid, 0):
            return False
        _checkin_ctr[nid] = ctr
        if ctr - _checkin_ctr_saved.get(nid, 0) < CHECKIN_CTR_PERSIST_MS:
            return True
    try:
        _redis().hset(K_CHECKIN, nid, ctr)
    except Exception as e:
        if not _store_exc(e):
            raise
        log_warn("checkin", "%s (%s)" % (STORE_DOWN, _store_why(e)))
        return True
    with _checkin_ctr_lock:
        if ctr > _checkin_ctr_saved.get(nid, 0):
            _checkin_ctr_saved[nid] = ctr
    return True


def _checkin_claimant(d):
    sig = str(d.get("sig") or "")
    if not sig:
        return None, "unauthorized"
    signed = {k: v for k, v in d.items() if k != "sig"}
    msg = json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()
    try:
        got = base64.b64decode(sig, validate=True)
    except Exception:
        return None, "unauthorized"
    node = next((n for n in load_nodes() if n.get("token") and hmac.compare_digest(
        hmac.new(str(n["token"]).encode(), msg, hashlib.sha256).digest(), got)), None)
    if not node:
        return None, "unauthorized"
    try:
        ctr = int(d.get("ctr") or 0)
    except (TypeError, ValueError):
        return None, "unauthorized"
    if abs(ctr - int(time.time() * 1000)) > CHECKIN_SKEW_MS:
        return None, "skew"
    if not checkin_ctr_accept(node["id"], ctr):
        return None, "stale"
    return node, ""


def api_checkin_impl(source_ip, d):
    n, why = _checkin_claimant(d)
    if not n:
        return {"ok": False, "unauthorized": True} if why == "unauthorized" else {"ok": False}
    tok = str(n.get("token", ""))
    with _reg_lock:
        n = get_node(n["id"])
        if not n:
            return {"ok": False}
        n_snap, host, port = dict(n), n.get("host"), int(n.get("port") or 0)
    ips = d.get("ips")
    want_host = source_ip if (source_ip and is_ipv4(source_ip) and isinstance(ips, list) and source_ip in ips) else host
    try:
        want_port = int(d.get("port") or 0)
    except (TypeError, ValueError):
        want_port = 0
    if not 1 <= want_port <= 65535:
        want_port = port
    if (want_host, want_port) == (host, port):
        _moved_clear(n_snap["id"])
        return {"ok": True}
    if node_call(n_snap, "ping", "GET", timeout=5).get("ok"):
        _moved_clear(n_snap["id"])
        return {"ok": True}
    probe = dict(n_snap)
    probe["host"], probe["port"] = want_host, want_port
    if not node_call(probe, "ping", "GET", timeout=5).get("ok"):
        return {"ok": False}
    if get_settings().get("reconcile_mode") != "auto":
        if _moved_note(n_snap["id"], want_host, want_port):
            log_event("warn", "node-moved", tx("نودِ «{0}»: جابه‌جاییِ نشانی", "node '{0}': address moved", n_snap.get("name")),
                      tx("از {0}:{1} به {2}:{3} رفته و از نشانیِ تازه جواب می‌دهد — روی"
                         " کارتِ نود نشانِ هشدار را بزن و «تنظیمِ نشانی»، بعد تونل‌هایش را بازسازی کن."
                         " (برای انجامِ خودکار، در تنظیمات «وقتی آی‌پیِ نود عوض شد» را «خودکار» بگذار.)",
                         "it moved from {0}:{1} to {2}:{3} and answers from the new address — adopt the new address "
                         "(node-adopt-ip), then rebuild its tunnels. (To do it by itself, set the repair mode to auto.)",
                         host, port, want_host, want_port))
        return {"ok": True}
    _moved_clear(n_snap["id"])
    with _reg_lock:
        nodes = load_nodes()
        n = next((x for x in nodes if secret_eq(x.get("token", ""), tok)), None)
        if not n:
            return {"ok": False}
        if _host_taken(nodes, want_host, exclude_id=n["id"]):
            return {"ok": False}
        nid = n["id"]
        store_edit(_NODES, nid, lambda x: x.update(host=want_host, port=want_port))
        _addr_bump(nid)
    _refresh_cache([nid])
    return {"ok": True}


ACT_KEEP = 20
ACT_KEEP_FAIL = 600

_acts = {}
_act_lock = threading.RLock()


class ActCancelled(Exception):
    pass


def act_step(h, step, i=0, n=0, stop=True, more=None):
    with _act_lock:
        if stop and h.get("cancel"):
            raise ActCancelled()
        h.update(step=step, si=i, sn=n, pct=int(i * 100 / n) if n else 0,
                 can=bool(stop if more is None else more))


def _act_prune():
    now = time.time()
    for k in [k for k, v in _acts.items() if v["state"] != "run"
              and now - v["ended"] > (ACT_KEEP_FAIL if v["state"] == "fail" else ACT_KEEP)]:
        _acts.pop(k, None)


def _act_open(key, target="", page="", ttype="", more=None):
    with _act_lock:
        _act_prune()
        cur = _acts.get(key)
        if cur and cur["state"] == "run":
            raise Bad("job_running", "همین کار روی این مورد در جریان است — تا تمام‌شدنش صبر کن",
                      "this job is already running on this item — wait until it finishes")
        h = {"key": key, "target": target, "page": page, "ttype": ttype, **(more or {}),
             "state": "run", "step": "", "si": 0, "sn": 0, "pct": 0, "note": "", "offer": "",
             "cancel": False, "can": True, "started": int(time.time()), "ended": 0}
        _acts[key] = h
    return h


def _act_run(h, fn):
    try:
        res = fn(h)
        res = res if isinstance(res, dict) else {}
        with _act_lock:
            if res.get("ok") is False:
                h.update(state="fail", step="", code=str(res.get("code") or "failed"), http=400,
                         error=tx_cut(res.get("msg") or res.get("error") or _FAILED, 300),
                         offer=str(res.get("offer") or ""), ended=int(time.time()))
            else:
                h.update(state="done", step="", pct=100, si=h["sn"], can=False,
                         note=tx_cut(res.get("msg") or "", 300), ended=int(time.time()))
    except ActCancelled:
        with _act_lock:
            h.update(state="cancel", step="", ended=int(time.time()))
    except Exception as e:
        with _act_lock:
            h.update(state="fail", step="", code=_code(e), http=400 if isinstance(e, ValueError) else 500,
                     error=tx_cut(_why(e) if str(e) else _FAILED, 300), ended=int(time.time()))


def act_start(key, fn, target="", page="", ttype="", more=None, resources=(), action="linkAct"):
    h = _act_open(key, target, page, ttype, more)
    opid = "act-" + secrets.token_hex(8)
    h.update(operation=opid, waiting=True)
    scope = page or ("core" if (get_link(key.partition(":")[2]) or {}).get("type") == "core" else "tunnels")
    _operation_watch(opid, scope, action, key, _act_operation(h))

    def run():
        with _operations.slot(opid, resources):
            with _act_lock:
                h["waiting"] = False
            _act_run(h, fn)
        _operation_sample(opid)

    threading.Thread(target=run, daemon=True).start()
    return {"ok": True, "act": key}


def _link_act_key(d):
    lid = d.get("id")
    L = get_link(str(lid or ""))
    if not L:
        raise _no_tunnel()
    return "link:" + str(lid), L.get("name") or ""


def act_link(d, fn, action):
    key, name = _link_act_key(d)
    return act_start(key, fn, target=name, resources=[v for v in (*_link_nodes(d), d.get("a_node"), d.get("b_node")) if v], action=action)


def _rebuild_now(lid, pin=True):
    d = {"id": lid, "pin": pin}
    h = _act_open(*_link_act_key(d))
    _act_run(h, _rebuild_job(d))
    return h["state"] == "done"


def api_acts(_d):
    with _act_lock:
        _act_prune()
        out = {k: {x: y for x, y in v.items() if x != "cancel"} for k, v in _acts.items()}
    return {"ok": True, "acts": out, "now": int(time.time())}


def api_act_cancel(d):
    key = str(d.get("act") or "")
    with _act_lock:
        h = _acts.get(key)
        if not h or h["state"] != "run":
            raise _no_job()
        if d.get("operation") and d["operation"] != h.get("operation"):
            raise _no_job()
        if not h.get("can"):
            raise Bad("job_past_cancel", "این کار از مرحله‌ای گذشته که بشود جلویش را گرفت — تا تمام‌شدنش صبر کن",
                      "this job is past the point where it can be stopped — wait until it finishes")
        h["cancel"] = True
        h["step"] = tx("در حالِ لغو…", "cancelling…")
    return {"ok": True, "act": key}


OPERATION_JOBS = 4
OPERATION_SLOTS = 8
OPERATION_HISTORY = 7 * 86400
OPERATION_KEY = "tnlops:"
_OPERATION_ACTIONS = {
    "nodes": {"ping", "apply", "revert", "nodeReset", "deleteNode"},
    "core": {"ping", "speed", "restart", "rebuild", "reset", "on", "off"},
    "tunnels": {"ping", "speed", "rebuild", "reset", "on", "off"},
    "directional": {"ping", "speed"},
    "proxies": {"ping"},
}
_OPERATION_FINISHED = ("ok", "fail", "skip", "unknown")
_OPERATION_STATES = ("wait", "run", *_OPERATION_FINISHED)


def _operation_target(scope, rid):
    if scope == "nodes":
        rec = get_node(rid)
        resources = [rid]
    elif scope == "proxies":
        rec = get_proxy(rid)
        resources = ["proxy:" + rid]
    elif scope == "directional":
        rec = _M.directional.get(rid)
        resources = list(_direction_index()[3][rid][0]) if rec else []
    else:
        rec = get_link(rid)
        if rec and (scope == "core") != (rec.get("type") == "core"):
            rec = None
        resources = [rec["a_node"], rec["b_node"], *_edge_ids(rec)] if rec else []
    if not rec:
        raise _no_item()
    return rec, sorted(set(resources))


def _operation_execute(job, row):
    key, scope, rid = job["action"], job["scope"], row["id"]
    rec, resources = _operation_target(scope, rid)
    if resources != row["resources"]:
        raise Bad("target_changed", "نودهای این مورد تغییر کرده‌اند؛ انتخاب را دوباره بررسی کنید.")
    body = {"id": rid}
    if scope == "nodes":
        if key == "ping":
            result = api_node_test(body)
            info = result.get("info") or {}
            if result["ok"]:
                probe = {"rtt_ms": info["rtt_ms"], "hostname": info.get("hostname", "")}
                if not job.get("bulk") and isinstance(info.get("stats"), dict):
                    probe["stats"] = info["stats"]
                return "ok", str(info["rtt_ms"]) + " میلی‌ثانیه", probe
        elif key in ("apply", "revert"):
            result = api_node_kernel_tune(dict(body, action=key))
            if result["ok"] and (result["active"] != (key == "apply") or key == "apply" and result["overridden"]):
                return "fail", "تنظیمات فعال کرنل با مقدار درخواستی تفاوت دارد.", {}
        elif key == "nodeReset":
            result = api_traffic_reset({"node": rid})
        else:
            result = api_node_del(body)
    elif scope == "proxies":
        result = api_proxy_test(body)
        if result.get("ok"):
            return "ok", str(result.get("ms", 0)) + " میلی‌ثانیه", {k: result.get(k) for k in ("ms", "reach")}
    elif scope == "directional":
        result = _direction_test(dict(body, revision=row["revision"]), key == "speed")
        if key == "ping":
            return ("ok" if result.get("received") else "fail", "%s پاسخ از %s" % (result["received"], result["sent"]),
                    {k: result.get(k) for k in ("received", "sent", "rtt_ms")})
    elif key == "ping":
        if rec.get("enabled") is False:
            return "skip", "تونل خاموش است.", {}
        result = dict(api_check_link(body), a_name=rec.get("a_name"), b_name=rec.get("b_name"))
        healthy = all(result[s + "_online"] and (result[s + "_health"] or {}).get("up")
                      and result[s + "_health"].get("alive") is True for s in ("a", "b"))
        return ("ok" if healthy else "fail", "اتصال برقرار است" if healthy else "پینگ دو سر تونل تأیید نشد.", result)
    elif key == "speed":
        result = api_link_speed(body)
    elif key == "reset":
        result = api_traffic_reset(body)
    elif key in ("on", "off"):
        if (rec.get("enabled") is not False) == (key == "on"):
            return "ok", "از قبل در همین وضعیت بود.", {}
        result = api_link_toggle(dict(body, enabled=key == "on"))
    else:
        if key == "rebuild" and link_drift(rid):
            info = api_link_rebuild_info(body)
            if not info["edge"] or any(info[s]["drifted"] for s in ("a", "b")):
                raise Bad("choose_address", "ابتدا نشانی نود را در کارت تونل انتخاب کنید.")
        h = _act_open(*_link_act_key(body))
        if key == "rebuild":
            _act_run(h, _rebuild_job(body))
        else:
            with _PairLock(*resources):
                _act_run(h, lambda handle: _restart_link_impl(body, handle))
        return {"done": "ok", "cancel": "skip", "fail": "fail"}[h["state"]], h.get("error") or h.get("note", ""), {}
    if result.get("ok") and key == "speed":
        speeds = {k: result.get(k) for k in ("secs", "up_mbit", "down_mbit", "up_streams", "down_streams")}
        up, down = speeds["up_mbit"], speeds["down_mbit"]
        if scope == "directional":
            up, down = down, up
        return "ok" if up and down else "fail", f"آپلود {up} · دانلود {down} مگابیت‌برثانیه", speeds
    return ("ok" if result.get("ok") else "fail", result.get("error") or result.get("msg") or "", {})


def _operation_destination(job, row):
    page, action, rid = job["scope"], job["action"], row["id"]
    if action == "stage" or (action in ("deleteLink", "deleteNode") and row["state"] == "ok"):
        return None
    if page in ("core", "tunnels") or job.get("transferStarted"):
        rec = get_link(row.get("link_id", rid))
        if rec:
            page = "core" if rec["type"] == "core" else "tunnels"
    elif page == "directional" and (action in ("ping", "speed") or rid == job.get("handle")):
        rec = _M.directional.get(rid)
    elif page == "proxies":
        rec = get_proxy(rid)
    else:
        page = "nodes"
        if action in ("install", "transfer"):
            rid = job.get("node_id")
        elif action == "installBatch":
            rid = row.get("node_id")
        rec = get_node(rid)
    return {"page": page, "id": rec["id"], "name": rec["name"]} if rec else None


class Operations:
    def __init__(self):
        self.cv = threading.Condition()
        self.jobs = {}
        self.leases = {}
        self.closed = False
        self.workers = []
        self.pending = {}
        self.generation = 0
        self.catalog = {}
        self.summaries = {}
        self.expiry = 0
        self.ready = False

    def save(self, job, changed, meta=False, removed=()):
        mapping = {"r:" + r["id"]: _enc(r) for r in changed}
        if meta:
            mapping["meta"] = _enc({k: v for k, v in job.items() if k != "rows"})
        key = OPERATION_KEY + job["id"]
        pipe = _redis().pipeline(transaction=True)
        if removed:
            pipe.hdel(key, *("r:" + rid for rid in removed))
        if mapping:
            pipe.hset(key, mapping=mapping)
        if job.get("ended"):
            pipe.expireat(key, int(job["ended"]) + OPERATION_HISTORY)
        else:
            pipe.persist(key)
        try:
            pipe.execute()
        except Exception:
            if not mapping or _redis().hmget(key, list(mapping)) != list(mapping.values()):
                raise

    def commit(self, job, rows, **fields):
        old = job["rows"]
        changed = {r["id"]: r for r in rows}
        order = fields.get("order") if fields.get("order") != job.get("order") else None
        removed = old.keys() - set(order) if order is not None else ()
        summary = self.summaries.get(job["id"])
        counts = dict(summary["counts"]) if summary else dict.fromkeys(_OPERATION_STATES, 0)
        for rid in removed:
            counts[old[rid]["state"]] -= 1
        for rid, row in changed.items():
            if rid in old:
                counts[old[rid]["state"]] -= 1
            counts[row["state"]] += 1
        new = dict(job, **fields)
        if not new.get("observed"):
            complete = not (counts["wait"] or counts["run"])
            new["ended"] = (job.get("ended") or time.time()) if complete else 0
        metadata_changed = not summary or new["ended"] != job["ended"] or any(job.get(k) != v for k, v in fields.items())
        self.save(new, rows, meta=metadata_changed, removed=removed)
        old.update(changed)
        if order is not None:
            new["rows"] = {rid: old[rid] for rid in order}
        self.jobs[job["id"]] = new
        self.summaries[job["id"]] = self.view(new, counts=counts)
        self.generation += 1
        if new["ended"]:
            self.pending.pop(job["id"], None)
        elif not new.get("observed"):
            if job["id"] not in self.pending:
                self.pending[job["id"]] = dict.fromkeys(rid for rid, r in new["rows"].items() if r["state"] == "wait")
            waiting = self.pending[job["id"]]
            for row in rows:
                if row["state"] != "wait":
                    waiting.pop(row["id"], None)
        self.cv.notify_all()
        return new

    def boot(self):
        with self.cv:
            for key in _redis().scan_iter(match=OPERATION_KEY + "*"):
                raw = _redis().hgetall(key)
                if not raw or "cleared" in raw:
                    continue
                job = json.loads(raw.pop("meta"))
                values = {k[2:]: json.loads(v) for k, v in raw.items()}
                job["rows"] = {rid: values[rid] for rid in job["order"]}
                self.jobs[job["id"]] = job
                self.summaries[job["id"]] = self.view(job)
                if job["ended"]:
                    continue
                changed = [dict(r, state="unknown", detail="پنل دوباره راه‌اندازی شد؛ نتیجه تأیید نشد.")
                           for r in job["rows"].values() if r["state"] == "run" or job.get("observed") and r["state"] == "wait"]
                ended = time.time() if job.get("observed") else 0
                if job.get("attention") and not changed:
                    changed = [_operation_row("selection", "انتخاب تونل‌ها", "unknown", "برای ادامه، مقصد را دوباره بررسی کنید.")]
                order = list(dict.fromkeys([*job["order"], *(r["id"] for r in changed)]))
                self.commit(job, changed, ended=ended, order=order, attention=False,
                            controls=[] if job.get("observed") or job.get("stopped") else ["stop"])
            self.pending = dict(sorted(self.pending.items(), key=lambda item: self.jobs[item[0]]["created"]))
        self.ready = True
        self.workers = [threading.Thread(target=self.worker, daemon=True) for _ in range(OPERATION_SLOTS)]
        for worker in self.workers:
            worker.start()

    def submit(self, d):
        scope, action = d.get("scope"), d.get("action")
        ids, jid = d.get("ids"), d.get("id")
        if not isinstance(scope, str) or not isinstance(action, str) or action not in _OPERATION_ACTIONS.get(scope, ()):
            raise Bad("bad_action", "عملیات انتخاب‌شده معتبر نیست.")
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 4096 or
                not all(isinstance(i, str) and 0 < len(i) <= 128 for i in ids) or len(set(ids)) != len(ids)
                or not isinstance(jid, str) or not re.fullmatch("[0-9a-f]{32}", jid)):
            raise Bad("bad_selection", "شناسهٔ عملیات یا فهرست موارد انتخاب‌شده معتبر نیست.")
        revision = d.get("revision") if scope == "directional" else ""
        with self.cv:
            existing = self.jobs.get(jid)
            if existing:
                if (existing["scope"], existing["action"], existing["order"], existing.get("revision")) != (scope, action, ids, revision):
                    raise Bad("task_conflict", "این شناسه برای عملیات دیگری ثبت شده است.")
                return self.view(existing)
            if _redis().hexists(OPERATION_KEY + jid, "cleared"):
                raise Bad("operation_cleared", "تاریخچهٔ این عملیات پاک شده است.")
            rows = []
            for rid in ids:
                rec, keys = _operation_target(scope, rid)
                if scope == "directional" and revision != rec["revision"]:
                    raise Bad("direction_stale", "مسیر تغییر کرده است. فهرست را تازه کنید.")
                rows.append(dict(id=rid, name=rec.get("name") or rid, state="wait", detail="", resources=keys,
                                 revision=revision))
            job = dict(id=jid, scope=scope, action=action, order=list(ids), revision=revision, created=time.time(),
                       ended=0, rows={}, stopped=False, controls=["stop"], bulk=d.get("bulk") is True)
            return self.view(self.commit(job, rows))

    def available(self, jid, keys):
        held = {key for group in self.leases.values() for occupied in group for key in occupied}
        return ((jid in self.leases or len(self.leases) < OPERATION_JOBS)
                and len(held) + min(len(keys), OPERATION_SLOTS) <= OPERATION_SLOTS and held.isdisjoint(keys))

    def acquire(self, jid, keys):
        self.leases.setdefault(jid, []).append(keys)

    def release(self, jid, keys):
        with self.cv:
            group = self.leases[jid]
            group.remove(keys)
            if not group:
                del self.leases[jid]
            self.cv.notify_all()

    @contextlib.contextmanager
    def slot(self, jid, keys):
        keys = frozenset(keys) or frozenset([jid])
        with self.cv:
            self.cv.wait_for(lambda: self.available(jid, keys))
            self.acquire(jid, keys)
        try:
            yield
        finally:
            self.release(jid, keys)

    def claim(self):
        for jid in self.pending:
            job = self.jobs[jid]
            if jid in self.leases and job["action"] != "ping":
                continue
            for rid in self.pending[jid]:
                row = job["rows"][rid]
                keys = frozenset(row["resources"])
                if self.available(jid, keys):
                    self.commit(job, [dict(row, state="run")])
                    self.acquire(jid, keys)
                    self.pending[jid] = self.pending.pop(jid)
                    return job, row, keys
        return None

    def worker(self):
        while True:
            try:
                with self.cv:
                    if self.closed:
                        return
                    work = self.claim()
                    if not work:
                        self.cv.wait()
                        continue
            except Exception:
                log_internal("operations dispatch")
                time.sleep(1)
                continue
            job, row, keys = work
            try:
                state, detail, result = _operation_execute(job, row)
            except Exception as exc:
                state, detail, result = "fail", _why(exc), {}
            while True:
                try:
                    with self.cv:
                        self.commit(self.jobs[job["id"]], [dict(row, state=state, detail=str(detail)[:700], result=result, finished=time.time())])
                    break
                except Exception:
                    log_internal("operations result")
                    time.sleep(1)
            self.release(job["id"], keys)

    def observe(self, jid, scope, action, rows, done, controls=(), **extra):
        with self.cv:
            job = self.jobs.get(jid)
            if job is None:
                job = dict(id=jid, scope=scope, action=action, created=time.time(), ended=0, rows={}, observed=True)
            order = [r["id"] for r in rows]
            fields = dict(order=order, controls=list(controls) if not done else [], ended=(job["ended"] or time.time()) if done else 0, **extra)
            changes = [r for r in rows if r != job["rows"].get(r["id"])]
            if changes or any(job.get(k) != v for k, v in fields.items()):
                self.commit(job, changes, **fields)

    def view(self, job, details=False, counts=None):
        if counts is None:
            counts = dict.fromkeys(_OPERATION_STATES, 0)
            for row in job["rows"].values():
                counts[row["state"]] += 1
        current = next((r["name"] for r in job["rows"].values() if r["state"] == "run"), "") if counts["run"] else ""
        state = "done" if job["ended"] else "run" if counts["run"] or (not counts["wait"] and job.get("observed")) else "wait"
        if job.get("attention") and not job["ended"]:
            state = "wait"
        elif not job["ended"] and not job.get("observed") and any(counts[k] for k in _OPERATION_FINISHED):
            state = "run"
        out = {k: v for k, v in job.items() if k not in ("rows", "order", "observed")}
        out.update(state=state, counts=counts, current=current, total=len(job["rows"]))
        if not details:
            out["names"] = list(dict.fromkeys(r["name"] for r in job["rows"].values()))
        if job["ended"] or not job.get("observed") and not counts["wait"]:
            out["controls"] = []
        if details:
            out["rows"] = [{k: v for k, v in r.items() if k not in ("resources",)} for r in job["rows"].values()]
            for row in out["rows"]:
                row["destination"] = _operation_destination(job, row)
        return out

    def read(self, d):
        with self.cv:
            if time.time() >= self.expiry:
                cutoff = time.time() - OPERATION_HISTORY
                for k in [k for k, j in self.jobs.items() if j["ended"] and j["ended"] <= cutoff]:
                    del self.jobs[k], self.summaries[k]
                    self.generation += 1
                self.expiry = time.time() + 60
            if d.get("id"):
                job = self.jobs.get(str(d["id"]))
                if not job:
                    raise Bad("operation_not_found", "این عملیات در تاریخچه پیدا نشد.", "Operation not found in history.")
                return {"ok": True, "job": self.view(job, True)}
            version = _BOOT_ID + ":" + str(self.generation)
            if d.get("since") == version:
                return {"ok": True, "version": version}
            if self.catalog.get("version") == version:
                return self.catalog
            jobs = sorted(self.summaries.values(), key=lambda j: -j["created"])
            latest, tuning = {}, {}
            for summary in jobs:
                job = self.jobs[summary["id"]]
                if job["action"] in ("apply", "revert"):
                    group = tuning
                elif job["action"] in ("ping", "speed"):
                    group = latest.setdefault(job["scope"], {})
                else:
                    continue
                for rid, row in job["rows"].items():
                    if rid not in group:
                        group[rid] = {k: row[k] for k in ("state", "detail", "revision", "result") if k in row}
                        group[rid].update(job=job["id"], action=job["action"], time=row.get("finished", job["created"]))
            self.catalog = {"ok": True, "jobs": jobs, "latest": latest, "tuning": tuning, "version": version}
            return self.catalog

    def clear_history(self, d):
        with self.cv:
            finished = [j for j in self.jobs.values() if j["ended"]]
            if finished:
                pipe = _redis().pipeline(transaction=True)
                pipe.delete(*(OPERATION_KEY + j["id"] for j in finished))
                for job in finished:
                    if not job.get("observed"):
                        key = OPERATION_KEY + job["id"]
                        pipe.hset(key, mapping={"cleared": "1"})
                        pipe.expireat(key, int(job["ended"]) + OPERATION_HISTORY)
                pipe.execute()
                for job in finished:
                    del self.jobs[job["id"]], self.summaries[job["id"]]
                self.generation += 1
            return {"ok": True, "cleared": len(finished)}

    def control(self, d):
        with self.cv:
            job = self.jobs.get(str(d.get("id") or ""))
            if not job or job["ended"]:
                raise _no_job()
            command = d.get("command")
            if command not in job["controls"]:
                raise Bad("invalid_action", "این کار در مرحلهٔ فعلی در دسترس نیست.")
            if not job.get("observed"):
                rows = [dict(r, state="skip") for r in job["rows"].values() if r["state"] == "wait"]
                self.commit(job, rows, stopped=True, controls=[])
                return {"ok": True}
        return _operation_control(job, command)


_operations = Operations()


def api_operation_start(d):
    return {"ok": True, "job": _operations.submit(d)}


def _operation_row(rid, name, state, detail="", pct=0):
    return dict(id=str(rid), name=str(name), state=state, detail=str(detail or "")[:700], pct=pct)


def _operation_control(job, command):
    handle = job["handle"]
    if job["action"] in ("updateAgent", "updateCore"):
        if command in ("pause", "resume"):
            return api_push_pause({"job": handle, "paused": command == "pause"})
        return api_push_cancel({"job": handle})
    if job["action"] == "transfer":
        with _install_lock:
            session = _install_jobs.get(handle)
            if not session or not session["done"] or not session["ok"] or session.get("submission"):
                raise Bad("transfer_started", "وضعیت انتقال تغییر کرده است. جزئیات را دوباره ببینید.")
            session.update(selection_cancelled=True, transfer_done=True)
        _operation_sample(job["id"])
        return {"ok": True}
    if job["action"] == "installBatch":
        return api_install_batch_stop({"batch": handle})
    if job["action"] == "stage":
        return api_core_stage_cancel({"job": handle})
    return api_act_cancel({"act": handle, "operation": job["id"]})


def _install_operation(jid, name, source):
    def read():
        with _install_lock:
            j = _install_jobs.get(jid)
            if not j:
                return None
            submitted = j.get("submission")
            if submitted:
                events = dict(j["events"])
                names = {r["id"]: r["name"] for r in j["transfer"]["sourceTunnels"]}
                rows = []
                for rid in submitted[0]:
                    item = events.get(rid, {})
                    state = {"done": "ok", "fail": "fail", "unknown": "unknown", "run": "run"}.get(item.get("state"), "wait")
                    note = {"done": "نسخهٔ مبدأ پاک شد.", "kept": "نسخهٔ مبدأ حفظ شد.",
                            "changed": "نسخهٔ مبدأ تغییر کرده و حفظ شد.", "lost": "پاک‌سازی مبدأ را بررسی کنید."}.get(item.get("detail"), item.get("detail", ""))
                    rows.append(_operation_row(rid, names[rid], state, note))
                return rows, j["transfer_done"], (), {"transferStarted": True, "attention": False, "source": source, "target": name}
            cancelled = j.get("selection_cancelled")
            awaiting = bool(source and j["done"] and j["ok"] and not cancelled and
                            any(not r["blocked"] for r in j["transfer"]["sourceTunnels"]))
            rows = [_operation_row(s["key"], s["label"], {"err": "fail", "warn": "ok"}.get(s["state"], s["state"]),
                                   s["detail"]) for s in j["steps"]]
            if j["done"] and not j["ok"]:
                rows = [dict(r, state="skip") if r["state"] == "wait" else r for r in rows]
            if cancelled:
                rows.append(_operation_row("selection", "انتخاب تونل‌ها", "skip", "انتقال پیش از انتخاب تونل‌ها متوقف شد."))
            return rows, j["done"] and not awaiting, ("stop",) if awaiting else (), dict(
                attention=awaiting, source=source, target=name, node_id=j.get("node_id"))
    return read


def _batch_operation(b):
    def read():
        with _install_lock:
            rows = []
            for i, r in enumerate(b["rows"]):
                v = _batch_row(r)
                state = {"stop": "skip", "err": "fail", "warn": "ok"}.get(v["state"], v["state"])
                row = _operation_row(i, r["name"], state, v["detail"] or v["step"], int(100 * v["at"] / v["of"]))
                if v.get("node_id"):
                    row["node_id"] = v["node_id"]
                rows.append(row)
            return rows, _batch_done(b), () if b["stopped"] else ("stop",), {}
    return read


def _push_operation(jid):
    def read():
        v = api_push_status({"job": jid})
        rows = []
        for rid in v["order"]:
            r = v["nodes"][rid]
            rows.append(_operation_row(rid, r["name"], {"err": "fail", "same": "ok"}.get(r["state"], r["state"]),
                                       r["detail"], r["pct"]))
        controls = () if v["cancel"] else ("stop", "resume" if v["paused"] else "pause")
        return rows, v["done"], controls, {"paused": v["paused"]}
    return read


def _stage_operation(job):
    def read():
        v = _stage_job_view(job)
        state = "skip" if v.get("code") == "cancelled" else "fail" if v.get("error") else "ok" if v["done"] else "run" if v["started"] else "wait"
        return [_operation_row("panel", v["version"], state, v.get("error"), v["pct"])], v["done"], ("stop",), {}
    return read


def _act_operation(h):
    def read():
        with _act_lock:
            state = "wait" if h["waiting"] else {"done": "ok", "cancel": "skip"}.get(h["state"], h["state"])
            row = _operation_row(h["key"], h.get("name") or h["target"], state,
                                 h.get("error") or h.get("step") or h.get("note"), h["pct"])
            row["link_id"] = h.get("link", h["key"].partition(":")[2])
            return [row], state in _OPERATION_FINISHED, ("stop",) if h["can"] and not h["cancel"] else (), {}
    return read


def _route_operation(rid, revision):
    def read():
        _, routes, _, views = _direction_index()
        route = routes.get(rid)
        if not route or route["revision"] != revision:
            return [_operation_row(rid, "مسیر", "skip", "نسخهٔ جدیدتری از مسیر ثبت شد.")], True, (), {}
        plans, error = views[rid]
        if error:
            return [_operation_row(rid, route["name"], "fail", error)], True, (), {}
        rows = []
        for nid, plan in plans.items():
            r = _direction_step(rid, nid, plan, route.get("paused"))
            state = {"pending": "wait", "offline": "wait", "sending": "run", "applied": "ok"}.get(r["state"], "fail")
            rows.append(_operation_row(nid, (get_node(nid) or {}).get("name", nid), state,
                                       r["detail"] or ("نود در دسترس نیست" if r["state"] == "offline" else "")))
        return rows, bool(rows) and all(r["state"] in _OPERATION_FINISHED for r in rows), (), {"target": route["name"]}
    return read


_operation_watchers = {}
_operation_watch_lock = threading.RLock()


def _operation_sample(jid):
    with _operation_watch_lock:
        watch = _operation_watchers.get(jid)
        if not watch:
            return
        scope, action, handle, read = watch
        snapshot = read()
        if snapshot is None:
            snapshot = ([_operation_row(handle, "عملیات", "unknown", "گزارش نهایی در دسترس نیست.")], True, (), {})
        rows, done, controls, extra = snapshot
        _operations.observe(jid, scope, action, rows, done, controls, handle=handle, **extra)
        if done:
            _operation_watchers.pop(jid, None)


def _operation_watch(jid, scope, action, handle, read):
    if not _operations.ready:
        return
    with _operation_watch_lock:
        _operation_watchers[jid] = (scope, action, handle, read)
    try:
        _operation_sample(jid)
    except Exception:
        log_internal("operations snapshot")


def _operation_monitor():
    while True:
        with _operation_watch_lock:
            ids = list(_operation_watchers)
        for jid in ids:
            try:
                _operation_sample(jid)
            except Exception:
                log_internal("operations monitor")
        time.sleep(1)


UI_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".woff2": "font/woff2",
    ".svg": "image/svg+xml",
}
PUBLIC_ASSET = re.compile(r"/assets/(?:fonts/[A-Za-z0-9_-]+\.woff2|fleet-mark\.svg)")


def ui_asset(rel):
    root = os.path.realpath(UI_DIR)
    full = os.path.realpath(os.path.join(root, rel))
    if full != root and not full.startswith(root + os.sep):
        return None, ""
    if not os.path.isfile(full):
        return None, ""
    with open(full, "rb") as fh:
        return fh.read(), UI_TYPES.get(os.path.splitext(full)[1], "application/octet-stream")


def api_ui_config(d):
    return {
        "tuning_defaults": _TUNING_DEFAULTS,
        "tuning_steps": _TUNING_STEPS,
        "tuning_ranges": {**_TUNING_RANGES, **_TUNING_LIST_RANGES},
        "probe_samples": _PROBE_SAMPLES,
        "ev_types": [list(x) for x in EV_TYPES],
        "ev_groups": [list(x) for x in EV_GROUPS],
        "settings_defaults": dict(_SETTINGS_RESET),
        "limits": {"fake_ttl": [1, DESYNC_INJECT_TTL_MAX], "fake_count": [1, FAKE_COUNT_MAX], "split_pos": [0, SPLIT_POS_MAX],
                   "split_ttl": [0, SPLIT_TTL_MAX], "port": [1, 65535], "port_tries": [1, PORT_TRIES_MAX],
                   "band_min_lo": RAW_BAND_MIN_LO, "band_min_span": RAW_BAND_MIN_SPAN,
                   "install_parallel": _INSTALL_PARALLEL, "raw_sport_rotate": [1, RAW_SPROT_MAX],
                   "raw_dports": [1, RAW_DPORTS_MAX], "cdn_make": [1, CDN_MAKE_MAX]},
        "defaults": {"raw_port": RAW_PORT_DEFAULT, "raw_sport": RAW_SPORT_DEFAULT, "band": list(RAW_BAND_DEFAULT),
                     "port_tries": PORT_TRIES_DEFAULT},
        "settings_ranges": {k: list(v) for k, v in SETTINGS_RANGES.items()},
        "uptime_windows": list(UPTIME_WINDOWS),
        "uptime_levels": [UPTIME_OK, UPTIME_BAD],
        "uptime_cells": UPTIME_CELLS,
        "bw_ranges": list(BW_RANGES),
        "workers_max": CORE_MAX_WORKERS,
        "usage_crit_pct": UP_CRIT,
        "subnet_bases": [[b, *SUBNET_BASES[b], subnet_cap(b)]
                         for b in sorted(SUBNET_BASES, key=lambda k: k != SUBNET_BASE_DEFAULT)],
        "api": [[cmd, "POST" if cmd in MUTATIONS else "GET", cmd not in TOKEN_DENY] for cmd in API],
        "enums": {
            "ciphers": list(CORE_CIPHERS),
            "tr_direct": list(DIRECT_TRANSPORTS), "tr_rung": list(PORT_RUNG_TRANSPORTS),
            "raw_ported": list(PORTED_RAW_PROFILES), "raw_sum": list(RAW_SUM_PROFILES),
            "raw_facade": dict(RAW_FACADE_PORT),
            "ctb_default": list(CTB_DEFAULT_PROFILES),
            "http_shape": {k: {"lo": lo, "hi": hi, "d": dflt} for k, (lo, hi, dflt) in HTTP_SHAPE.items()},
            "http_flow_modes": HTTP_FLOW_MODES,
            "raw_protos": {k: v for k, v in CORE_RAW_PROFILE_PROTOS.items() if k != "bare"},
            "edge_ports": {"tls": list(_EDGE_TLS_PORTS), "plain": list(_EDGE_PLAIN_PORTS)},
        },
    }


API = {
    "directional": api_directional, "directional-set": api_directional_set, "directional-check": lambda d: _direction_test(d, False),
    "directional-speed": lambda d: _direction_test(d, True), "directional-action": api_directional_action,
    "transfer-prepare": api_transfer_prepare, "transfer-run": api_transfer_run,
    "nodes": api_nodes, "node-names": api_node_names, "summary": api_summary, "next-port": api_next_port,
    "settings": api_settings, "settings-set": api_settings_set, "readiness": api_readiness,
    "ui-config": api_ui_config, "api-token-new": api_token_new,
    "node-add": api_node_add, "node-edit": api_node_edit, "node-del": api_node_del, "node-toggle": api_node_toggle,
    "node-install": api_node_install, "install-status": api_node_install_status, "node-install-cmd": api_node_install_cmd,
    "node-install-batch": api_node_install_batch, "install-batch": api_install_batch,
    "install-batch-stop": api_install_batch_stop, "install-batch-retry": api_install_batch_retry,
    "install-forget-key": api_install_forget_key,
    "node-test": api_node_test, "node-stats": api_node_stats, "node-kernel-tune": api_node_kernel_tune,
    "node-adopt-ip": api_node_adopt_ip, "node-ips": api_node_ips, "link-rebuild-info": api_link_rebuild_info,
    "traffic": api_node_traffic, "traffic-history": api_traffic_history, "fleet": api_fleet,
    "create-tunnel": api_create_tunnel, "edit-link": api_edit_link, "check-link": api_check_link,
    "link-speed": api_link_speed,
    "proxies": api_proxies, "proxy-add": api_proxy_add, "proxy-edit": api_proxy_edit,
    "proxy-del": api_proxy_del, "proxy-test": api_proxy_test,
    "rebuild-link": api_rebuild_link, "restart-link": api_restart_link, "delete-link": api_delete_link, "link-toggle": api_link_toggle,
    "stray-del": api_stray_del,
    "edge-status": api_edge_status,
    "pool-retest-now": api_pool_retest_now, "pool-select": api_pool_select,
    "peer-status": api_peer_status, "peer-retest-now": api_peer_retest_now, "peer-select": api_peer_select,
    "link-view": api_link_view, "traffic-reset": api_traffic_reset,
    "events": api_events, "events-clear": api_events_clear,
    "operations": _operations.read, "operation-start": api_operation_start, "operation-control": _operations.control,
    "operations-clear": _operations.clear_history,
    "acts": api_acts, "act-cancel": api_act_cancel,
    "portfw": api_portfw, "portfw-list": api_portfw_list, "portfw-edit": api_portfw_edit,
    "portfw-next": api_portfw_next, "portfw-del": api_portfw_del, "portfw-toggle": api_portfw_toggle,
    "agent-upload": api_agent_upload, "agent-info": api_agent_info,
    "update-agent": api_update_agent, "update-core": api_update_core,
    "agent-fetch-git": api_agent_fetch_git,
    "core-versions": api_core_versions, "core-check": api_core_check,
    "core-upload": api_core_upload, "core-delete-blob": api_core_delete_blob, "core-stage": api_core_stage, "core-stage-status": api_core_stage_status,
    "core-stage-cancel": api_core_stage_cancel, "push-status": api_push_status, "push-cancel": api_push_cancel, "push-pause": api_push_pause,
    "reorder": api_reorder, "link-tag": api_link_tag,
    "backup": api_backup, "backup-restore": api_backup_restore, "sign-key-rotate": api_sign_key_rotate,
    "cdn": api_cdn, "cdn-key": api_cdn_key, "cdn-set": api_cdn_set, "cdn-test": api_cdn_test, "cdn-zones": api_cdn_zones,
    "cdn-check": api_cdn_check, "cdn-notes": api_cdn_notes, "cdn-ports": api_cdn_ports, "cdn-make": api_cdn_make, "cdn-drop": api_cdn_drop, "cdn-sync": api_cdn_sync,
    "cdn-edge": api_cdn_edge,
}
MUTATIONS = {"operation-start", "operation-control", "operations-clear", "directional-action", "directional-speed", "directional-check", "directional-set", "transfer-prepare", "transfer-run", "proxy-add", "proxy-edit", "proxy-del", "proxy-test", "push-cancel", "push-pause", "node-add", "node-install", "node-install-batch", "install-batch-stop", "install-batch-retry", "install-forget-key", "node-edit", "node-del", "node-toggle", "node-kernel-tune", "node-adopt-ip", "create-tunnel", "edit-link", "rebuild-link", "restart-link",
             "link-speed", "check-link", "node-test", "node-ips", "link-rebuild-info",
             "delete-link", "link-toggle", "stray-del", "edge-status", "pool-retest-now", "pool-select",
             "peer-status", "peer-retest-now", "peer-select",
             "link-view", "traffic-reset", "events-clear", "portfw", "portfw-edit", "portfw-next", "portfw-del", "portfw-toggle",
             "agent-upload", "agent-fetch-git", "settings-set", "core-check", "core-upload", "core-stage",
             "core-delete-blob", "core-stage-cancel",
             "update-agent", "update-core",
             "reorder", "link-tag",
             "act-cancel", "api-token-new", "backup", "backup-restore", "sign-key-rotate",
             "cdn-key", "cdn-set", "cdn-test", "cdn-check", "cdn-notes", "cdn-ports", "cdn-make", "cdn-drop", "cdn-sync", "cdn-edge"}
TOKEN_DENY = {"operations", "operation-start", "operation-control", "operations-clear", "transfer-prepare", "transfer-run", "settings-set", "api-token-new", "backup", "backup-restore", "sign-key-rotate",
              "cdn", "cdn-key", "cdn-set", "cdn-test", "cdn-zones", "cdn-check", "cdn-notes", "cdn-ports", "cdn-make", "cdn-drop", "cdn-sync", "cdn-edge"}
API_MSG = {
    "unauthorized": ("وارد نشده‌اید", 401, "unauthorized"),
    "locked": ("تلاشِ زیاد — چند دقیقه صبر کن", 429, "too many failed attempts from this address; try again in a few minutes"),
    "api_disabled": ("API در دسترس نیست", 403, "API is not available"),
    "bad_token": ("توکنِ API نامعتبر است", 401, "invalid API token"),
    "token_denied": ("این درخواست با توکنِ API مجاز نیست", 403, "this endpoint is not available with an API token"),
    "token_cdn": ("راه‌اندازیِ CDN با توکنِ API مجاز نیست — از خودِ پنل بزن", 403,
                  "setting up a CDN is not available with an API token; use the panel"),
    "unknown_route": ("مسیرِ ناشناخته", 404, "unknown API route"),
    "post_only": ("این درخواست باید POST باشد", 405, "this endpoint requires POST"),
    "bad_request": ("درخواستِ نامعتبر", 403, "invalid request"),
    "internal": ("خطای داخلی", 500, "internal error"),
    "too_large": ("درخواست بیش از حد بزرگ است — فایلِ هسته حداکثر %d و فایلِ بکاپ حداکثر %d مگابایت است"
                  % (CORE_UPLOAD_MB, BACKUP_MAX_MB), 413,
                  "request body too large; a core binary is at most %d MB, a backup %d MB"
                  % (CORE_UPLOAD_MB, BACKUP_MAX_MB)),
}
API_REFUSED = {
    "api_disabled": ("درخواستِ API «{0}» رد شد — دسترسیِ بیرونی به API خاموش است.",
                     "API request '{0}' refused — outside access to the API is off."),
    "bad_token": ("درخواستِ API «{0}» رد شد — توکن نامعتبر است.", "API request '{0}' refused — invalid token."),
    "token_denied": ("درخواستِ API «{0}» رد شد — این مسیر با توکن مجاز نیست.",
                     "API request '{0}' refused — this route is not allowed with a token."),
    "token_cdn": ("درخواستِ API «{0}» رد شد — راه‌اندازیِ CDN با توکن مجاز نیست.",
                  "API request '{0}' refused — setting up a CDN is not allowed with a token."),
    "unknown_route": ("درخواستِ API «{0}» رد شد — مسیرِ ناشناخته.", "API request '{0}' refused — unknown route."),
    "post_only": ("درخواستِ API «{0}» رد شد — باید POST باشد.", "API request '{0}' refused — it must be POST."),
    "too_large": ("درخواستِ API «{0}» رد شد — بدنهٔ درخواست بیش از حد بزرگ بود.",
                  "API request '{0}' refused — the request body was too large."),
}


class ClientGone(BaseException):
    pass


CLIENT_GONE = (ConnectionError, TimeoutError)


class ClientWriter:
    def __init__(self, raw):
        self.raw = raw

    def write(self, b):
        try:
            return self.raw.write(b)
        except CLIENT_GONE as e:
            raise ClientGone() from e

    def __getattr__(self, name):
        return getattr(self.raw, name)


class HeaderDeadline:
    def __init__(self, raw, sock, idle):
        self.raw, self.sock, self.idle, self.until = raw, sock, idle, None

    def arm(self, budget):
        self.until = time.monotonic() + budget

    def disarm(self):
        self.until = None
        try:
            self.sock.settimeout(self.idle)
        except OSError:
            pass

    def _tick(self):
        if self.until is None:
            return
        left = self.until - time.monotonic()
        if left <= 0:
            raise TimeoutError("header deadline")
        try:
            self.sock.settimeout(left)
        except OSError:
            pass

    def readline(self, *a):
        self._tick()
        try:
            return self.raw.readline(*a)
        except CLIENT_GONE as e:
            raise ClientGone() from e

    def read(self, *a):
        self._tick()
        try:
            return self.raw.read(*a)
        except CLIENT_GONE as e:
            raise ClientGone() from e

    def __getattr__(self, name):
        return getattr(self.raw, name)


class Handler(BaseHTTPRequestHandler):
    server_version = "tnl-central"
    timeout = 60
    header_budget = 15

    def log_message(self, *a):
        pass

    def setup(self):
        BaseHTTPRequestHandler.setup(self)
        self.rfile = HeaderDeadline(self.rfile, self.connection, self.timeout)
        self.wfile = ClientWriter(self.wfile)

    def handle_one_request(self):
        self.rfile.arm(self.header_budget)
        try:
            BaseHTTPRequestHandler.handle_one_request(self)
        except ClientGone:
            self.close_connection = True
        finally:
            self.rfile.disarm()

    def parse_request(self):
        got = BaseHTTPRequestHandler.parse_request(self)
        self.rfile.disarm()
        return got

    def _conf(self):
        return self.server.conf

    def _user(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return check_token(self._conf(), c["tnl_session"].value) if "tnl_session" in c else None

    SEND_CHUNK = 64 * 1024
    BIG_SEND_TIMEOUT = 120

    GZIP_MIN = 4096

    def _send(self, code, body, ctype="application/json", extra=None, big=False, cache="no-store", on_chunk=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode() if isinstance(body, str) else body
        raw = len(data)
        enc = ""
        if not big and len(data) >= self.GZIP_MIN and "gzip" in self.headers.get("Accept-Encoding", ""):
            data, enc = gzip.compress(data, 6), "gzip"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if enc:
            self.send_header("Content-Encoding", enc)
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Raw-Length", str(raw))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'self' 'unsafe-inline'; "
                         "font-src 'self'; img-src 'self' data:; "
                         "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Cache-Control", cache)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if not big:
            self.wfile.write(data)
            return
        sock = getattr(self, "connection", None)
        prev = sock.gettimeout() if sock else None
        if sock:
            sock.settimeout(self.BIG_SEND_TIMEOUT)
        try:
            mv = memoryview(data)
            for i in range(0, len(mv), self.SEND_CHUNK):
                self.wfile.write(mv[i:i + self.SEND_CHUNK])
                if on_chunk:
                    on_chunk(min(len(mv), i + self.SEND_CHUNK))
        finally:
            if sock:
                sock.settimeout(prev)

    BODY_CAP = 1048576
    DRAIN_MAX = 64 * 1048576

    def _content_length(self):
        try:
            return max(int(self.headers.get("Content-Length", "0")), 0)
        except ValueError:
            return 0

    def _drain(self, n):
        left = min(n, self.DRAIN_MAX)
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                break
            left -= len(chunk)

    def _body(self, cap=BODY_CAP):
        n = min(self._content_length(), cap)
        raw = self.rfile.read(n) if n > 0 else b""
        try:
            obj = json.loads(raw.decode()) if raw else {}
        except Exception:
            return {}
        return obj if isinstance(obj, dict) else {}

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            page, ctype = ui_asset("index.html" if self._user() else "login.html")
            if page is None:
                self._send(500, {"error": "رابط کاربری نصب نشده — پوشهٔ ui کنارِ دادهٔ پنل نیست"})
                return
            self._send(200, page, ctype)
        elif path.startswith("/assets/"):
            shared_asset = path in ("/assets/orbital-sky.css", "/assets/orbital-sky.js", "/assets/viewport.js")
            if not shared_asset and not PUBLIC_ASSET.fullmatch(path) and not self._user():
                self._send(404, {"error": "پیدا نشد"})
                return
            blob, ctype = ui_asset(path[1:])
            if blob is None:
                self._send(404, {"error": "پیدا نشد"})
                return
            cache = "no-cache" if shared_asset else "public, max-age=31536000, immutable"
            self._send(200, blob, ctype, cache=cache)
        elif path == "/api/dl":
            self._dl()
        elif path.startswith("/api/"):
            self._api(path[5:], "GET")
        else:
            self._send(404, {"error": "پیدا نشد"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/login":
            self._login()
        elif path == "/api/checkin":
            self._checkin()
        elif path == "/api/logout":
            self._body()
            conf = self._conf()
            if self._user():
                bump_sess_epoch(conf)
                self._auth_log("ok", "auth-out", tx("خروج از پنل انجام شد و همهٔ نشست‌های باز باطل شدند.",
                                                    "logged out of the panel; every open session was ended."))
            secure = "; Secure" if conf.get("tls") else ""
            self._send(200, {"ok": True}, extra={"Set-Cookie": "tnl_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + secure})
        elif path.startswith("/api/"):
            self._api(path[5:], "POST")
        else:
            self._send(404, {"error": "پیدا نشد"})

    def _client_ip(self):
        peer = self.client_address[0]
        conf = self._conf()
        if not conf.get("tls"):
            return peer
        trusted = conf.get("trusted_proxies")
        if isinstance(trusted, list) and trusted:
            if peer not in trusted:
                return peer
            hops = set(trusted)
        else:
            try:
                if not ipaddress.ip_address(peer).is_loopback:
                    return peer
            except ValueError:
                return peer
            hops = set()
        chain = [h.strip() for h in (self.headers.get("X-Forwarded-For", "") or "").split(",") if h.strip()]
        while chain and chain[-1] in hops:
            chain.pop()
        return chain[-1] if chain and is_ip(chain[-1]) else peer

    def _auth_log(self, level, etype, title, extra=None):
        ua = ua_clean(self.headers.get("User-Agent", "") or "")
        rows = [tx("از: {0}", "from: {0}", self._client_ip())] + list(extra or [])
        b = ua_browser(ua)
        if b:
            rows.append(tx("مرورگر: {0}", "browser: {0}", b))
        sysname = ua_system(ua)
        if sysname:
            rows.append(tx("دستگاه: {0}", "device: {0}", sysname))
        if ua:
            rows.append(tx("نشانه: {0}", "user agent: {0}", ua[:UA_MAX]))
        log_event(level, etype, title, tx_join("\n", rows))

    def _login(self):
        d = self._body()
        ip = self._client_ip()
        if rate_limited(ip):
            if note_blocked(ip):
                self._auth_log("bad", "auth-lock", tx("تلاش برای ورود در حالی که این نشانی قفل است همچنان ادامه دارد.",
                                                      "login attempts go on while this address is locked."))
            self._send(429, {"error": "تلاشِ زیاد — چند دقیقه صبر کن"})
            return
        if not _login_gate.acquire(blocking=False):
            self._send(429, {"error": "تلاشِ زیاد — چند لحظه صبر کن"})
            return
        try:
            conf = self._conf()
            time.sleep(0.3)
            user_ok = secret_eq(d.get("user", ""), conf.get("user") or "")
            pass_ok = verify_password(conf, str(d.get("pass", "")))
        finally:
            _login_gate.release()
        if user_ok and pass_ok:
            secure = "; Secure" if conf.get("tls") else ""
            cookie = f"tnl_session={make_token(conf, conf['user'])}; Path=/; Max-Age={SESSION_TTL}; HttpOnly; SameSite=Strict{secure}"
            self._auth_log("ok", "auth-in", tx("ورود موفق به پنل انجام شد.", "logged in to the panel."))
            self._send(200, {"ok": True}, extra={"Set-Cookie": cookie})
        else:
            note_fail(ip)
            tries = fail_count(ip)
            who = tx("نام کاربری: {0}", "username: {0}", tx("درست", "right") if user_ok else tx("ناشناخته", "unknown"))
            if tries >= FAIL_LIMIT:
                self._auth_log("bad", "auth-lock", tx("پس از {0} تلاشِ ناموفق در {1} دقیقه، ورود از این نشانی قفل شد.",
                                                      "after {0} failed tries in {1} minutes, logins from this address are locked.",
                                                      tries, FAIL_WINDOW // 60), [who])
            else:
                self._auth_log("warn", "auth-fail", tx("یک تلاشِ ناموفق برای ورود ثبت شد؛ تلاشِ {0} از {1} مجاز.",
                                                       "a failed login was recorded; try {0} of {1} allowed.",
                                                       tries, FAIL_LIMIT), [who])
            self._send(401, {"error": "نام کاربری یا رمز اشتباه است"})

    def _dl(self):
        ip = self._client_ip()
        if rate_limited(ip):
            self._send(429, {"error": "تلاشِ زیاد — چند دقیقه صبر کن"})
            return
        q = {k: v[0] for k, v in
             urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "").items()}
        node = _dl_ticket_node(q)
        if not node:
            note_fail(ip)
            self._send(401, {"error": "نشستِ شما منقضی شده — دوباره وارد شو"})
            return
        try:
            raw = _dl_artifact(q.get("k", ""), q.get("arch", ""))
        except Exception:
            raw = None
        if not raw:
            self._send(404, {"error": "چیزی روی پنل آماده نیست"})
            return
        start = _range_start(self.headers.get("Range", ""), len(raw))
        if start is None:
            self._send(416, {"error": "بازهٔ درخواستی نامعتبر است"}, extra={"Content-Range": "bytes */%d" % len(raw)})
            return
        with _dl_watch_lock:
            watch = _dl_watch.get(node["id"])
        tick = (lambda sent, _w=watch, _s=start, _t=len(raw): _w(_s + sent, _t)) if watch else None
        if start:
            self._send(206, raw[start:], "application/octet-stream", big=True, on_chunk=tick,
                       extra={"Accept-Ranges": "bytes",
                              "Content-Range": "bytes %d-%d/%d" % (start, len(raw) - 1, len(raw))})
            return
        self._send(200, raw, "application/octet-stream", big=True, on_chunk=tick,
                   extra={"Accept-Ranges": "bytes"})

    def _checkin(self):
        ip = self._client_ip()
        if rate_limited(ip):
            self._send(429, {"error": "تلاشِ زیاد — چند دقیقه صبر کن"})
            return
        try:
            res = api_checkin_impl(ip, self._body())
        except ValueError as e:
            self._send(400, {"error": str(e)})
            return
        except RegistryError as e:
            log_warn("checkin", str(e))
            self._send(500, {"error": str(e)})
            return
        except Exception:
            log_internal("checkin")
            self._send(500, {"error": "خطای داخلی"})
            return
        if res.get("unauthorized"):
            note_fail(ip)
            self._send(401, res)
            return
        self._send(200 if res.get("ok") else 409, res)

    def _fail(self, code, en, drain=False):
        fa, status, msg = API_MSG[code]
        if drain and self.command == "POST":
            self._drain(self._content_length())
        self._send(status, {"code": status, "error": code, "message": msg} if en else {"error": fa})

    def _bearer_check(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return "unauthorized"
        ip = self._client_ip()
        if rate_limited(ip):
            if note_blocked(ip):
                self._auth_log("bad", "api-lock", tx("درخواست با توکنِ API از نشانیِ قفل‌شده همچنان ادامه دارد.",
                                                     "API token requests go on from a locked address."))
            return "locked"
        s = get_settings()
        if not s.get("api_external"):
            note_fail(ip)
            return "api_disabled"
        stored = str(s.get("api_token_hash") or "")
        if stored and secret_eq(api_token_hash(auth[7:].strip()), stored):
            return None
        note_fail(ip)
        return "bad_token"

    def _api_log(self, level, kind, title, cmd, method, status):
        self._auth_log(level, kind, title, [tx("مسیر: {0} /api/{1}", "route: {0} /api/{1}", method, cmd),
                                            tx("نتیجه: {0}", "result: {0}", status)])

    def _api_failed(self, cmd, method, why, status):
        self._api_log("warn", "api-error", tx("درخواستِ API «{0}» با خطا برگشت: {1}",
                                              "API request '{0}' returned an error: {1}", cmd, why), cmd, method, status)

    def _refuse(self, code, cmd, method, en, drain=False):
        self._fail(code, en, drain)
        if en and code in API_REFUSED:
            self._api_log("warn", "api-refused", tx(*API_REFUSED[code], cmd), cmd, method, API_MSG[code][1])

    def _api(self, cmd, method):
        en = (self.headers.get("Authorization", "").startswith("Bearer ")
              or "tnl_session" not in self.headers.get("Cookie", ""))
        via_token = False
        if not self._user():
            why = self._bearer_check()
            if why:
                self._refuse(why, cmd, method, en)
                return
            via_token = True
        if cmd not in API:
            self._refuse("unknown_route", cmd, method, en, drain=True)
            return
        if via_token and cmd in TOKEN_DENY:
            self._refuse("token_denied", cmd, method, en, drain=True)
            return
        if cmd in MUTATIONS:
            if method != "POST":
                self._refuse("post_only", cmd, method, en)
                return
            if not via_token and self.headers.get("X-Requested-With") != "tnl-central":
                self._refuse("bad_request", cmd, method, en, drain=True)
                return
        cap = {"core-upload": CORE_UPLOAD_MAX, "backup-restore": BACKUP_MAX}.get(cmd, 0) * 4 // 3 + self.BODY_CAP
        if method == "POST" and self._content_length() > cap:
            self._refuse("too_large", cmd, method, en, drain=True)
            return
        d = self._body(cap=cap) if method == "POST" else query_dict(self.path)
        if via_token and (d.get("cdn") or d.get("edges") or _token_pool_cdn(cmd, d)):
            self._refuse("token_cdn", cmd, method, en)
            return
        try:
            res = API[cmd](d)
            status, body = _en_reply(res) if via_token else (200, res)
            self._send(status, body)
            if status != 200:
                self._api_failed(cmd, method, res["error"], status)
        except ValueError as e:
            status = 404 if _code(e) == "operation_not_found" else 400
            self._send(status, _err_en(e, status) if via_token else {"error": str(e)})
            if via_token:
                self._api_failed(cmd, method, _why(e), status)
        except RegistryError as e:
            log_warn("api %s" % cmd, str(e))
            self._send(500, _err_en(e, 500) if via_token else {"error": str(e)})
            if via_token:
                self._api_log("bad", "api-error", tx("درخواستِ API «{0}» به خطایِ دادهٔ پنل خورد.",
                                                     "API request '{0}' hit a panel data error.", cmd), cmd, method, 500)
        except Exception:
            log_internal("api %s" % cmd)
            self._fail("internal", en)
            if via_token:
                self._api_log("bad", "api-error", tx("درخواستِ API «{0}» به خطای داخلی خورد.",
                                                     "API request '{0}' hit an internal error.", cmd), cmd, method, 500)


SERVICE = "tnl-central.service"


def svc(*a):
    subprocess.run(["systemctl", *a, SERVICE])


def service_active():
    return subprocess.run(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0


SETTLE_SECS = 6


def _unit_state():
    out = subprocess.run(["systemctl", "show", "-p", "ActiveState", "-p", "SubState", "-p", "ExecMainStatus", SERVICE],
                         capture_output=True, text=True, timeout=10).stdout
    return dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)


def service_restart():
    svc("stop")
    svc("reset-failed")
    svc("start")
    end = time.monotonic() + SETTLE_SECS
    while True:
        st = _unit_state()
        if st.get("ActiveState") == "failed" or st.get("SubState", "").startswith("auto-restart"):
            return "port" if st.get("ExecMainStatus") == str(errno.EADDRINUSE) else "down"
        if time.monotonic() >= end:
            return "" if st.get("ActiveState") == "active" else "down"
        time.sleep(0.25)


def _restart_problem(why, port):
    if why == "port":
        return "port %s is used by another program on this server - pick another one with menu 4 (Change the port)" % port
    return "%s did not come up - journalctl -u %s" % (SERVICE, SERVICE)


DEP_PACKAGES = ("openssl", "ca-certificates", "iproute2", "openssh-client", "sshpass", "bind9-dnsutils", "redis-server",
                "python3-redis")
DEP_BINARIES = ("openssl", "ssh", "sshpass", "dig", "ip", "systemctl", "redis-server")


def missing_binaries():
    miss = [b for b in DEP_BINARIES if not shutil.which(b)]
    if importlib.util.find_spec("redis") is None:
        miss.append("python3-redis")
    return miss


def _port_or(value, fallback):
    try:
        p = int(str(value).strip())
    except Exception:
        return fallback
    return p if 1 <= p <= 65535 else fallback


def install_deps():
    if not missing_binaries():
        print("[✔] dependencies already present.")
        return
    print("[*] installing dependencies: " + " ".join(DEP_PACKAGES))
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    try:
        subprocess.run(["apt-get", "update", "-qq"], env=env, timeout=300)
        subprocess.run(["apt-get", "install", "-yqq", *DEP_PACKAGES], env=env, timeout=900)
    except Exception as e:
        print(f"[!] apt failed: {e}")
    importlib.invalidate_caches()
    still = missing_binaries()
    if still:
        print("[✘] still missing after install: " + " ".join(still))
        print("    install them by hand and run --install again.")
        sys.exit(1)
    print("[✔] dependencies ready.")


def central_ip():
    r = subprocess.run(["bash", "-c", "ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1"],
                       capture_output=True, text=True)
    return r.stdout.strip() or "central-ip"


def set_password(conf):
    conf["user"] = input(f"Username [{conf.get('user', 'admin')}]: ").strip() or conf.get("user", "admin")
    while True:
        p1, p2 = getpass.getpass("Password: "), getpass.getpass("Repeat: ")
        if p1 and p1 == p2:
            break
        print("  empty or mismatch, try again.")
    salt, h = hash_password(p1)
    stored = cli_conf(False)
    stored.update({"user": conf["user"], "salt": salt, "hash": h,
                   "secret": secrets.token_hex(32),
                   "port": conf.get("port", stored.get("port", 8080))})
    save_json(WEB_CONF, stored)
    conf.clear()
    conf.update(stored)


REDIS_CONF_TEXT = f"""port 0
unixsocket {REDIS_SOCK}
unixsocketperm 770
dir {REDIS_DIR}
appendonly yes
appendfsync always
appenddirname "appendonlydir"
aof-use-rdb-preamble yes
no-appendfsync-on-rewrite no
save ""
maxmemory-policy noeviction
databases 2
protected-mode yes
daemonize no
supervised systemd
loglevel notice
logfile ""
"""

REDIS_UNIT_TEXT = f"""[Unit]
Description=Redis store for tnl-central
After=network.target
StartLimitIntervalSec=0

[Service]
Type=notify
User=redis
Group=redis
ExecStart=/usr/bin/redis-server {REDIS_CONF}
RuntimeDirectory=tnl-redis
RuntimeDirectoryMode=0750
StateDirectory=tnl-redis
StateDirectoryMode=0750
UMask=0077
LimitNOFILE=65536
Restart=always
RestartSec=2
TimeoutStopSec=120

[Install]
WantedBy=multi-user.target
"""


def install_store():
    with open(REDIS_CONF, "w") as f:
        f.write(REDIS_CONF_TEXT)
    os.chmod(REDIS_CONF, 0o644)
    with open(REDIS_UNIT_FILE, "w") as f:
        f.write(REDIS_UNIT_TEXT)
    subprocess.run(["systemctl", "disable", "--now", "redis-server.service"], capture_output=True)
    subprocess.run(["systemctl", "daemon-reload"])
    subprocess.run(["systemctl", "enable", REDIS_SERVICE], capture_output=True)
    subprocess.run(["systemctl", "restart", REDIS_SERVICE])
    try:
        store_boot(wait=30)
    except RegistryError as e:
        print("%s %s" % (BAD, e))
        print("    journalctl -u %s" % REDIS_SERVICE)
        return False
    print("%s redis store ready at %s (appendfsync always)" % (OK, REDIS_SOCK))
    return True


def write_service():
    with open(SERVICE_FILE, "w") as f:
        f.write(f"""[Unit]
Description=tnl central panel
After=network-online.target {REDIS_SERVICE}
Wants=network-online.target {REDIS_SERVICE}

[Service]
Type=simple
ExecStart=/usr/bin/python3 {INSTALLED} --serve
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
""")
    subprocess.run(["systemctl", "daemon-reload"])


def _colour_ok():
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    try:
        return sys.stdout.isatty()
    except Exception:
        return False


_COLOUR = _colour_ok()


def paint(code, text):
    return "[" + code + "m" + str(text) + "[0m" if _COLOUR else str(text)


def bold(t):
    return paint("1", t)


def dim(t):
    return paint("2", t)


def red(t):
    return paint("31", t)


def green(t):
    return paint("32", t)


def gold(t):
    return paint("33", t)


def cyan(t):
    return paint("36", t)


OK = green("[v]")
BAD = red("[x]")
WARN = gold("[!]")

def ui_files():
    try:
        return len(os.listdir(os.path.join(UI_DIR, "assets")))
    except OSError:
        return 0


def install_ui():
    src = os.path.join(os.path.dirname(SELF_PATH), "ui")
    if os.path.realpath(src) == os.path.realpath(UI_DIR):
        return "same"
    if not os.path.isdir(os.path.join(src, "assets")):
        return "missing"
    staged, prev = UI_DIR + ".new", UI_DIR + ".old"
    shutil.rmtree(staged, ignore_errors=True)
    shutil.rmtree(prev, ignore_errors=True)
    shutil.copytree(src, staged)
    if os.path.isdir(UI_DIR):
        os.rename(UI_DIR, prev)
    os.replace(staged, UI_DIR)
    shutil.rmtree(prev, ignore_errors=True)
    return "copied"


def step(n, total, title):
    print()
    print("%s %s" % (cyan("[%d/%d]" % (n, total)), bold(title)))


def do_install():
    if not sys.stdin.isatty():
        print("%s install asks for a username and a password, so it needs a terminal." % BAD)
        return False
    total = 7

    step(1, total, "dependencies")
    install_deps()

    step(2, total, "redis store")
    if not install_store():
        return False

    step(3, total, "files")
    os.makedirs(CENTRAL_DIR, exist_ok=True)
    os.chmod(CENTRAL_DIR, 0o700)
    if os.path.realpath(SELF_PATH) != INSTALLED:
        shutil.copy2(SELF_PATH, INSTALLED)
        os.chmod(INSTALLED, 0o755)
        print("%s panel installed at %s" % (OK, INSTALLED))
    else:
        print("%s already running from %s" % (OK, INSTALLED))
    outcome = install_ui()
    if outcome == "copied":
        print("%s web ui installed - %d files" % (OK, ui_files()))
    elif outcome == "same" and ui_files():
        print("%s web ui already in place - %d files" % (OK, ui_files()))
    else:
        print("%s no ui folder next to %s" % (BAD, SELF_PATH))
        print("    unpack the release tarball and run it from inside that folder.")
        return False

    step(4, total, "port and login")
    conf = cli_conf()
    have = conf.get("port", 8080)
    conf["port"] = _port_or(input("Panel port [%s]: " % have), have)
    set_password(conf)

    step(5, total, "signing key")
    try:
        _signing_keys()
        print("%s rsa key ready" % OK)
    except Exception as e:
        print("%s openssl could not create the signing key (%s)" % (BAD, e))
        print("    without it every push to a node is refused, so the install stops here.")
        return False

    step(6, total, "service")
    write_service()
    svc("enable")
    why = service_restart()
    if why:
        print("%s %s" % (BAD, _restart_problem(why, conf["port"])))
        return False
    print("%s %s is active" % (OK, SERVICE))

    step(7, total, "core and agent")
    try:
        info = _stage_core("latest")
        print("%s core %s staged (%s)" % (OK, info["version"], ", ".join(info["arches"])))
    except Exception as e:
        print("%s could not pre-download the core (%s)" % (WARN, e))
        print("    stage it later from the panel: %s" % dim("تنظیمات / بکاپ و بروزرسانی / هسته / دریافت از گیت‌هاب"))
    try:
        meta = api_agent_fetch_git({})
        print("%s node agent %s staged" % (OK, meta["version"]))
    except Exception as e:
        print("%s could not pre-download the node agent (%s)" % (WARN, e))
        print("    stage it later from the panel: %s" % dim("تنظیمات / بکاپ و بروزرسانی / ایجنت / دریافت از گیت‌هاب"))

    print()
    print("%s tnl-central is installed and running." % green("[done]"))
    print("      open %s   user: %s" % (cyan("http://%s:%s/" % (central_ip(), conf["port"])), bold(conf.get("user"))))
    return True

def change_port():
    if not os.path.isfile(WEB_CONF):
        print("Not configured yet - run Install first.")
        return
    have = load_conf().get("port", 8080)
    p = input(f"New panel port [{have}]: ").strip()
    if not p:
        return
    port = _port_or(p, 0)
    if not port:
        print(f"[!] {p} is not a port between 1 and 65535 - nothing changed.")
        return
    conf = load_conf()
    conf["port"] = port
    save_json(WEB_CONF, conf)
    why = service_restart() if os.path.isfile(SERVICE_FILE) else ""
    if why == "port":
        conf["port"] = have
        save_json(WEB_CONF, conf)
        why = service_restart()
        print(f"[x] port {port} is used by another program - the panel stays on {have}")
        if why:
            print("[x] " + _restart_problem(why, have))
        return
    if why:
        print("[x] " + _restart_problem(why, port))
        return
    print(f"[✔] port set to {port} — open http://{central_ip()}:{port}/")


def change_password():
    if not os.path.isfile(WEB_CONF):
        print("Not configured yet - run Install first.")
        return
    conf = load_conf()
    set_password(conf)
    why = service_restart() if os.path.isfile(SERVICE_FILE) else ""
    if why:
        print("[!] password saved, but " + _restart_problem(why, conf.get("port", 8080)))
        return
    print("[✔] password updated.")


def uninstall():
    if input("Uninstall the central panel? [y/N]: ").strip().lower() != "y":
        return
    svc("stop")
    svc("disable")
    subprocess.run(["systemctl", "disable", "--now", REDIS_SERVICE], capture_output=True)
    for path in (SERVICE_FILE, REDIS_UNIT_FILE):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    subprocess.run(["systemctl", "daemon-reload"])
    print(f"[✔] services removed (nodes, links and settings kept in {REDIS_DIR}; install again to use them).")


def do_restart():
    if not os.path.isfile(SERVICE_FILE):
        print("Not installed yet - run Install first.")
        return
    print("[*] restarting the panel...")
    why = service_restart()
    print("[x] " + _restart_problem(why, cli_conf(loud=False).get("port", 8080)) if why else "[✔] restarted, panel active.")


MENU = [
    ("1", "Install / reinstall", "asks for the port and a password"),
    ("2", "Update the web UI", "copies the ui folder next to this script"),
    ("3", "Restart the service", "picks up a replaced tnl-central.py"),
    ("4", "Change the port", ""),
    ("5", "Change the password", ""),
    ("6", "Uninstall", "keeps nodes, links and settings"),
    ("0", "Exit", ""),
]


def cli_conf(loud=True):
    if not os.path.isfile(WEB_CONF):
        return {}
    try:
        return load_conf()
    except RegistryError as e:
        if loud:
            print("%s %s" % (WARN, e))
            print("    the panel settings below are replaced by what you type now.")
        return {}


def status():
    exists = os.path.isfile(SERVICE_FILE)
    conf = cli_conf(False)
    if service_active():
        state = green("active")
    elif exists:
        state = gold("stopped")
    else:
        state = red("not installed")
    files = ui_files()
    ui = green("%d files" % files) if files else red("missing - use 2")
    print()
    print("  %s  %s" % (dim("service"), state))
    print("  %s  %s" % (dim("panel  "), cyan("http://%s:%s/" % (central_ip(), conf.get("port", "-")))))
    print("  %s  %s" % (dim("user   "), conf.get("user", "-")))
    print("  %s  %s" % (dim("web ui "), ui))
    try:
        fleet = "%d nodes %s %d links" % (len(load_nodes()), dim("/"), len(load_links()))
    except RegistryError as e:
        fleet = red(str(e))
    print("  %s  %s" % (dim("fleet  "), fleet))


def refresh_ui():
    outcome = install_ui()
    if outcome == "copied":
        print("%s web ui refreshed - %d files in %s" % (OK, ui_files(), UI_DIR))
        return True
    if outcome == "same":
        print("%s this IS the installed copy, so there is nothing beside it to copy from." % WARN)
        print("    unpack the release tarball and run it from there:")
        print("    %s" % dim("cd /tmp/tnl && python3 tnl-central.py"))
        return False
    print("%s no ui folder next to %s" % (BAD, SELF_PATH))
    print("    unpack the release tarball and run this from inside it.")
    return False


def menu():
    if os.geteuid() != 0:
        print("Run as root (sudo).")
        sys.exit(1)
    os.makedirs(CENTRAL_DIR, exist_ok=True)
    while True:
        print()
        print(bold(cyan("=== tnl-central . control plane ===")))
        status()
        print()
        for key, title, note in MENU:
            line = "  %s %s" % (cyan(key + ")"), title)
            print(line + ("  " + dim(note) if note else ""))
        try:
            c = input("\n" + bold("choice: ")).strip()
        except (KeyboardInterrupt, EOFError):
            print()
            return
        try:
            if c == "1":
                do_install()
            elif c == "2":
                refresh_ui()
            elif c == "3":
                do_restart()
            elif c == "4":
                change_port()
            elif c == "5":
                change_password()
            elif c == "6":
                uninstall()
            elif c == "0":
                return
            else:
                print("%s pick one of %s" % (WARN, ", ".join(k for k, _, _ in MENU)))
        except KeyboardInterrupt:
            print()
            print("%s cancelled - nothing was changed." % WARN)
        except SystemExit:
            print("%s that step stopped early." % WARN)
        except Exception as e:
            print("%s %s" % (BAD, e))


_BUSY_BODY = json.dumps({"code": 503, "error": "busy", "message": "the panel is busy — try again in a moment"}).encode()
_BUSY_RESP = (b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
              b"Content-Length: " + str(len(_BUSY_BODY)).encode() +
              b"\r\nConnection: close\r\n\r\n" + _BUSY_BODY)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    _MAX_WORKERS = 256
    _sem = threading.BoundedSemaphore(_MAX_WORKERS)

    def _refuse(self, request):
        try:
            request.sendall(_BUSY_RESP)
            request.setblocking(False)
            for _ in range(4):
                if not request.recv(65536):
                    break
        except OSError:
            pass
        self.shutdown_request(request)

    def process_request(self, request, client_address):
        if not self._sem.acquire(blocking=False):
            self._refuse(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


def serve():
    if not os.path.isfile(WEB_CONF):
        print("Not configured. Run the setup menu:  sudo python3 tnl-central.py")
        sys.exit(1)
    global _CENTRAL_PORT, _CENTRAL_TLS
    try:
        conf = load_conf()
    except RegistryError as e:
        print("tnl-central did not start - %s" % e)
        print("fix or remove that file, then run the setup menu:  sudo python3 tnl-central.py")
        sys.exit(1)
    port = int(conf.get("port", 8080))
    httpd = BoundedThreadingHTTPServer(("0.0.0.0", port), Handler, bind_and_activate=False)
    try:
        httpd.server_bind()
    except OSError as e:
        print("tnl-central did not start - port %d: %s" % (port, e.strerror))
        sys.exit(e.errno or 1)
    try:
        store_boot(wait=60)
        _stats_boot()
        events_boot()
    except Exception as e:
        print("tnl-central did not start - %s" % _store_msg(e))
        sys.exit(1)
    _backup_unstage()
    _CENTRAL_PORT = port
    _CENTRAL_TLS = bool(conf.get("tls"))
    try:
        _signing_keys()
    except Exception as e:
        print(f"warning: could not init signing key (openssl missing?): {e}")
    _store_health()
    threading.Thread(target=_ev_writer_loop, daemon=True).start()
    _operations.boot()
    threading.Thread(target=_operation_monitor, daemon=True).start()
    threading.Thread(target=poller_loop, daemon=True).start()
    threading.Thread(target=traffic_persist_loop, daemon=True).start()
    threading.Thread(target=reconcile_loop, daemon=True).start()
    threading.Thread(target=events_loop, daemon=True).start()
    threading.Thread(target=ech_refresh_loop, daemon=True).start()
    threading.Thread(target=cdn_retry_loop, daemon=True).start()
    httpd.server_activate()
    httpd.conf = conf
    print(f"tnl-central on http://0.0.0.0:{port}/")
    signal.signal(signal.SIGTERM, _stop_on_term)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _flush_on_stop()


def _stop_on_term(signum, frame):
    raise KeyboardInterrupt


def _flush_on_stop():
    try:
        for _ in range(50):
            if not _ev_out or not _ev_drain():
                break
    except Exception:
        log_internal("events on stop")
    try:
        _persist_stats()
    except Exception:
        log_internal("persist on stop")


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg == "--serve":
        serve()
    elif arg == "--install":
        if os.geteuid() != 0:
            print("Run as root (sudo).")
            sys.exit(1)
        if not do_install():
            sys.exit(1)
    elif arg == "--install-ui":
        if os.geteuid() != 0:
            print("Run as root (sudo).")
            sys.exit(1)
        if not refresh_ui():
            sys.exit(1)
    elif arg == "--set-pass":
        if os.geteuid() != 0:
            print("Run as root (sudo).")
            sys.exit(1)
        change_password()
    else:
        menu()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        sys.exit(130)
