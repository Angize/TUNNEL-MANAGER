import contextlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from unittest.mock import patch

from test_directional import p


class MemoryJournal:
    def __init__(self):
        self.hashes = {}

    def scan_iter(self, match):
        return list(self.hashes)

    def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    def hexists(self, key, field):
        return field in self.hashes.get(key, {})

    def pipeline(self, transaction):
        pending = []
        class Pipe:
            def delete(_, *keys):
                pending.extend((key, None) for key in keys)

            def hset(_, key, mapping):
                pending.append((key, mapping))

            def hdel(_, key, *names):
                pending.append((key, names))

            def persist(_, key):
                pass

            def expireat(_, key, expiry):
                pass

            def execute(_):
                for key, fields in pending:
                    if fields is None:
                        self.hashes.pop(key, None)
                        continue
                    stored = self.hashes.setdefault(key, {})
                    if isinstance(fields, tuple):
                        for name in fields:
                            stored.pop(name, None)
                    else:
                        stored.update(fields)
        return Pipe()


class OperationHarness:
    def __init__(self, nodes=None):
        self.stack = contextlib.ExitStack()
        self.ops = p.Operations()
        self.nodes = nodes or [dict(id=str(n), name=f"node-{n}", host=f"192.0.2.{n}") for n in range(1, 100)]
        self.prefix = "ops-test:" + uuid.uuid4().hex + ":"
        self.store = MemoryJournal()
        if path := os.environ.get("TNL_OP_TEST_SOCKET"):
            import redis
            self.store = redis.Redis(unix_socket_path=path, decode_responses=True)
        for obj, attr, value in ((p, "_operations", self.ops), (p, "_redis", lambda: self.store),
                                 (p, "OPERATION_KEY", self.prefix), (p, "_operation_watchers", {}),
                                 (p, "_install_jobs", {}), (p, "_install_batches", {}),
                                 (p, "_acts", {}), (p, "_push_jobs", {}), (p, "_push_batch", set()),
                                 (p._NODES, "snap", p._Snap(self.nodes)), (p._M, "loaded", True)):
            self.stack.enter_context(patch.object(obj, attr, value))
        self.ops.boot()

    def post(self, action, ids, scope="nodes", **fields):
        body = dict(scope=scope, action=action, ids=list(ids), bulk=True, id=uuid.uuid4().hex)
        return p.api_operation_start(dict(body, **fields))["job"]["id"]

    def detail(self, jid):
        return self.ops.read({"id": jid})["job"]

    def until(self, condition, timeout=5):
        with self.ops.cv:
            if not self.ops.cv.wait_for(condition, timeout):
                raise AssertionError("timed out waiting for operation")

    def end(self, jid):
        self.until(lambda: self.detail(jid)["ended"])
        return self.detail(jid)

    def observed_end(self, jid):
        for _ in range(500):
            p._operation_sample(jid)
            detail = self.detail(jid)
            if detail["ended"]:
                return detail
            time.sleep(.01)
        raise AssertionError("background job did not finish")

    def close(self):
        with self.ops.cv:
            self.ops.closed = True
            self.ops.cv.notify_all()
        for worker in self.ops.workers:
            worker.join(5)
            if worker.is_alive():
                raise AssertionError("worker failed to finish")
        if not isinstance(self.store, MemoryJournal):
            keys = list(self.store.scan_iter(match=self.prefix + "*"))
            if keys:
                self.store.delete(*keys)
            self.store.close()
        self.stack.close()


class OperationTests(unittest.TestCase):
    def setUp(self):
        self.h = OperationHarness()
        self.addCleanup(self.h.close)

    def test_missing_operation_detail_is_not_found_at_the_panel_api(self):
        req = object.__new__(p.Handler)
        req.path = "/api/operations?id=missing"
        req.headers = {"Cookie": "tnl_session=test"}
        req._user = lambda: "admin"
        with patch.dict(p.API, {"operations": self.h.ops.read}), patch.object(req, "_send") as send:
            req._api("operations", "GET")
        send.assert_called_once_with(404, {"error": "این عملیات در تاریخچه پیدا نشد."})

    def test_clear_history_preserves_pending_work_and_cannot_replay_deleted_operations(self):
        h = self.h
        dispatched = []
        release = threading.Event()
        def ping(request):
            dispatched.append(request["id"])
            if request["id"] == "2":
                release.wait(5)
            return dict(ok=True, info={"rtt_ms": 8})
        with patch.object(p, "api_node_test", ping):
            completed = h.post("ping", ["1"])
            h.end(completed)
            h.ops.observe("batch-history", "nodes", "installBatch", [p._operation_row("0", "test", "fail")], True)
            active = h.post("ping", ["2"])
            queued = h.post("ping", ["2"])
            try:
                h.until(lambda: h.detail(active)["state"] == "run")
                version = h.ops.read({})["version"]
                self.assertEqual(h.ops.clear_history({}), {"ok": True, "cleared": 2})
                current = h.ops.read({"since": version})
                self.assertEqual({j["id"]: j["state"] for j in current["jobs"]}, {active: "run", queued: "wait"})
                self.assertNotIn("1", current["latest"]["nodes"])
                self.assertEqual(h.ops.clear_history({})["cleared"], 0)
                self.assertEqual(h.store.hgetall(h.prefix + completed), {"cleared": "1"})
                self.assertEqual(h.store.hgetall(h.prefix + "batch-history"), {})
                with self.assertRaises(p.Bad):
                    h.detail(completed)
                with self.assertRaises(p.Bad):
                    h.post("ping", ["1"], id=completed)
            finally:
                release.set()
            h.end(active)
            h.end(queued)
        recovered = p.Operations()
        with patch.object(p, "OPERATION_SLOTS", 0):
            recovered.boot()
        self.assertEqual({j["id"] for j in recovered.read({})["jobs"]}, {active, queued})
        with self.assertRaises(p.Bad):
            recovered.submit(dict(id=completed, scope="nodes", action="ping", ids=["1"]))
        self.assertEqual(dispatched, ["1", "2", "2"])

    def test_queue_keeps_work_after_readers_leave_and_does_not_repeat_submission(self):
        ids = [str(n) for n in range(1, 89)]
        seen = []
        def node_call(node, endpoint, method, body, timeout):
            self.assertEqual((endpoint, body["action"]), ("kernel-tune", "apply"))
            seen.append(node["id"])
            return dict(ok=True, active=True, overridden=[])
        with patch.object(p, "node_call", node_call):
            jid = self.h.post("apply", ids)
            self.h.post("apply", ids, id=jid)
            end = self.h.end(jid)
        self.assertEqual((seen, end["counts"]["ok"]), (ids, 88))
        self.assertEqual(self.h.ops.read({"since": self.h.ops.read({})["version"]}).keys(), {"version", "ok"})
        with self.assertRaises(p.Bad):
            self.h.post("revert", ids, id=jid)

    def test_two_limits_and_one_owner_per_node(self):
        releases = threading.Event()
        seen = []
        def node_call(node, *args, **kwargs):
            with self.h.ops.cv:
                seen.append(node["id"])
                self.h.ops.cv.notify_all()
            releases.wait(4)
            return {"ok": True}
        with patch.object(p, "node_call", node_call):
            jobs = [self.h.post("ping", [str(i * 2 + 1), str(i * 2 + 2)]) for i in range(5)]
            conflict = self.h.post("ping", ["1"])
            self.h.until(lambda: len(seen) == 8)
            snapshot = self.h.ops.read({})["jobs"]
            self.assertEqual(sum(j["state"] == "run" for j in snapshot), 4)
            self.assertEqual(len(set(seen)), 8)
            releases.set()
            for jid in jobs + [conflict]:
                self.h.end(jid)

    def test_only_live_tunnel_rows_resolve_to_cards_in_observed_operations(self):
        h = self.h
        h.stack.enter_context(patch.object(p._LINKS, "snap", p._Snap([dict(id="lid", name="core1", type="core")])))
        card = {"id": "lid", "name": "core1", "page": "core"}
        for key, fields in (("new:task", {"link": "lid"}), ("link:lid", {}), ("new:no-link", {"link": ""})):
            handle = dict(key=key, target="core1", waiting=False, state="done", pct=100, can=False, **fields)
            p._operation_watch(key, "core", "editLink" if key.startswith("link:") else "createLink", key, p._act_operation(handle))
            row = h.detail(key)["rows"][0]
            self.assertEqual(row["destination"], None if key == "new:no-link" else card)
        row = p._operation_row("lid", "core1", "ok")
        for transferred in (False, True):
            jid = "transfer-" + str(transferred)
            h.ops.observe(jid, "nodes", "transfer", [row], True, transferStarted=transferred)
            self.assertEqual(h.detail(jid)["rows"][0]["destination"], card if transferred else None)
        with patch.object(p._LINKS, "snap", p._Snap([dict(id="other", name="core1", type="core")])):
            self.assertIsNone(h.detail("link:lid")["rows"][0]["destination"])
            self.assertIsNone(h.detail("transfer-True")["rows"][0]["destination"])

    def test_delete_results_only_link_to_surviving_cards_after_failure(self):
        h = self.h
        tunnel = dict(id="l", name="core40", type="core", a_node="1", b_node="2")
        h.stack.enter_context(patch.object(p._LINKS, "snap", p._Snap([tunnel])))
        for ok in (False, True):
            with patch.object(p, "api_node_del", return_value={"ok": ok}):
                node = h.end(h.post("deleteNode", ["1"]))["rows"][0]
            with patch.object(p, "_delete_link_impl", return_value={"ok": ok}):
                handle = p.api_delete_link({"id": "l"})["act"]
                link = h.observed_end(p._acts[handle]["operation"])["rows"][0]
            for row, page, rid in ((node, "nodes", "1"), (link, "core", "l")):
                self.assertEqual(row["state"], "ok" if ok else "fail")
                if ok:
                    self.assertIsNone(row["destination"])
                else:
                    self.assertEqual((row["destination"]["page"], row["destination"]["id"]), (page, rid))

    def test_stop_skips_waiting_and_keeps_real_result_for_dispatched_node(self):
        release = threading.Event()
        seen = []
        def change(node, *args, **kwargs):
            seen.append(node["id"])
            release.wait(5)
            return {"ok": True, "active": True, "overridden": [{"key": "x"}]}
        with patch.object(p, "node_call", change):
            jid = self.h.post("apply", ["1", "2", "3"])
            self.h.until(lambda: self.h.detail(jid)["counts"]["run"] == 1)
            self.h.ops.control({"id": jid, "command": "stop"})
            release.set()
            result = self.h.end(jid)
        self.assertEqual(seen, ["1"])
        self.assertEqual([r["state"] for r in result["rows"]], ["fail", "skip", "skip"])

    def test_restart_after_dispatch_never_replays_even_when_the_action_was_destructive(self):
        ops = p.Operations()
        with patch.object(p, "_operations", ops):
            jid = self.h.post("deleteNode", ["1", "2"])
            with ops.cv:
                claimed = ops.claim()
            self.assertEqual(claimed[1]["id"], "1")
            recovered = p.Operations()
            seen = []
            with patch.object(p, "api_node_del", lambda d: seen.append(d) or {"ok": True}):
                recovered.boot()
                try:
                    with recovered.cv:
                        self.assertTrue(recovered.cv.wait_for(lambda: recovered.jobs[jid]["ended"], 5))
                    end = recovered.read({"id": jid})["job"]
                finally:
                    with recovered.cv:
                        recovered.closed = True
                        recovered.cv.notify_all()
                    for w in recovered.workers:
                        w.join(2)
            self.assertEqual(seen, [{"id": "2"}])
            self.assertEqual([r["state"] for r in end["rows"]], ["unknown", "ok"])

    @unittest.skipUnless(os.environ.get("TNL_OP_TEST_SOCKET"), "requires a private Redis instance")
    def test_killing_panel_worker_mid_request_never_dispatches_that_request_again(self):
        jid = uuid.uuid4().hex
        child = """
import os, redis, sys, time
from test_operations import p
prefix, jid, receipt = sys.argv[1:]
db = redis.Redis(unix_socket_path=os.environ["TNL_OP_TEST_SOCKET"], decode_responses=True)
p.OPERATION_KEY = prefix
p._redis = lambda: db
p._NODES.snap = p._Snap([dict(id=i, name=i, host="127.0.0.1") for i in ("1", "2")])
p._M.loaded = True
def dispatch(d):
    with open(receipt, "a") as out:
        out.write(d["id"])
    while True:
        time.sleep(1)
p.api_node_del = dispatch
p._operations.boot()
p.api_operation_start(dict(id=jid, scope="nodes", action="deleteNode", ids=["1","2"]))
while True:
    time.sleep(1)
"""
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            receipt = Path(folder) / "dispatch"
            with subprocess.Popen([sys.executable, "-c", child, self.h.prefix, jid, str(receipt)],
                                  cwd=Path(__file__).parent) as proc:
                try:
                    for _ in range(500):
                        if receipt.exists() and receipt.read_text() == "1":
                            break
                        self.assertIsNone(proc.poll())
                        time.sleep(.01)
                    self.assertEqual(receipt.read_text(), "1")
                finally:
                    proc.kill()
                    proc.wait(5)
            recovered = p.Operations()
            def finish(d):
                with receipt.open("a") as out:
                    out.write(d["id"])
                return {"ok": True}
            with patch.object(p, "api_node_del", finish):
                recovered.boot()
                try:
                    with recovered.cv:
                        self.assertTrue(recovered.cv.wait_for(lambda: recovered.jobs[jid]["ended"], 5))
                    states = [r["state"] for r in recovered.read({"id": jid})["job"]["rows"]]
                finally:
                    with recovered.cv:
                        recovered.closed = True
                        recovered.cv.notify_all()
                    for worker in recovered.workers:
                        worker.join(2)
            self.assertEqual((states, receipt.read_text()), (["unknown", "ok"], "12"))

    def test_diagnostics_and_tunnel_actions_use_requested_scope_and_actual_outcomes(self):
        link = dict(id="l", name="core1", type="core", a_node="1", b_node="2")
        health = {"up": True, "alive": True}
        def calls(node, endpoint, *args, **kwargs):
            self.assertEqual(endpoint, "check")
            return {"ok": True, "health": health}
        with patch.object(p._LINKS, "snap", p._Snap([link])), patch.object(p, "node_call", calls):
            jid = self.h.post("ping", ["l"], "core")
            self.assertTrue(self.h.end(jid)["rows"][0]["result"]["a_health"]["alive"])
            with patch.object(p, "_tf_reset") as reset:
                self.h.end(self.h.post("reset", ["l"], "core"))
                self.assertEqual([c.args for c in reset.call_args_list], [("1", ["core1"]), ("2", ["core1"])])
            with self.assertRaises(p.Bad):
                self.h.post("ping", ["l"], "tunnels")
            with self.assertRaises(p.Bad):
                self.h.post("restart", ["1"])
        self.assertEqual(self.h.ops.read({})["latest"]["core"]["l"]["action"], "ping")

    def test_existing_workers_report_progress_and_do_not_save_install_credentials(self):
        entered, release = threading.Event(), threading.Event()
        def install(jid, cfg, *args):
            p._install_step(jid, "ssh", "run")
            entered.set()
            release.wait(5)
            p._install_step(jid, "ssh", "ok")
            with p._install_lock:
                p._install_jobs[jid]["node_id"] = "2"
            p._install_finish(jid, True, "تمام شد")
        with patch.object(p, "_gate_ready"), patch.object(p, "_install_worker_inner", install):
            r = p.api_node_install({"name": "new-node", "ssh_host": "192.0.2.240", "ssh_pass": "SECRET-FOR-TEST"})
            self.assertTrue(entered.wait(2))
            jid = "install-" + r["job"]
            p._operation_sample(jid)
            self.assertEqual(self.h.detail(jid)["counts"]["run"], 1)
            self.assertTrue(all(r["destination"] is None for r in self.h.detail(jid)["rows"]))
            release.set()
            for _ in range(100):
                p._operation_sample(jid)
                if self.h.detail(jid)["ended"]:
                    break
                time.sleep(.01)
            self.assertTrue(self.h.detail(jid)["ended"])
            self.assertTrue(all(r["destination"] == {"page": "nodes", "id": "2", "name": "node-2"} for r in self.h.detail(jid)["rows"]))
            raw = self.h.store.hgetall(self.h.prefix + jid)
            self.assertNotIn("SECRET-FOR-TEST", json.dumps(raw))

    def test_agent_and_core_updates_recover_controls_and_respect_occupied_nodes(self):
        for kind in ("agent", "core"):
            with self.subTest(kind=kind), contextlib.ExitStack() as stack:
                def mock(name, **kwargs):
                    return stack.enter_context(patch.object(p, name, **kwargs))
                mock("_deliverable_agent", return_value=(b"agent", {"version": "v1", "sha256": "abc"}))
                mock("_core_blob_bytes", return_value=(b"core", "abc"))
                mock("_delivery_mode", return_value="push")
                mock("_elf_arch", return_value="amd64")
                mock("_node_arch_known", return_value="amd64")
                mock("_grant", return_value={})
                mock("_ensure_update_key", return_value={"ok": True})
                pushed = mock("node_push", return_value={"ok": True, "sha256": "abc", "core_sha": "abc"})
                with self.h.ops.slot("other-job", ["1"]):
                    fn = p.api_update_agent if kind == "agent" else p.api_update_core
                    r = fn({"ids": ["1"], "version": "custom"})
                    jid = "push-" + r["job"]
                    self.h.ops.control({"id": jid, "command": "pause"})
                    p._operation_sample(jid)
                    detail = self.h.detail(jid)
                    self.assertTrue(detail["paused"])
                    self.assertEqual(detail["counts"]["wait"], 1)
                    self.h.ops.control({"id": jid, "command": "resume"})
                    pushed.assert_not_called()
                end = self.h.observed_end(jid)
                self.assertEqual((end["action"], end["counts"]["ok"]), ("update" + kind.title(), 1))
                self.assertEqual(end["rows"][0]["destination"], {"page": "nodes", "id": "1", "name": "node-1"})
                pushed.assert_called_once()

    def test_stage_generation_keeps_its_own_result_and_queue_can_be_cancelled(self):
        with patch.object(p, "_stage_job", dict(p._stage_job)), patch.object(p, "_delivery_mode", return_value="push"), patch.object(
                p, "_stage_core", return_value=dict(version="v1", arches=["amd64"], missing=[])) as fetch:
            with self.h.ops.slot("other", ["panel-stage"]):
                jid = "stage-" + p.api_core_stage({})["job"]
                self.assertEqual(self.h.detail(jid)["state"], "wait")
                self.assertIsNone(self.h.detail(jid)["rows"][0]["destination"])
                self.h.ops.control({"id": jid, "command": "stop"})
            self.assertEqual(self.h.observed_end(jid)["counts"]["skip"], 1)
            fetch.assert_not_called()
            next_id = "stage-" + p.api_core_stage({})["job"]
            self.assertEqual(self.h.observed_end(next_id)["counts"]["ok"], 1)
            self.assertEqual(self.h.detail(jid)["counts"]["skip"], 1)

    def test_transfer_waits_for_selection_then_keeps_only_the_selected_tunnels(self):
        def prepare(jid, cfg, name, port, pon, pid, source):
            for key, _ in p._TRANSFER_STEPS:
                p._install_step(jid, key, "ok")
            p._transfer_stage(jid, source=source, destination="2", sourceTunnels=[dict(id="link", name="core1", kind="core", blocked=False)])
            with p._install_lock:
                p._install_jobs[jid]["node_id"] = "2"
                p._install_jobs[jid]["destination_identity"] = ("stub",)
            p._install_finish(jid, True, "آماده")
        link = dict(id="link", name="core1", type="core", a_node="1", b_node="3")
        with patch.object(p, "_install_worker_inner", prepare), patch.object(p._LINKS, "snap", p._Snap([link])), patch.object(
                p, "_transfer_one", return_value="kept") as move, patch.object(p, "_refresh_cache"):
            r = p.api_transfer_prepare(dict(name="node-2", source="1", ssh_host="192.0.2.2", ssh_pass="TEMP-PASSWORD"))
            jid = "transfer-" + r["job"]
            for _ in range(100):
                p._operation_sample(jid)
                if self.h.detail(jid).get("attention"):
                    break
                time.sleep(.01)
            self.assertTrue(self.h.detail(jid)["attention"])
            self.assertTrue(all(r["destination"] == {"id": "2", "name": "node-2", "page": "nodes"} for r in self.h.detail(jid)["rows"]))
            with self.h.ops.slot("other", ["3"]):
                body = dict(job=r["job"], links=["link"], clean=False)
                p.api_transfer_run(body)
                p.api_transfer_run(body)
                p._operation_sample(jid)
                self.assertEqual(self.h.detail(jid)["counts"]["wait"], 1)
                move.assert_not_called()
            self.assertEqual(self.h.observed_end(jid)["counts"]["ok"], 1)
            self.assertEqual(self.h.detail(jid)["rows"][0]["destination"], {"page": "core", "id": "link", "name": "core1"})
            self.assertEqual(set(self.h.store.hgetall(self.h.prefix + jid)), {"meta", "r:link"})
            move.assert_called_once()
            another = p.api_transfer_prepare(dict(name="node-2", source="1", ssh_host="192.0.2.2", ssh_pass="TEMP-PASSWORD"))
            other_id = "transfer-" + another["job"]
            for _ in range(100):
                p._operation_sample(other_id)
                if self.h.detail(other_id).get("attention"):
                    break
                time.sleep(.01)
            self.h.ops.control({"id": other_id, "command": "stop"})
            self.assertEqual(self.h.observed_end(other_id)["counts"]["skip"], 1)
            with self.assertRaises(p.Bad):
                p.api_transfer_run(dict(body, job=another["job"]))
            move.assert_called_once()

    def test_bulk_install_stopped_while_waiting_for_other_job_never_connects(self):
        with patch.object(p, "_gate_ready"), patch.object(p, "_install_worker_inner") as install:
            with self.h.ops.slot("elsewhere", ["host:192.0.2.240"]):
                r = p.api_node_install_batch({"rows": [{"name": "extra", "ssh_host": "192.0.2.240", "ssh_pass": "secret"}]})
                self.h.ops.control({"id": "batch-" + r["batch"], "command": "stop"})
            for _ in range(100):
                p._operation_sample("batch-" + r["batch"])
                if self.h.detail("batch-" + r["batch"])["ended"]:
                    break
                time.sleep(.01)
            self.assertEqual(self.h.detail("batch-" + r["batch"])["counts"]["skip"], 1)
            install.assert_not_called()

    def test_batch_rows_link_registered_node_ids_even_after_install_session_expires(self):
        def install(jid, *args):
            with p._install_lock:
                p._install_jobs[jid]["node_id"] = "5"
            for key, _ in p._INSTALL_STEPS:
                p._install_step(jid, key, "ok")
            p._install_finish(jid, True, "تمام شد")
        with patch.object(p, "_gate_ready"), patch.object(p, "_install_worker_inner", install):
            result = p.api_node_install_batch({"rows": [{"name": "new-node", "ssh_host": "192.0.2.240", "ssh_pass": "test"}]})
            jid = "batch-" + result["batch"]
            detail = self.h.observed_end(jid)
        p._install_jobs.clear()
        self.assertEqual(detail["rows"][0]["id"], "0")
        self.assertEqual(self.h.detail(jid)["rows"][0]["destination"], {"page": "nodes", "id": "5", "name": "node-5"})
