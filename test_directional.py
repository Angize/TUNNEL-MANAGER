import importlib.util
from concurrent.futures import ThreadPoolExecutor
import itertools
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("central", Path(__file__).with_name("tnl-central.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
RID = "123456789abc"


class HashStore:
    def __init__(self):
        self.rows = {}

    def pipeline(self, transaction):
        self.results = []
        return self

    def zadd(self, key, scores):
        self.rows.setdefault(key, {}).update(scores)

    def hset(self, key, field, value):
        self.rows.setdefault(key, {})[field] = value

    def hdel(self, key, field):
        self.rows[key].pop(field)

    def hgetall(self, key):
        self.results.append(self.rows.get(key, {}).copy())

    def execute(self):
        return self.results


def link(name, a, b, i, **kw):
    row = dict(id=name, name=name, a_node=a, b_node=b, a_ip="192.0.2.1",
               b_ip="198.51.100." + str(i), subnet="10.240.%d.0/30" % i, type="gre")
    return dict(row, **kw)


class Directional(unittest.TestCase):
    def setUp(self):
        self.store = HashStore()
        self.nodes = [dict(id=k, name=k, host="192.0.2.9") for k in ("ir", "de", "fr")]
        self.links = [link("up", "de", "ir", 1, type="core", transport="raw", raw_profile="gre",
                           raw_profile_down="tcp", server_side="a"),
                      link("down", "ir", "de", 2), link("other", "fr", "ir", 3, type="sit", subnet="fd00::/64"),
                      link("via", "fr", "de", 4)]
        for owner, attr, value in [(p, "_M", p._Mirror()), (p._NODES, "snap", p._Snap(self.nodes)),
                                  (p._LINKS, "snap", p._Snap(self.links)), (p, "_pc", {}), (p, "_drift", {}), (p, "_tf", {}),
                                  (p, "_redis", lambda: self.store), (p, "node_call", self.rpc)]:
            ctx = patch.object(owner, attr, value)
            ctx.start()
            self.addCleanup(ctx.stop)
        p._M.loaded = True
        self.remote = {n["id"]: {} for n in self.nodes}
        self.sent = []

    def rpc(self, node, op, method, body=None, timeout=None):
        nid = node["id"]
        if op == "ping":
            return {"ok": True}
        if op == "list":
            return {"ok": True, "configs": [], "directional": self.remote[nid]}
        self.assertEqual((op, method, body["previous"]), ("directional", "POST", self.remote[nid]))
        self.sent.append(nid)
        self.remote[nid] = body["routes"]
        return {"ok": True}

    def poll(self):
        for n in self.nodes:
            p._poll_node(n)

    def request(self, up="up", down="down", via="", **kw):
        pins = {v["id"]: v["pin"] for v in p.API["directional"]({})["paths"]}
        route = dict(id=RID, ingress="ir", up=up, down=down, via=via, mtu=1180,
                     pins={k: pins[v] for k, v in (("up", up), ("down", down), ("via", via)) if v})
        return dict(route, **kw)

    def state(self):
        return p.API["directional"]({})["routes"][0]

    def test_names_are_allocated_once_and_not_reused_after_delete_or_restart(self):
        save = p.API["directional-set"]
        req = self.request(name="route99")
        with self.assertRaises(p.Bad):
            save(dict(req, pins={}))
        requests = [dict(req, id=f"{n:012x}") for n in range(10)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(save, requests + requests))
        rows = p.API["directional"]({})["routes"]
        self.assertEqual([row["name"] for row in rows], [f"route{n}" for n in range(1, 11)])
        newest = next(r for r in rows if r["name"] == "route10")
        save(dict(id=newest["id"], delete=True, revision=newest["revision"]))
        self.store.rows["tnl:directional"] = dict(reversed(self.store.rows["tnl:directional"].items()))
        p._M.sequences, p._M.directional = {}, {}
        p._store_publish(p._store_read(self.store, ["directional", "sequences"]))
        save(req)
        self.poll()
        self.assertEqual(p._M.directional[RID]["name"], "route11")
        self.assertEqual(self.remote["de"][RID]["name"], "route11")
        self.assertEqual([r["name"] for r in p.API["directional"]({})["routes"]],
                         [f"route{n}" for n in (*range(1, 10), 11)])

    def test_create_edit_recover_suspend_and_delete_through_poll(self):
        save = p.API["directional-set"]
        req = self.request()
        save(req)
        rev = self.state()["revision"]
        self.assertEqual(self.state()["name"], "route1")
        self.assertEqual(self.state()["subnet"], "10.240.0.0/30")
        with self.assertRaises(p.Bad) as overlap, p.store_tx() as transaction:
            transaction.put(p._LINKS, link("concurrent", "ir", "de", 33, subnet="10.240.0.0/30"))
        self.assertEqual(overlap.exception.code, "direction_overlap")
        save(req)
        self.assertEqual(self.state()["revision"], rev)
        self.poll()
        self.assertEqual(self.sent, ["ir", "de"])
        ir = self.remote["ir"][RID]
        self.assertEqual((ir["tx"]["local"], ir["rx"]["local"]), ("10.240.1.2", "10.240.2.1"))
        self.assertEqual(self.remote["de"][RID]["tx"]["remote"], ir["rx"]["local"])
        self.poll()
        self.assertTrue(all(s["state"] == "applied" for s in self.state()["steps"]))
        self.assertEqual(self.sent, ["ir", "de"])
        changed = self.request(down="other", via="via", revision=rev)
        save(changed)
        self.poll()
        self.assertEqual(self.remote["de"][RID]["tx"]["lane"], "via")
        self.assertEqual(self.remote["fr"][RID]["rx"]["remote"], self.remote["de"][RID]["tx"]["local"])
        self.assertEqual(self.remote["ir"][RID]["rx"]["remote"], "fd00::1")
        expected = self.remote.copy()
        p._M.directional = {}
        p._store_publish(p._store_read(self.store, ["directional"]))
        self.remote = {n: {} for n in self.remote}
        self.poll()
        self.assertEqual(expected, self.remote)
        with self.assertRaises(p.Bad) as stale:
            save(dict(req, revision=rev))
        self.assertEqual(stale.exception.code, "direction_stale")
        p._set_drift("up", True)
        self.poll()
        self.assertTrue(self.state()["error"])
        self.assertFalse(any(self.remote.values()))
        p._set_drift("up", False)
        self.poll()
        self.assertEqual(expected, self.remote)
        p._LINKS.snap = p._Snap([dict(self.links[0], a_ip="192.0.2.77"), *self.links[1:]])
        self.poll()
        self.assertTrue(self.state()["error"])
        with self.assertRaises(p.Bad) as pin:
            save(changed)
        self.assertEqual(pin.exception.code, "direction_pin")
        save(self.request(down="other", via="via", revision=self.state()["revision"]))
        self.poll()
        self.assertEqual(self.remote["de"][RID]["rx"]["outer"][0], "192.0.2.77")
        self.assertEqual(self.remote["ir"][RID]["tx"]["outer"][1], "192.0.2.77")
        save(dict(id=RID, revision=self.state()["revision"], delete=True))
        self.poll()
        self.assertFalse(any(self.remote.values()))
        self.assertEqual(self.store.rows["tnl:directional"], {})

    def test_progress_ping_speed_rebuild_pause_and_accounting(self):
        save = p.API["directional-set"]
        save(self.request(down="other", via="via"))
        def args(**extra):
            return dict(id=RID, revision=self.state()["revision"], **extra)
        def states():
            return [(s["role"], s["state"]) for s in self.state()["steps"]]
        p._poll_node(self.nodes[1])
        self.assertEqual(states(), [("entry", "pending"), ("exit", "applied"), ("relay", "pending")])
        with self.assertRaises(p.Bad):
            p.API["directional-speed"](args())
        self.poll()
        calls = []
        def probe(node, op, method, body, timeout):
            nid = node["id"]
            self.assertEqual(body["plan"], self.remote[nid][RID])
            calls.append((nid, op, body))
            if op == "directional-check":
                return dict(ok=True, sent=20, received=18, rtt_ms=71.5)
            if body["mode"] == "serve":
                return dict(ok=True, ip="10.240.0.2", port=48557)
            return dict(ok=True, up_mbit=40, down_mbit=75, up_streams=8, down_streams=8)
        with patch.object(p, "node_call", side_effect=probe):
            reply = p.API["directional-check"](args())
            self.assertEqual((reply["sent"], reply["received"], reply["rtt_ms"]), (20, 18, 71.5))
            speed = p.API["directional-speed"](args())
            self.assertEqual((speed["from"], speed["to"], speed["up_mbit"], speed["down_mbit"]), ("ir", "de", 40, 75))
        self.assertEqual([x[:2] for x in calls], [("ir", "directional-check"), ("de", "speedtest"), ("ir", "speedtest")])
        self.assertEqual([x[2]["name"] for x in calls[1:]], ["route1", "route1"])
        self.assertTrue(all(x[2]["plan"]["name"] == "route1" for x in calls))
        self.assertEqual(calls[-1][2]["peer_ip"], "10.240.0.2")
        dev = "route1"
        for nid in ("ir", "de", "fr"):
            for t, val in [(10, 0), (12, 200)]:
                net = {dev: [val, val * 2], "up": [99999 * val, val]}
                p._tf_ingest(nid, net, 100, t)
            p._pc[nid]["ping"]["stats"] = {"net": net}
        self.assertEqual(self.state()["traffic"], dict(rx_bps=800, tx_bps=1600, rx_total=200, tx_total=400))
        p._pc["ir"]["ping"]["offline"] = True
        self.assertIsNone(self.state()["traffic"]["rx_bps"])
        self.assertEqual(states()[0][1], "offline")
        del p._pc["ir"]["ping"]["offline"]
        p._pc["fr"]["list"]["direction_errors"] = {RID: "member_missing"}
        self.assertEqual(states()[-1], ("relay", "failed"))
        action = p.API["directional-action"]
        initial = self.remote["ir"][RID]
        old = args()
        action(args(action="rebuild"))
        self.assertEqual(states()[0][1], "pending")
        self.poll()
        self.assertNotEqual(initial, self.remote["ir"][RID])
        self.assertEqual([s for _, s in states()], ["applied"] * 3)
        with self.assertRaises(p.Bad):
            action(dict(old, action="disable"))
        action(args(action="disable"))
        self.assertTrue(self.state()["paused"])
        self.assertEqual(states()[0][1], "pending")
        self.poll()
        self.assertEqual(states()[0][1], "applied")
        self.assertFalse(any(self.remote.values()))
        self.assertIsNone(self.state()["traffic"]["tx_bps"])
        with self.assertRaises(p.Bad):
            p.API["directional-check"](args())
        action(args(action="enable"))
        self.poll()
        self.assertTrue(all(self.remote.values()))
        action(args(action="reset"))
        self.assertEqual(self.state()["traffic"]["tx_total"], 0)
        save(args(delete=True))
        self.assertNotIn(dev, p._tf_read("ir"))

    def test_traffic_survives_ingress_changes_and_node_counter_resets(self):
        save = p.API["directional-set"]
        save(self.request())
        dev = "route1"
        for nid, delta in (("ir", 300), ("de", 500)):
            for t, raw in enumerate([20, 20 + delta, 0, 70], 1):
                p._tf_ingest(nid, {dev: [0, raw]}, 1, t)
        self.assertEqual(self.state()["traffic"]["tx_total"], 370)
        save(self.request(ingress="de", revision=self.state()["revision"]))
        self.assertEqual(self.state()["traffic"]["tx_total"], 940)
        save(self.request(ingress="ir", revision=self.state()["revision"]))
        self.assertEqual(self.state()["traffic"]["tx_total"], 940)

    def test_api_rejects_conflicts_and_unpinnable_edges(self):
        save = p.API["directional-set"]
        for req, code in [(self.request(subnet="10.240.1.0/30"), "direction_overlap"),
                          (self.request(subnet="127.0.0.0/30"), "direction_subnet"),
                          (self.request(down="other"), "direction_path"),
                          (self.request(via="via"), "direction_via")]:
            with self.assertRaises(p.Bad) as caught:
                save(req)
            self.assertEqual(caught.exception.code, code)
        p._LINKS.snap = p._Snap([dict(self.links[0], edges=[{"node": "fr"}]), *self.links[1:]])
        paths = p.API["directional"]({})["paths"]
        self.assertEqual(paths[0]["edge"], "192.0.2.9")
        save(self.request())
        p._NODES.snap = p._Snap([dict(n, host="192.0.2.29") for n in self.nodes])
        self.assertTrue(self.state()["error"])
        p._LINKS.snap = p._Snap([dict(self.links[0], ip_rotate=True), *self.links[1:]])
        self.assertFalse(p.API["directional"]({})["paths"][0]["fixed"])
        with self.assertRaises(p.Bad) as rotating:
            save(self.request())
        self.assertEqual(rotating.exception.code, "direction_pool")

    def test_route_picker_and_save_report_the_same_reason_for_an_unavailable_member(self):
        for changes, text in (
                ({"a_raw_down_ip": "192.0.2.2"}, "رفت و برگشت"),
                ({"b_raw_down_ip": "198.51.100.2"}, "رفت و برگشت"),
                ({"ip_rotate": True}, "چرخش آی‌پی"),
                ({"ws_edge_ips": ["192.0.2.7", "192.0.2.8"]}, "چند نشانی لبه"),
                ({"edge_ip": "edge.test"}, "نسخهٔ ۴")):
            with self.subTest(changes=changes):
                p._LINKS.snap = p._Snap([dict(self.links[0], **changes), *self.links[1:]])
                path = next(x for x in p.API["directional"]({})["paths"] if x["id"] == "up")
                self.assertFalse(path["fixed"])
                self.assertIn(text, path["unavailable_reason"])
                with self.assertRaises(p.Bad) as rejected:
                    p.API["directional-set"](self.request())
                self.assertEqual(str(rejected.exception), path["name"] + " · " + path["unavailable_reason"])

    def test_all_ordered_carrier_pairs_through_api_and_poll(self):
        variants = [dict(type=t) for t in p.TYPES if t != "core"]
        variants += [dict(type="core", transport=t) for t in p.CORE_TRANSPORTS if t != "raw"]
        variants += [dict(type="core", transport="ws", cdn_carrier=t) for t in ("http", "grpc")]
        variants += [dict(type="core", transport="raw", raw_profile=t) for t in p.CORE_RAW_PROFILES]
        links = [link("p%d" % i, "ir", "de", i, server_side="b", **kw) for i, kw in enumerate(variants, 1)]
        p._LINKS.snap = p._Snap(links)
        catalog = p.API["directional"]({})["paths"]
        self.assertEqual(len({r["a_carrier"] for r in catalog}), len(variants))
        for up, down in itertools.product(catalog, repeat=2):
            rev = p._M.directional.get(RID, {}).get("revision", "")
            p.API["directional-set"](dict(id=RID, ingress="ir", up=up["id"], down=down["id"], revision=rev,
                                           pins={"up": up["pin"], "down": down["pin"]}))
            self.poll()
            self.assertEqual(self.remote["ir"][RID]["tx"]["dev"], up["id"])
            self.assertEqual(self.remote["de"][RID]["tx"]["dev"], down["id"])


if __name__ == "__main__":
    unittest.main()
