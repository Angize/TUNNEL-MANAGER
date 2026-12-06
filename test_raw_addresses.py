import unittest
from unittest.mock import patch

from test_directional import HashStore, p


class CoreTunnelFixture(unittest.TestCase):
    def setUp(self):
        self.ips = {"de": ["198.51.100.1", "198.51.100.11"], "ir": ["192.0.2.2", "192.0.2.12"]}
        nodes = [dict(id=k, name=k, host=v[0]) for k, v in self.ips.items()]
        self.sent = {}
        store = HashStore()
        for obj, attr, value in [(p, "_M", p._Mirror()), (p._NODES, "snap", p._Snap(nodes)),
                                 (p._LINKS, "snap", p._Snap([])), (p, "_drift", {}), (p, "_redis", lambda: store),
                                 (p, "_refresh_cache", lambda ids: None), (p, "node_call", self.rpc),
                                 (p, "_gate_ready", lambda _: None), (p, "act_step", lambda *a, **k: None),
                                 (p, "act_start", lambda key, fn, **kw: fn({"key": key}))]:
            ctx = patch.object(obj, attr, value)
            ctx.start()
            self.addCleanup(ctx.stop)
        p._M.loaded = True
        p._M.settings = p.settings_full({})

    def rpc(self, node, op, method, body=None, timeout=None):
        if op == "ping":
            return {"ok": True, "ips": {"eth0": self.ips[node["id"]]}}
        if op == "list":
            return {"ok": True, "configs": []}
        if op == "portcheck":
            return {"ok": True, "busy": False}
        if op == "tunnel":
            self.sent[node["id"]] = dict(body)
        else:
            self.assertEqual(op, "delete")
        return {"ok": True}

class RawAddresses(CoreTunnelFixture):
    def test_create_edit_rebuild_and_clear_on_the_same_tunnel(self):
        request = dict(type="core", a_node="de", b_node="ir", id=1, server_side="a", transport="raw",
                       raw_profile="ah", raw_profile_down="esp", a_ip=self.ips["de"][0],
                       b_ip=self.ips["ir"][0], a_raw_down_ip=self.ips["de"][1])
        self.assertTrue(p.API["create-tunnel"](request)["ok"])
        link, = p.load_links()
        original = None
        for action in (None, "edit-link", "rebuild-link"):
            if action:
                self.sent.clear()
                self.assertTrue(p.API[action]({"type": "core", "id": link["id"]})["ok"])
            self.assertEqual(set(self.sent), {"de", "ir"})
            for nid, other in (("de", "ir"), ("ir", "de")):
                body = self.sent[nid]
                self.assertEqual((body["name"], body["id"]), ("core1", 1))
                self.assertEqual((body["self_ip"], body["peer_ip"]), (self.ips[nid][0], self.ips[other][0]))
                self.assertEqual((body["raw_down_local"], body["raw_down_peer"]),
                                 (self.ips[nid][nid == "de"], self.ips[other][other == "de"]))
            current = {nid: dict({"enabled": True}, **body) for nid, body in self.sent.items()}
            if original is None:
                original = current
            else:
                self.assertEqual(current, original)
            self.assertEqual(len(p.load_links()), 1)
        removed = self.ips["de"].pop()
        with patch.object(p, "_cached_ping", side_effect=lambda nid: self.rpc({"id": nid}, "ping", "GET")):
            p._reconcile_once()
            self.assertTrue(p.link_drift(link["id"]))
            with self.assertRaises(p.Bad):
                p.API["rebuild-link"]({"id": link["id"]})
            self.ips["de"].append(removed)
            p._reconcile_once()
            self.assertFalse(p.link_drift(link["id"]))
        p.API["edit-link"]({"type": "core", "id": link["id"], "a_raw_down_ip": "", "b_raw_down_ip": self.ips["ir"][1],
                            "server_side": "b"})
        self.assertEqual(self.sent["ir"]["role"], "server")
        self.assertEqual(self.sent["ir"]["raw_down_local"], self.ips["ir"][1])
        self.assertEqual(self.sent["de"]["raw_down_local"], self.ips["de"][0])
        with self.assertRaises(p.Bad):
            p.API["edit-link"]({"type": "core", "id": link["id"], "a_raw_down_ip": self.ips["ir"][1]})
        p.API["edit-link"]({"type": "core", "id": link["id"], "b_raw_down_ip": ""})
        self.assertNotIn("b_raw_down_ip", p.get_link(link["id"]))
        self.assertNotIn("raw_down_peer", self.sent["de"])
