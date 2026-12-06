from test_directional import p
from test_raw_addresses import CoreTunnelFixture


class HttpDirectReturn(CoreTunnelFixture):
    def test_pool_preserves_the_direct_origin_through_rebuild(self):
        ips = ["203.0.113.1:443", "203.0.113.2:443"]
        req = dict(type="core", a_node="ir", b_node="de", a_ip=self.ips["ir"][0], b_ip=self.ips["de"][0],
                   transport="ws", cdn_carrier="http", http_direct_return=True, ws_pool=True, ws_edge_ips=ips,
                   ws_edge_snis=["cdn.example.org"], port=25303, id=1, server_side="a")
        self.assertTrue(p.API["create-tunnel"](req)["ok"])
        link, = p.load_links()
        for action in ("edit-link", "rebuild-link"):
            self.assertTrue(p.API[action](dict(type="core", id=link["id"]))["ok"])
            body = self.sent["de"]
            self.assertEqual((body["peer_ip"], body["ws_edge_ips"]), (self.ips["ir"][0], ips))
            self.assertTrue(body["http_direct_return"])
        path = p._direction_path(link)
        self.assertEqual((path["a_carrier"], path["b_carrier"]), ("HTTP · مستقیم", "HTTP · CDN"))

    def test_save_maintains_one_tunnel_and_rebuilds_both_roles(self):
        req = dict(type="core", a_node="ir", b_node="de", a_ip=self.ips["ir"][0], b_ip=self.ips["de"][0],
                   transport="ws", cdn_carrier="http", http_direct_return=True, ws_tls=True, port=25303,
                   ws_host="cdn.example.org", edge_ip="203.0.113.10", ws_path="/test", id=1, server_side="a")
        self.assertTrue(p.API["create-tunnel"](req)["ok"])
        link, = p.load_links()
        for side in ("a", "b"):
            self.assertTrue(p.API["edit-link"](dict(type="core", id=link["id"], server_side=side))["ok"])
            before = self.sent.copy()
            self.sent.clear()
            self.assertTrue(p.API["rebuild-link"](dict(type="core", id=link["id"]))["ok"])
            for nid in ("ir", "de"):
                role = "server" if (nid == "ir") == (side == "a") else "client"
                for body in (before[nid], self.sent[nid]):
                    self.assertEqual((body["name"], body["role"], body["http_direct_return"]), ("core1", role, True))
                    self.assertEqual(body["port"], 25303)
                    self.assertEqual(body["edge_ip"], req["edge_ip"])
            self.assertEqual(len(p.load_links()), 1)
        with self.assertRaises(p.Bad):
            p.API["edit-link"](dict(type="core", id=link["id"], cipher="none"))
        for change in (dict(http_direct_return=False), dict(http_direct_return=True), dict(cdn_carrier="ws")):
            p.API["edit-link"](dict(type="core", id=link["id"], **change))
            self.assertEqual(bool(p.get_link(link["id"]).get("http_direct_return")), change.get("http_direct_return", False))
            self.assertEqual(bool(self.sent["ir"].get("http_direct_return")), change.get("http_direct_return", False))
