from copy import deepcopy
from unittest.mock import patch

from test_directional import p
from test_raw_addresses import CoreTunnelFixture


class HttpDirectReturn(CoreTunnelFixture):
    def test_chunked_upload_worker_default_and_override_survive_rebuild(self):
        request = dict(type="core", a_node="ir", b_node="de", transport="ws", ws_tls=True,
                       port=25303, id=1, server_side="b", ws_host="cdn.example.org",
                       edge_ip="203.0.113.10", cdn_carrier="http", cdn_uplink="chunked", cdn_downlink="stream")
        self.assertTrue(p.API["create-tunnel"](request)["ok"])
        link, = p.load_links()
        ref = dict(type="core", id=link["id"])
        for workers in (48, 4):
            if workers == 4:
                self.assertTrue(p.API["edit-link"](dict(ref, http_up_workers=workers))["ok"])
            self.assertEqual(p.get_link(ref["id"])["http_up_workers"], workers)
            for action in (None, "rebuild-link"):
                if action:
                    self.sent.clear()
                    self.assertTrue(p.API[action](ref)["ok"])
                self.assertEqual([self.sent[n]["http_up_workers"] for n in ("de", "ir")], [workers] * 2)

    def test_only_applicable_flow_fields_reach_each_tunnel_lifecycle(self):
        values = dict(http_up_workers=12, http_up_batch_kb=32, http_up_rate=80, http_streams=3)
        req = dict(type="core", a_node="ir", b_node="de", a_ip=self.ips["ir"][0], b_ip=self.ips["de"][0],
                   transport="ws", ws_tls=True, port=25303, id=1, server_side="b",
                   ws_host="cdn.example.org", edge_ip="203.0.113.10")
        ref = None
        for carrier in ("http", "grpc", "ws"):
            for up in ("direct", "stream", "chunked"):
                for down in ("direct", "stream", "chunked"):
                    with self.subTest(carrier=carrier, up=up, down=down):
                        expected = values if carrier == "http" else {"http_streams": 3} if carrier == "grpc" else {}
                        if up == "chunked":
                            expected = {**expected, **{k: v for k, v in values.items() if k != "http_streams"}}
                        if (up, down) == ("direct", "chunked"):
                            expected = {}
                        route = dict(cdn_carrier=carrier, cdn_uplink=up, cdn_downlink=down, **expected)
                        if ref is None:
                            self.assertTrue(p.API["create-tunnel"]({**req, **route})["ok"])
                            ref = dict(type="core", id=p.load_links()[0]["id"])
                        else:
                            self.assertTrue(p.API["edit-link"]({**ref, **route})["ok"])
                        for row in (p.get_link(ref["id"]), *self.sent.values()):
                            self.assertEqual({k: row[k] for k in values if k in row}, expected)
                        self.sent.clear()
                        self.assertTrue(p.API["rebuild-link"](ref)["ok"])
                        self.assertEqual(set(self.sent), {"ir", "de"})
                        for row in self.sent.values():
                            self.assertEqual({k: row[k] for k in values if k in row}, expected)
                        for key in values.keys() - expected.keys():
                            with self.assertRaises(p.Bad) as err:
                                p.API["edit-link"]({**ref, key: values[key]})
                            self.assertEqual(err.exception.code, "inactive_http_field")

    def test_upload_sender_survives_create_edit_rebuild_and_role_swap(self):
        for index, carrier in enumerate(("http", "ws", "grpc")):
            for pool in (False, True):
                req = dict(type="core", a_node="ir", b_node="de", a_ip=self.ips["ir"][0], b_ip=self.ips["de"][0],
                           id=1 + index * 2 + int(pool), server_side="b", transport="ws", cdn_carrier=carrier, ws_tls=True,
                           port=25303 + index * 2 + int(pool), ws_host="cdn.example.org", edge_ip="203.0.113.20:443",
                           http_direct_return=True, http_direct_upload=True)
                if pool:
                    req.update(ws_pool=True, ws_edge_ips=["203.0.113.20:443", "203.0.113.21:443"],
                               ws_edge_snis=["cdn.example.org"])
                self.assertTrue(p.API["create-tunnel"](req)["ok"])
                link = next(l for l in p.load_links() if l["port"] == req["port"])
                ref = dict(type="core", id=link["id"])
                for side, enabled, mode in (("b", True, None), ("a", True, "stream"), ("b", True, "chunked"), ("b", False, None)):
                    if mode or not enabled:
                        self.assertTrue(p.API["edit-link"](dict(ref, server_side=side, http_direct_upload=enabled, cdn_download_mode=mode))["ok"])
                    path = p._direction_path(p.get_link(link["id"]))
                    direct_a = (side == "a") != enabled
                    self.assertEqual(path["a_carrier"], carrier.upper() + (" · مستقیم" if direct_a else " · CDN"))
                    initial = deepcopy(self.sent)
                    self.assertTrue(p.API["rebuild-link"](ref)["ok"])
                    for nid in ("ir", "de"):
                        for body in (initial[nid], self.sent[nid]):
                            self.assertEqual(body.get("cdn_carrier", "ws"), carrier)
                            expected = (mode or ("chunked" if carrier == "http" else "stream")) if enabled else None
                            self.assertEqual(body.get("cdn_download_mode"), expected)
                            self.assertEqual(p.get_link(link["id"]).get("cdn_download_mode"), expected)
                            self.assertTrue(body["http_direct_return"])
                            self.assertEqual(bool(body.get("http_direct_upload")), enabled)

    @patch.object(p, "_fetch_ech", return_value="AQID")
    def test_direction_methods_survive_create_edit_and_rebuild(self, _):
        for i, carrier in enumerate(("http", "ws", "grpc")):
            for pool in (False, True):
                req = dict(type="core", a_node="ir", b_node="de", a_ip=self.ips["ir"][0], b_ip=self.ips["de"][0],
                           id=1 + i * 2 + int(pool), port=25303 + i * 2 + int(pool), transport="ws", cdn_carrier=carrier,
                           server_side="b", ws_host="cdn.example.org", edge_ip="203.0.113.1:443", ws_tls=True,
                           cdn_uplink="chunked", cdn_downlink="direct")
                if pool:
                    req.update(ws_pool=True, ws_edge_ips=["203.0.113.1:443", "203.0.113.2:443"], ws_edge_snis=["cdn.example.org"])
                self.assertTrue(p.API["create-tunnel"](req)["ok"])
                link = next(item for item in p.load_links() if item["port"] == req["port"])
                ref = dict(type="core", id=link["id"])
                for ech in (False, True):
                    for up in ("stream", "chunked", "direct"):
                        for down in ("stream", "chunked", "direct"):
                            self.assertTrue(p.API["edit-link"](dict(ref, cdn_uplink=up, cdn_downlink=down, ech=ech))["ok"])
                            expected = (up, down) if (up, down) != ("stream", "stream") else (None, None)
                            actual = lambda b: (b.get("cdn_uplink"), b.get("cdn_downlink"))
                            self.assertEqual(actual(p.get_link(ref["id"])), expected)
                            self.assertEqual({k:actual(b) for k,b in self.sent.items()}, {"ir":expected,"de":expected})
                            self.sent.clear()
                            self.assertTrue(p.API["rebuild-link"](ref)["ok"])
                            self.assertEqual({k:actual(b) for k,b in self.sent.items()}, {"ir":expected,"de":expected})

    def test_direct_only_needs_no_cdn_hostname_or_ech_lookup(self):
        for i, carrier in enumerate(("http", "ws", "grpc"), 1):
            req = dict(type="core", a_node="ir", b_node="de", a_ip=self.ips["ir"][0], b_ip=self.ips["de"][0],
                       id=i, port=25000 + i, transport="ws", cdn_carrier=carrier, server_side="b",
                       cdn_uplink="direct", cdn_downlink="direct", ech=True, ws_tls=True)
            with patch.object(p, "_fetch_ech", side_effect=AssertionError("direct route used DNS")):
                self.assertTrue(p.API["create-tunnel"](req)["ok"])
                link = next(row for row in p.load_links() if row["port"] == req["port"])
                self.assertTrue(p.API["rebuild-link"](dict(id=link["id"], type="core"))["ok"])
                self.assertIsNone(p._ech_link_hosts(link))
                for body in self.sent.values():
                    self.assertEqual((body["cdn_uplink"], body["cdn_downlink"]), ("direct", "direct"))
                    self.assertFalse(body.get("ws_ech"))

    def test_managed_grpc_split_checks_each_cloudflare_edge_port(self):
        edges = ["203.0.113.1:443", "203.0.113.2:2053"]
        extra = dict(cdn_carrier="grpc", ws_tls=True, http_direct_return=True, ws_edge_ips=edges)
        wants = [dict(provider="cf", host="edge.example.org")]
        with patch.object(p, "_cdn_host_user", return_value=None):
            with self.assertRaises(p.Bad):
                p._cdn_check(wants, extra, "8.8.8.8", None)
            for carrier in ("ws", "http"):
                p._cdn_check(wants, dict(extra, cdn_carrier=carrier), "8.8.8.8", None)
            p._cdn_check(wants, dict(extra, ws_edge_ip_groups={edges[1]: "ar"}), "8.8.8.8", None)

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

    def test_parallel_upload_limit_survives_create_edit_and_rebuild(self):
        req = dict(type="core", a_node="ir", b_node="de", a_ip=self.ips["ir"][0], b_ip=self.ips["de"][0],
                   transport="ws", cdn_carrier="http", http_direct_return=True, ws_tls=True, port=25303,
                   ws_host="cdn.example.org", edge_ip="203.0.113.10", ws_path="/test", id=1, server_side="a",
                   http_up_workers=96)
        self.assertTrue(p.API["create-tunnel"](req)["ok"])
        link, = p.load_links()
        ref = dict(type="core", id=link["id"])
        self.assertEqual(self.sent["de"]["http_up_workers"], 96)
        self.assertTrue(p.API["edit-link"](dict(ref, http_up_workers=95))["ok"])
        self.assertEqual(self.sent["de"]["http_up_workers"], 95)
        self.sent.clear()
        self.assertTrue(p.API["rebuild-link"](ref)["ok"])
        self.assertEqual(self.sent["de"]["http_up_workers"], 95)
        with self.assertRaises(p.Bad):
            p.API["edit-link"](dict(ref, http_up_workers=97))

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
            self.assertEqual(bool(p.get_link(link["id"]).get("http_direct_return")), change.get("http_direct_return", True))
            self.assertEqual(bool(self.sent["ir"].get("http_direct_return")), change.get("http_direct_return", True))

    def test_managed_split_moves_only_its_host_to_full_and_reconciles_origin_port(self):
        host, other, zone = "split.example.org", "web.example.org", "example.org"
        groups = {
            p._CF_CONFIG: {p._CF_SSL_REF: p._cf_ssl_body({host, other})},
            p._CF_ORIGIN: {},
        }
        def cf(cred, method, path, body=None, **kw):
            parts = path.split("/")
            if method == "GET" and "phases" in parts:
                phase = parts[-2]
            else:
                phase = parts[parts.index("rulesets") + 1]
            rules = groups[phase]
            if method in ("PATCH", "POST"):
                rules[body["ref"]] = deepcopy(body)
            elif method == "DELETE":
                del rules[parts[-1]]
            else:
                self.assertEqual(method, "GET")
            return {"result": {"id": phase, "rules": [dict(deepcopy(v), id=k) for k, v in rules.items()]}}

        self.ips["ir"] = ["93.184.216.34"]
        ip = self.ips["ir"][0]
        p._M.cdn_hosts[host] = dict(provider="cf", host=host, zone=zone, zone_id="z", record_id="d", ssl=True, link="")
        http_api = dict(_cf=cf, _cdn_cred=lambda pr: {"prov": pr},
                        _cdn_zone=lambda c, z: {"id": "z", "name": z, "plan": "free", "ns": []},
                        _cdn_records=lambda *a: [dict(id="d", type="A", content=ip, proxied=True)])
        with patch.multiple(p, **http_api):
            req = dict(type="core", a_node="ir", b_node="de", a_ip=ip, b_ip=self.ips["de"][0], id=13,
                       server_side="a", transport="ws", cdn_carrier="http", ws_tls=True, http_direct_return=True,
                       cdn=dict(provider="cf", zone=zone, label="split"), edge_ip="203.0.113.1:2053", port=25303)
            self.assertTrue(p.API["create-tunnel"](req)["ok"])
            link, = p.load_links()
            ref = {"type": "core", "id": link["id"]}
            for step in ("created", "rebuild-link", "edit-link"):
                if step != "created":
                    if step == "rebuild-link":
                        groups[p._CF_ORIGIN].clear()
                    self.assertTrue(p.API[step](ref)["ok"])
                state = p.get_link(link["id"])["cdn"]
                self.assertTrue(state["ok"], state["error"])
                self.assertEqual(state["applied"]["ssl_ref"], p._CF_FULL_REF)
                self.assertEqual({k: p._cf_hosts(v) for k, v in groups[p._CF_CONFIG].items()},
                                 {p._CF_FULL_REF: {host}, p._CF_SSL_REF: {other}})
                self.assertEqual(groups[p._CF_CONFIG][p._CF_FULL_REF]["action_parameters"], {"ssl": "full"})
                self.assertEqual(groups[p._CF_ORIGIN]["tnl_p25303"]["action_parameters"], {"origin": {"port": 25303}})
                for node in ("de", "ir"):
                    self.assertEqual(self.sent[node]["port"], 25303)
                    self.assertTrue(self.sent[node]["http_direct_return"])
            self.assertTrue(p.API["edit-link"](dict(ref, http_direct_return=False, edge_ip="203.0.113.1:443"))["ok"])
            self.assertEqual(set(groups[p._CF_CONFIG]), {p._CF_SSL_REF})
            self.assertEqual(p._cf_hosts(groups[p._CF_CONFIG][p._CF_SSL_REF]), {host, other})
            self.assertNotIn("http_direct_return", self.sent["de"])
            with patch.object(p, "_cdn_ssl_mode", return_value="zone"), patch.object(
                    p, "_cf_setting", side_effect=lambda cred, zid, name, **_: {"ssl": "flexible", "ssl_automatic_mode": "custom"}[name]):
                self.assertTrue(p.API["edit-link"](dict(ref, http_direct_return=True, port=80, edge_ip="203.0.113.1:2053"))["ok"])
                self.assertEqual(groups[p._CF_ORIGIN]["tnl_p80"]["action_parameters"], {"origin": {"port": 80}})
                self.assertEqual(p._cf_hosts(groups[p._CF_CONFIG][p._CF_FULL_REF]), {host})
                self.assertEqual(p._cf_hosts(groups[p._CF_CONFIG][p._CF_SSL_REF]), {other})
                self.assertTrue(p.API["edit-link"](dict(ref, http_direct_return=False, edge_ip="203.0.113.1:443"))["ok"])
                self.assertTrue(p.get_link(link["id"])["cdn"]["ok"])
                self.assertNotIn(p._CF_FULL_REF, groups[p._CF_CONFIG])
                self.assertFalse(groups[p._CF_ORIGIN])
