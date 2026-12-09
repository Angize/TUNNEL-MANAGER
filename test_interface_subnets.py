from test_raw_addresses import CoreTunnelFixture, p


class InterfaceSubnets(CoreTunnelFixture):
    def rpc(self, node, op, method, body=None, timeout=None):
        reply = super().rpc(node, op, method, body, timeout)
        if op == "ping" and node["id"] == "de":
            reply["addrs"] = self.addrs
        return reply

    def test_create_edit_and_rebuild_compare_networks_on_other_interfaces(self):
        cidr = "172.16.8.0/24"
        request = dict(type="core", a_node="ir", b_node="de", id=1, server_side="b", subnet=cidr)
        for action in ("create-tunnel", "edit-link", "rebuild-link"):
            for collision in ("172.16.0.1/16", "172.16.8.129/25", "172.16.8.8"):
                self.addrs = {"eth1": [collision]}
                with self.subTest(action=action, collision=collision), self.assertRaises(p.Bad) as err:
                    p.API[action](request)
                self.assertEqual(err.exception.code, "subnet_on_iface")
            self.addrs = {"core1": ["172.16.8.1/24"], "eth1": ["172.16.9.2/24", "2001:db8::1/64"]}
            self.assertTrue(p.API[action](request)["ok"])
            link, = p.load_links()
            request = dict(type="core", id=link["id"])
