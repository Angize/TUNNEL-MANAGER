from test_raw_addresses import CoreTunnelFixture, p


class TunnelInputs(CoreTunnelFixture):
    def test_create_and_edit_validate_worker_counts_and_fec_for_the_selected_transport(self):
        base = dict(type="core", a_node="ir", b_node="de", id=1, transport="tcp", server_side="b")
        for stage in ("create-tunnel", "edit-link"):
            if stage == "edit-link":
                self.assertTrue(p.API["create-tunnel"](dict(base, a_workers=8, b_workers=1))["ok"])
                link, = p.load_links()
                base = dict(type="core", id=link["id"])
            self.sent.clear()
            for field in ("a_workers", "b_workers"):
                for value in (0, 9, True, 2.9, "", None):
                    with self.subTest(stage=stage, field=field, value=value), self.assertRaises(p.Bad) as error:
                        p.API[stage](dict(base, **{field: value}))
                    self.assertEqual(error.exception.code, "bad_workers")
            for values in ({"fec": True}, {"fec_data": 16}, {"fec_parity": 4}):
                with self.subTest(stage=stage, values=values), self.assertRaises(p.Bad) as error:
                    p.API[stage](dict(base, **values))
                self.assertEqual(error.exception.code, "bad_fec")
            self.assertFalse(self.sent)
        self.assertTrue(p.API["edit-link"](dict(base, transport="udp", fec=True, a_workers=1, b_workers=1))["ok"])
        self.assertTrue(all(row["fec"] for row in self.sent.values()))
        self.assertTrue(p.API["edit-link"](dict(base, transport="tcp"))["ok"])
        self.assertTrue(all("fec" not in row for row in self.sent.values()))
