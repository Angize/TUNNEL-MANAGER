import importlib.util
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location("central", Path(__file__).with_name("tnl-central.py"))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class FleetTraffic(unittest.TestCase):
    def setUp(self):
        self.rows = {}
        self.redis = Mock()
        self.redis.hset.side_effect = lambda key, mapping: self.rows.update(mapping)
        self.redis.hgetall.side_effect = lambda key: dict(self.rows) if key == p.K_TRAFFIC else {}
        self.redis.scan_iter.return_value = []
        self.redis.pipeline.return_value.execute.return_value = []
        self.nodes = [dict(id=i, name=i, host="192.0.2.1") for i in ("a", "b")]
        mirror = p._Mirror()
        mirror.loaded = True
        mirror.settings = p.settings_full({})
        for obj, attr, value in ((p, "_M", mirror), (p._NODES, "snap", p._Snap(self.nodes)),
                                 (p, "_tf", {}), (p, "_tf_flushed", {}), (p, "_bw", {}),
                                 (p, "_redis", lambda: self.redis), (p, "_ev_badge", lambda _: (0, "0-0", 0))):
            handle = patch.object(obj, attr, value)
            handle.start()
            self.addCleanup(handle.stop)
        for nid in ("a", "b"):
            self.sample(nid, 1, 0)
            self.sample(nid, 2, 100)

    def sample(self, nid, t, n):
        p._tf_ingest(nid, {"_node": [n, n * 2], "core1": [n, n], "pf:test": [n, n]}, t, t)

    def summary(self):
        s = p.api_summary({})
        return tuple(s["fleet_" + kind] for kind in ("rx_total", "tx_total", "rx_bps", "tx_bps"))

    def test_dashboard_reset_survives_restart_and_counts_new_samples(self):
        old = self.summary()
        self.assertEqual(old, (200, 400, 1600, 3200))
        self.assertTrue(p.api_traffic_reset({"fleet": True})["ok"])
        self.assertEqual(self.summary(), (0, 0, *old[2:]))
        self.assertEqual(p._tf_node_view("a")["rx_total"], 100)
        self.assertEqual(p._tf_read("a")["core1"]["crx"], 100)
        self.assertEqual(p._tf_read("a")["pf:test"]["ctx"], 100)
        p._tf.clear()
        p._stats_boot()
        self.assertEqual(self.summary(), (0, 0, 0, 0))
        self.assertEqual(set(p._tf_read("a")), {"_node", "core1", "pf:test"})
        self.sample("a", 3, 100)
        self.sample("a", 4, 115)
        self.sample("b", 3, 100)
        self.sample("b", 4, 130)
        self.assertEqual(self.summary()[:2], (45, 90))
        with patch.object(p, "get_link", return_value=dict(name="core1", a_node="a", b_node="b")):
            p.api_traffic_reset({"id": "l"})
        self.assertEqual(self.summary()[:2], (45, 90))
        p.api_traffic_reset({"node": "a"})
        self.assertEqual(self.summary()[:2], (30, 60))
        self.sample("a", 5, 120)
        self.assertEqual(self.summary()[:2], (35, 70))
        p.api_traffic_reset({"fleet": True})
        self.assertEqual(self.summary()[:2], (0, 0))
        self.assertEqual(p._tf_node_view("a")["rx_total"], 5)

    def test_failed_fleet_reset_preserves_previous_totals_and_can_be_retried(self):
        old = self.summary()
        with self.assertRaises(p.Bad):
            p.api_traffic_reset({"fleet": True, "node": "a"})
        self.assertEqual(self.summary(), old)
        with patch.object(self.redis, "hset", side_effect=OSError):
            with self.assertRaises(OSError):
                p.api_traffic_reset({"fleet": True})
        self.assertEqual(self.summary(), old)
        p.api_traffic_reset({"fleet": True})
        self.assertEqual(self.summary(), (0, 0, *old[2:]))
