import unittest
from unittest.mock import patch

from test_directional import p


class EventText(unittest.TestCase):
    def test_rehandshake_warning_and_filter_describe_a_reconnect_attempt(self):
        labels = {kind: label for kind, _, label in p.API["ui-config"]({})["ev_types"]}
        event = {"ts": 100, "seq": 1, "kind": "down", "code": "rehandshake", "detail": "raw"}
        with patch.object(p, "_ev_state", {"evseq": {}, "core_down": {}}), patch.object(p, "log_event") as log:
            p._ingest_core_events("link1", "cli", "core38", [event])
        log.assert_called_once_with("warn", "rehandshake", "تونل «core38» در حال اتصال دوباره به نود مقابل است", "", ts=100)
        self.assertEqual(labels["rehandshake"], "تلاش برای اتصال دوباره به نود مقابل")
