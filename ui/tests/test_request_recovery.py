"""Run after building ui, with Python Playwright and Chromium."""
import importlib.util
import os
import secrets
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright


class ReceiptStore(dict):
    def set(self, key, value, ex, nx=False):
        assert ex == 86400
        if nx and key in self:
            return False
        self[key] = value
        return True


class RequestRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ui = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("panel", ui.parent / "tnl-central.py")
        cls.panel = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.panel)
        cls.panel.UI_DIR = str(Path(os.environ.get("TNL_TEST_DIST", ui / "dist")))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), cls.panel.Handler)
        cls.server.conf = {"user": "tester", "secret": secrets.token_hex(32)}
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.server.shutdown)
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"
        runtime = sync_playwright().start()
        cls.addClassCleanup(runtime.stop)
        cls.browser = runtime.chromium.launch(executable_path=os.environ.get("TNL_TEST_CHROMIUM"))
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.store = ReceiptStore()
        if endpoint := os.environ.get("TNL_TEST_REDIS_URL"):
            import redis
            self.store = redis.Redis.from_url(endpoint, decode_responses=True)
            self.addCleanup(self.store.close)
        self.entered, self.release = threading.Event(), threading.Event()
        self.calls = []
        self.link = {"id": "39", "name": "native39", "a_node": "a", "b_node": "b",
                     "a_name": "east", "b_name": "west", "type": "gre", "subnet": "192.168.39.0/24", "tunnel_id": 39}
        self.patch("_redis", return_value=self.store)
        self.patch("get_link", return_value=self.link)
        self.patch("get_node", side_effect=lambda nid: {"id": nid, "name": nid})
        self.patch("node_call", side_effect=self.node_call)
        fixtures = {"summary": {"links": 1, "ui_interval": 30}, "readiness": {"ok": True},
                    "acts": {"acts": {}}, "portfw-list": {"portfw": []}, "nodes": {"nodes": []},
                    "install-batch": {"batch": ""}, "node-names": {"nodes": [
                        {"id": "a", "name": "east", "host": "192.0.2.1"},
                        {"id": "b", "name": "west", "host": "192.0.2.2"}]}}
        routes = {key: (lambda _, value=value: value) for key, value in fixtures.items()}
        routes["fleet"] = lambda d: {"links": [self.link] if d.get("kind") == "tunnels" else []}
        overrides = patch.dict(self.panel.API, routes)
        overrides.start()
        self.addCleanup(overrides.stop)
        self.page = self.browser.new_page(reduced_motion="reduce", viewport={"width": 393, "height": 851})
        self.addCleanup(self.page.close)
        self.addCleanup(self.release.set)
        self.token = self.panel.make_token(self.server.conf, "tester")
        self.page.context.add_cookies([{"name": "tnl_session", "value": self.token, "url": self.origin}])

    def patch(self, attr, **kwargs):
        mock = patch.object(self.panel, attr, **kwargs)
        self.addCleanup(mock.stop)
        return mock.start()

    def node_call(self, node, op, method, data, timeout):
        self.calls.append(data["mode"])
        if data["mode"] == "serve":
            return {"ok": True, "ip": "192.0.2.1", "port": 8000}
        self.entered.set()
        if not self.release.wait(10):
            raise ValueError("تست متوقف شد")
        return {"ok": True, "up_mbit": 13.5, "down_mbit": 24, "up_streams": 1, "down_streams": 1}

    def open_tunnel(self):
        self.page.goto(self.origin)
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").first.click()
        card = self.page.locator(".lpane:not([inert]) .card[data-rid]").first
        card.locator(".chead").click()
        return card

    def start_speed(self):
        self.open_tunnel().get_by_title("تستِ سرعتِ خودِ تونل").click()

    def assert_speed(self):
        row = self.page.locator(".request-result")
        expect(row).to_contain_text("تست سرعت تونل")
        expect(row).to_contain_text("ارسال 13.5 و دریافت 24")
        self.assertEqual(self.calls, ["serve", "run"])

    def test_reload_while_request_is_running_recovers_measured_speed(self):
        self.start_speed()
        self.assertTrue(self.entered.wait(5))
        self.page.reload()
        expect(self.page.locator(".request-result")).to_contain_text("در پنل در حال اجراست")
        self.release.set()
        self.assert_speed()

    def test_lost_response_and_a_second_reload_do_not_repeat_or_lose_result(self):
        self.release.set()
        def drop_response(route):
            self.assertEqual(route.fetch().status, 200)
            route.abort()
        self.page.route("**/api/link-speed", drop_response)
        self.start_speed()
        self.assert_speed()
        self.page.reload()
        self.assert_speed()
        self.page.locator(".request-result button").click()
        self.page.reload()
        expect(self.page.locator(".request-result")).to_have_count(0)

    def test_request_that_never_arrived_is_not_reported_as_running(self):
        self.page.route("**/api/link-speed", lambda route: route.abort())
        self.start_speed()
        self.page.reload()
        expect(self.page.locator(".request-result")).to_contain_text("رسیدی برای این درخواست ندارد")
        self.assertEqual(self.calls, [])

    def test_lost_check_reply_shows_both_measured_sides(self):
        client = self.page.request
        rid = secrets.token_hex(16)
        replies = [
            {"ok": True, "health": {"up": True, "alive": True, "rtt_ms": 18.5, "loss_pct": 0}},
            {"ok": False, "offline": True},
        ]
        with patch.object(self.panel, "node_call", side_effect=lambda node, *args, **kw: replies[node["id"] == "b"]):
            headers = {"X-Panel-Request": rid, "X-Requested-With": "tnl-central"}
            self.assertTrue(client.post(self.origin + "/api/check-link", headers=headers, data={"id": "39"}).ok)
        sides = client.get(self.origin + "/api/request-status?id=" + rid).json()["sides"]
        self.assertEqual(sides[0]["health"]["rtt_ms"], 18.5)
        self.assertTrue(sides[0]["health"]["alive"])
        self.assertFalse(sides[1]["online"])
        self.assertIsNone(sides[1]["health"])

    def test_authenticated_receipts_record_failures_deduplicate_and_exclude_secrets(self):
        client = self.page.request
        rid = secrets.token_hex(16)
        headers = {"X-Panel-Request": rid, "X-Requested-With": "tnl-central"}
        post = self.origin + "/api/api-token-new"
        status = self.origin + "/api/request-status?id=" + rid
        with patch.dict(self.panel.API, {"api-token-new": lambda d: {"ok": True, "token": "private-output"}}):
            self.assertTrue(client.post(post, headers=headers, data={"pass": "private-input"}).ok)
            self.assertEqual(client.post(post, headers=headers, data={}).status, 400)
        self.assertEqual(client.get(status).json(), {"state": "confirmed"})
        redis_key = self.panel._receipt_key(self.token, rid)
        self.assertNotIn("private-", self.store.get(redis_key))
        self.assertNotIn(self.token, redis_key)
        if hasattr(self.store, "ttl"):
            self.assertGreater(self.store.ttl(redis_key), 86300)
        def rejected(_):
            raise ValueError("درخواست رد شد")
        headers["X-Panel-Request"] = secrets.token_hex(16)
        with patch.dict(self.panel.API, {"settings-set": rejected}):
            self.assertEqual(client.post(self.origin + "/api/settings-set", headers=headers, data={}).status, 400)
        failure = client.get(self.origin + "/api/request-status?id=" + headers["X-Panel-Request"]).json()
        self.assertEqual(failure, {"state": "failed", "detail": "درخواست رد شد"})
        self.assertEqual(client.get(self.origin + "/api/request-status?id=invalid").status, 400)
        self.page.context.clear_cookies()
        self.assertEqual(client.get(status).status, 401)
        with patch.object(self.panel.time, "time", return_value=self.panel.time.time() + 2):
            other = self.panel.make_token(self.server.conf, "tester")
        self.page.context.add_cookies([{"name": "tnl_session", "value": other, "url": self.origin}])
        self.assertEqual(client.get(status).json(), {"state": "missing"})

    def test_job_receipts_follow_only_the_accepted_job_and_keep_its_terminal_result(self):
        cases = [
            ("update-agent", {"job": "j"}, "api_push_status", {"done": True, "nodes": {"n": {"state": "same"}}}, "done"),
            ("update-core", {"job": "j"}, "api_push_status", {"done": True, "nodes": {"n": {"state": "err"}}}, "failed"),
            ("node-install", {"job": "j"}, "api_node_install_status", {"done": True, "success": False}, "failed"),
            ("transfer-prepare", {"job": "j"}, "api_node_install_status", {"done": True, "success": True}, "done"),
            ("core-stage", {"job": "j"}, "api_core_stage_status", {"job": "other", "done": True}, "unknown"),
            ("core-stage", {"job": "j"}, "api_core_stage_status", {"job": "j", "done": True}, "done"),
            ("node-install-batch", {"batch": "j"}, "api_install_batch", {"done": True, "rows": [{"state": "stop"}]}, "partial"),
            ("transfer-run", {}, "api_node_install_status", {"transfer_done": True, "results": {"a": {"state": "done"}}}, "done"),
        ]
        for cmd, accepted, probe, final, expected in cases:
            with self.subTest(cmd=cmd, expected=expected):
                rid = secrets.token_hex(16)
                headers = {"X-Panel-Request": rid, "X-Requested-With": "tnl-central"}
                with patch.dict(self.panel.API, {cmd: lambda _: {"ok": True, **accepted}}):
                    self.assertTrue(self.page.request.post(self.origin + "/api/" + cmd, headers=headers, data={"job": "j"}).ok)
                url = self.origin + "/api/request-status?id=" + rid
                with patch.object(self.panel, probe, return_value=final) as read:
                    self.assertEqual(self.page.request.get(url).json()["state"], expected)
                    if expected != "unknown":
                        self.assertEqual(self.page.request.get(url).json()["state"], expected)
                        self.assertEqual(read.call_count, 1)

    def test_edit_form_does_not_announce_success_before_a_background_failure(self):
        def edit(_):
            def job(h):
                self.panel.act_step(h, "در حال اجرا", 1, 2)
                self.entered.set()
                self.release.wait(10)
                return {"ok": False, "error": "بازسازی ناموفق بود"}
            return self.panel.act_start("link:39", job)
        with patch.dict(self.panel.API, {"edit-link": edit}):
            self.open_tunnel().get_by_title("ویرایش").click()
            self.page.get_by_role("button", name="ذخیره و بازسازی").click()
            self.assertTrue(self.entered.wait(3))
            row = self.page.locator(".request-result")
            expect(row).to_contain_text("در پنل در حال اجراست")
            self.release.set()
            expect(row).to_contain_text("بازسازی ناموفق بود")

    def test_background_action_records_its_own_final_state_after_its_act_key_is_reused(self):
        rid = secrets.token_hex(16)
        def restart(_):
            def job(h):
                self.entered.set()
                self.release.wait(5)
                return {"ok": False, "error": "انجام نشد"}
            return self.panel.act_start("link:test", job)
        headers = {"X-Panel-Request": rid, "X-Requested-With": "tnl-central"}
        with patch.dict(self.panel.API, {"restart-link": restart}):
            response = self.page.request.post(self.origin + "/api/restart-link", headers=headers, data={})
        self.assertEqual(response.json()["act"], "link:test")
        self.assertTrue(self.entered.wait(5))
        self.release.set()
        self.page.goto(self.origin)
        self.page.wait_for_function("""async url => (await (await fetch(url)).json()).state === 'failed'""",
                                    arg="/api/request-status?id=" + rid)
        self.panel._act_open("link:test")
        receipt = self.page.request.get(self.origin + "/api/request-status?id=" + rid).json()
        self.assertEqual(receipt, {"state": "failed", "detail": "انجام نشد"})

    def test_missing_bulk_install_is_reported_as_unknown(self):
        def batch(d):
            if d.get("batch"):
                raise ValueError("ردیف نصب در پنل پیدا نشد")
            return {"batch": "j", "done": False, "rows": [{"state": "run", "name": "east", "host": "192.0.2.1"}]}
        with patch.dict(self.panel.API, {"install-batch": batch}):
            self.page.goto(self.origin)
            expect(self.page.locator("button.bfab")).to_contain_text("نتیجهٔ نصب گروهی نامشخص است")


if __name__ == "__main__":
    unittest.main()
