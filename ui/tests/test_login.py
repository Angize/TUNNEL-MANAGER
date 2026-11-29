"""Browser tests against the built UI and the panel's login and session handlers."""

import importlib.util
import os
import secrets
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright


UI = Path(__file__).resolve().parents[1]


class PanelLogin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("panel", UI.parent / "tnl-central.py")
        panel = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(panel)
        panel.UI_DIR = str(Path(os.environ.get("TNL_TEST_DIST", UI / "dist")))
        cls.config = panel.api_ui_config({})
        cls.username = "اپراتور"
        cls.password = " " + secrets.token_hex(12) + " "
        salt, digest = panel.hash_password(cls.password)
        events = patch.object(panel, "log_event")
        events.start()
        cls.addClassCleanup(events.stop)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), panel.Handler)
        cls.server.conf = {"user": cls.username, "salt": salt, "hash": digest, "secret": secrets.token_hex(32)}
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.server.shutdown)
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}/"
        runtime = sync_playwright().start()
        cls.addClassCleanup(runtime.stop)
        cls.browser = runtime.chromium.launch(executable_path=os.environ.get("TNL_TEST_CHROMIUM"))
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page(viewport={"width": 375, "height": 812}, reduced_motion="reduce")
        self.addCleanup(self.page.close)
        # Only the login, session and static asset routes are under test.
        self.page.route("**/api/**", lambda route: route.continue_() if route.request.url.endswith("/api/login")
                        else route.fulfill(status=503, json={"error": "دادهٔ آزمایشی در دسترس نیست"}))
        self.page.goto(self.origin)
        self.user = self.page.get_by_label("نام کاربری", exact=True)
        self.password_field = self.page.get_by_label("رمز عبور", exact=True)

    def test_both_fields_and_submit_share_one_card_at_all_viewport_sizes(self):
        self.page.evaluate("document.fonts.ready")
        form = self.page.locator("#login")
        submit = form.get_by_role("button", name="ورود به پنل")
        expect(self.user).to_have_attribute("autocomplete", "username")
        expect(self.password_field).to_have_attribute("autocomplete", "current-password")
        for width, height in ((320, 568), (393, 851), (844, 390), (1280, 812)):
            with self.subTest(width=width):
                self.page.set_viewport_size({"width": width, "height": height})
                card = self.page.get_by_role("main").bounding_box()
                title = self.page.get_by_role("heading", name="ورود به پنل").bounding_box()
                icon = self.page.locator("#seal").bounding_box()
                self.assertLess(title["x"] + title["width"], icon["x"])
                self.assertAlmostEqual(title["y"] + title["height"] / 2, icon["y"] + icon["height"] / 2, delta=1)
                bottom = icon["y"] + icon["height"]
                for control in (self.user, self.password_field, submit):
                    expect(control).to_be_visible()
                    box = control.bounding_box()
                    self.assertGreater(box["y"], bottom)
                    self.assertGreaterEqual(box["x"], card["x"])
                    self.assertLessEqual(box["x"] + box["width"], card["x"] + card["width"])
                    bottom = box["y"] + box["height"]
                self.assertLess(bottom, card["y"] + card["height"])
                self.assertEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
        self.user.focus()
        self.page.keyboard.press("Tab")
        expect(self.password_field).to_be_focused()

    def test_mobile_taps_and_autofill_preserve_the_login_surfaces(self):
        with self.browser.new_context(viewport={"width": 393, "height": 851}, has_touch=True,
                                      is_mobile=True, reduced_motion="reduce") as context:
            page = context.new_page()
            page.goto(self.origin)
            page.evaluate("document.fonts.ready")
            # Sample autofill paint against a uniform backdrop to exclude subpixel sky compositing.
            page.add_style_tag(content=".orbital-sky { background: var(--page) } .orbital-sky > * { visibility: hidden }")
            devtools = context.new_cdp_session(page)
            devtools.send("DOM.enable")
            devtools.send("CSS.enable")
            root = devtools.send("DOM.getDocument")["root"]["nodeId"]
            for theme in ("light", "dark"):
                if theme == "dark":
                    page.locator("#themeControl").tap()
                for name in ("username", "password"):
                    field = page.locator("#" + name)
                    field.fill("123456")
                    node = devtools.send("DOM.querySelector", {"nodeId": root, "selector": "#" + name})["nodeId"]
                    bounds = field.bounding_box()
                    # Sample the empty part of the input, away from the text and caret.
                    sample = {"x": int(bounds["x"] + bounds["width"] / 2), "y": int(bounds["y"]) + 12,
                              "width": 12, "height": 6}
                    ordinary = page.screenshot(clip=sample, caret="hide")
                    devtools.send("CSS.forcePseudoState", {"nodeId": node, "forcedPseudoClasses": ["autofill"]})
                    self.assertTrue(field.evaluate("el => el.matches(':autofill')"))
                    self.assertEqual(page.screenshot(clip=sample, caret="hide"), ordinary, (theme, name))
                    devtools.send("CSS.forcePseudoState", {"nodeId": node, "forcedPseudoClasses": []})
                for selector in ("#themeControl", "#eye", "#password", "#action"):
                    color = page.locator(selector).evaluate("el => getComputedStyle(el).webkitTapHighlightColor")
                    self.assertEqual(color, "rgba(0, 0, 0, 0)")
                page.locator("#eye").tap()
                expect(page.locator("#password")).to_have_attribute("type", "text")
                page.get_by_role("button", name="ورود به پنل").tap()
                expect(page.get_by_role("alert")).to_have_text("نام کاربری یا رمز اشتباه است")
                expect(page.locator("#action")).to_have_css("filter", "none")

    def test_login_and_dashboard_keep_the_viewport_fixed_during_zoom_gestures(self):
        with self.browser.new_context(viewport={"width": 393, "height": 851}, is_mobile=True,
                                      has_touch=True, reduced_motion="reduce") as context:
            page = context.new_page()
            page.route("**/api/**", lambda route: route.continue_() if route.request.url.endswith("/api/login")
                       else route.fulfill(status=503, json={}))
            page.goto(self.origin)
            devtools = context.new_cdp_session(page)

            def check_zoom():
                for gaps in (range(20, 101, 10), range(100, 19, -10)):
                    for i, gap in enumerate(gaps):
                        points = [{"x": 170 - gap, "y": 310, "id": 1}, {"x": 170 + gap, "y": 310, "id": 2}]
                        devtools.send("Input.dispatchTouchEvent", {"type": "touchStart" if i == 0 else "touchMove",
                                                                  "touchPoints": points})
                    devtools.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
                    self.assertEqual(page.evaluate("visualViewport.scale"), 1)
                page.touchscreen.tap(100, 180)
                page.touchscreen.tap(100, 180)
                self.assertEqual(page.evaluate("visualViewport.scale"), 1)
                page.evaluate("""() => {
                    window.zoomListener?.abort()
                    window.zoomListener = new AbortController()
                    window.keys = []
                    window.addEventListener('keydown', event => {
                        if (!['Control', 'Meta'].includes(event.key)) keys.push(event.defaultPrevented)
                    }, {signal: window.zoomListener.signal})
                }""")
                for key in ("Control+Equal", "Control+Minus", "Meta+NumpadAdd", "ArrowDown"):
                    page.keyboard.press(key)
                self.assertEqual(page.evaluate("keys"), [True, True, True, False])
                for modified in (True, False):
                    prevented = page.evaluate("""ctrlKey => !document.body.dispatchEvent(new WheelEvent(
                        'wheel', {ctrlKey, deltaY: 100, bubbles: true, cancelable: true}))""", modified)
                    self.assertEqual(prevented, modified)

            check_zoom()
            page.get_by_label("نام کاربری", exact=True).fill(self.username)
            page.get_by_label("رمز عبور", exact=True).fill(self.password)
            page.get_by_role("button", name="ورود به پنل").tap()
            expect(page.locator("#loginLayer")).to_have_count(0)
            expect(page.locator("#root .loadfail button")).to_be_enabled()
            check_zoom()

    def test_retry_after_rejection_and_open_authenticated_dashboard_in_selected_theme(self):
        sent = []
        self.page.on("request", lambda req: sent.append(req.post_data_json) if req.url.endswith("/api/login") else None)
        expect(self.page).to_have_title("ورود به پنل")
        expect(self.page.locator(".orbital-sky canvas")).to_be_visible()
        expect(self.page.locator("#relayDot")).to_be_visible()
        expect(self.page.get_by_role("heading", name="ورود به پنل")).to_be_visible()
        self.page.get_by_role("button", name="نمایش تم تیره").click()
        self.page.reload()
        expect(self.page.locator("html")).to_have_class("dark")
        self.page.get_by_role("button", name="ورود به پنل").click()
        expect(self.user).to_be_focused()
        expect(self.user).to_have_attribute("aria-invalid", "true")
        expect(self.page.get_by_role("alert")).to_have_text("نام کاربری را وارد کنید.")
        self.user.fill("اشتباه")
        self.user.press("Enter")
        expect(self.password_field).to_be_focused()
        expect(self.password_field).to_have_attribute("aria-invalid", "true")
        expect(self.page.get_by_role("alert")).to_have_text("رمز عبور را وارد کنید.")
        self.assertEqual(sent, [])
        self.password_field.fill("wrong")
        self.page.get_by_role("button", name="نمایش رمز عبور").click()
        expect(self.password_field).to_have_attribute("type", "text")
        self.page.get_by_role("button", name="پنهان کردن رمز عبور").click()
        self.password_field.press("Enter")
        expect(self.page.get_by_role("alert")).to_have_text("نام کاربری یا رمز اشتباه است")
        expect(self.page.locator("#receipt")).to_have_attribute("inert", "")
        expect(self.page.locator("#root")).to_have_count(0)
        self.user.fill(self.username)
        expect(self.page.get_by_role("alert")).to_be_empty()
        expect(self.password_field).to_have_value("wrong")
        self.password_field.fill(self.password)
        with self.page.expect_response(lambda r: r.url == self.origin) as target:
            self.password_field.press("Enter")
        self.assertEqual(target.value.status, 200)
        expect(self.page.locator("#loginLayer")).to_have_count(0)
        expect(self.page.locator("#root .loadfail button")).to_be_enabled()
        expect(self.page.locator(".orbital-sky-panel #relayDot")).to_be_visible()
        expect(self.page.locator("html")).to_have_class("dark")
        self.assertTrue(any(c["name"] == "tnl_session" and c["httpOnly"] for c in self.page.context.cookies()))
        self.assertEqual(sent, [{"user": "اشتباه", "pass": "wrong"}, {"user": self.username, "pass": self.password}])

    def test_success_card_contains_the_entire_signed_in_username(self):
        cases = ((375, "itsMaMaD"), (320, "EdgeOperator" * 12), (1280, "اپراتور-تهران-Edge42" * 6))
        pending = []
        self.page.route("**/api/ui-config", lambda route: pending.append(route))
        for width, name in cases:
            with self.subTest(width=width, name=name), patch.dict(self.server.conf, user=name):
                self.page.context.clear_cookies()
                self.page.set_viewport_size({"width": width, "height": 812})
                self.page.goto(self.origin)
                self.page.evaluate("document.fonts.ready")
                self.user.fill(name)
                self.password_field.fill(self.password)
                with self.page.expect_request(lambda r: r.url.endswith("/api/ui-config")):
                    self.password_field.press("Enter")
                try:
                    account = self.page.locator("#accountName")
                    expect(account).to_have_text(name)
                    bounds = account.evaluate("""el => {
                        const detail = el.parentElement
                        const frame = document.querySelector('.surface').getBoundingClientRect()
                        const line = detail.getBoundingClientRect()
                        const range = document.createRange()
                        range.selectNodeContents(el)
                        const text = [...range.getClientRects()]
                        return {
                            overflow: detail.scrollWidth - detail.clientWidth,
                            inside: text.length > 0 && text.every(r => r.left >= line.left - 1 &&
                                r.right <= line.right + 1 && r.top >= frame.top && r.bottom <= frame.bottom),
                            onScreen: frame.left >= 0 && frame.right <= innerWidth
                        }
                    }""")
                    self.assertLessEqual(bounds["overflow"], 1)
                    self.assertTrue(bounds["inside"])
                    self.assertTrue(bounds["onScreen"])
                finally:
                    pending.pop().fulfill(status=503, json={})
                    expect(self.page.locator("#loginLayer")).to_have_count(0)

    def test_confirmed_login_waits_for_slow_overview_then_reveals_it_on_the_same_sky(self):
        self.page.emulate_media(reduced_motion="no-preference")
        self.page.set_viewport_size({"width": 1280, "height": 800})
        self.page.get_by_role("button", name="نمایش تم تیره").click()
        self.page.route("**/api/ui-config", lambda route: route.fulfill(json=self.config))
        held = []
        self.page.route("**/api/summary*", lambda route: held.append(route))
        sky = self.page.locator(".orbital-sky canvas").element_handle()
        self.user.fill(self.username)
        self.password_field.fill(self.password)
        self.password_field.press("Enter")
        receipt = self.page.locator("#receipt")
        expect(receipt).to_be_focused()
        expect(receipt.locator("bdi")).to_have_text(self.username)
        expect(self.password_field).to_have_value("")
        expect(self.page.locator("#root")).to_have_css("opacity", "0")
        expect(self.page.locator("#receiptDetail")).to_contain_text("در حال آماده‌سازی")
        self.assertTrue(held)
        self.assertLess(self.page.locator(".surface").bounding_box()["height"], 100)
        self.page.evaluate("""() => {
            window.arrival = []
            function record() {
                const layer = document.getElementById('loginLayer')
                const root = document.getElementById('root')
                arrival.push([Number(getComputedStyle(root).opacity), !!root.querySelector('.okpi'),
                              layer ? Number(getComputedStyle(layer).opacity) : 0])
                if (layer) requestAnimationFrame(record)
            }
            record()
        }""")
        for route in held:
            route.fulfill(json={"health_score": 100, "ev_seq": "0-0", "ui_interval": 30})
        expect(self.page.locator("#view h1")).to_be_focused()
        expect(self.page.locator("#root .okpi")).to_have_count(4)
        expect(self.page.locator("#loginLayer")).to_have_count(0)
        frames = self.page.evaluate("arrival")
        self.assertTrue(all(ready for opacity, ready, _ in frames if opacity > 0))
        self.assertTrue(any(0 < opacity < 1 and 0 < outgoing < 1 for opacity, _, outgoing in frames))
        self.assertTrue(self.page.locator(".orbital-sky-panel canvas").evaluate("(c, old) => c === old", sky))
        expect(self.page.locator("html")).to_have_class("dark")
        self.page.unroute("**/api/summary*")
        self.page.reload()
        expect(self.page.locator("#root .loadfail button")).to_be_enabled()
        expect(self.page.locator("#loginLayer")).to_have_count(0)

    def test_reduced_motion_enters_the_saved_nodes_page_with_inactive_tabs(self):
        self.page.evaluate("localStorage.setItem('tnl_page', 'nodes')")
        self.page.route("**/api/ui-config", lambda route: route.fulfill(json=self.config))
        held_nodes = []
        self.page.route("**/api/nodes?*", lambda route: held_nodes.append(route))
        held_proxies = []
        self.page.route("**/api/proxies", lambda route: held_proxies.append(route))
        self.user.fill(self.username)
        self.password_field.fill(self.password)
        with self.page.expect_request(lambda req: "/api/nodes?" in req.url):
            self.password_field.press("Enter")
        expect(self.page.locator("#receipt")).to_be_focused()
        expect(self.page.locator(".check-stroke")).to_have_css("stroke-dashoffset", "0px")
        for route in held_nodes:
            route.fulfill(json={"nodes": [], "uptime_window": 24})
        expect(self.page.locator("#view h1")).to_be_focused()
        expect(self.page.locator("#loginLayer")).to_have_count(0)
        expect(self.page.get_by_role("button", name="افزودن نود")).to_be_enabled()
        for route in held_proxies:
            route.fulfill(json={"proxies": []})

    def test_failed_bundle_load_opens_the_authenticated_page_without_another_login(self):
        attempts = []
        posts = []
        self.page.on("request", lambda req: posts.append(req.url) if req.url.endswith("/api/login") else None)

        def script(route):
            attempts.append(route.request.url)
            if len(attempts) == 1:
                route.abort()
            else:
                route.continue_()

        self.page.route("**/assets/index-*.js", script)
        self.user.fill(self.username)
        self.password_field.fill(self.password)
        with self.page.expect_response(lambda r: r.url == self.origin and r.request.is_navigation_request()) as nav:
            self.password_field.press("Enter")
        self.assertEqual(nav.value.status, 200)
        expect(self.page.locator("#root .loadfail button")).to_be_enabled()
        expect(self.page.locator("#loginLayer")).to_have_count(0)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(len(posts), 1)

    def test_password_glyph_matches_field_icon_and_keeps_its_touch_target(self):
        self.password_field.fill("نمونه")
        field_icon = self.page.locator("#passBox .field-glyph svg").bounding_box()
        for width in (393, 1280):
            self.page.set_viewport_size({"width": width, "height": 812})
            for name, pressed in (("نمایش رمز عبور", "false"), ("پنهان کردن رمز عبور", "true")):
                toggle = self.page.get_by_role("button", name=name)
                expect(toggle).to_have_attribute("aria-pressed", pressed)
                glyph = toggle.locator("svg").bounding_box()
                target = toggle.bounding_box()
                for dimension in ("width", "height"):
                    self.assertEqual(glyph[dimension], field_icon[dimension])
                    self.assertGreaterEqual(target[dimension], 44)
                toggle.click()
                expect(self.password_field).to_have_value("نمونه")
                expect(self.password_field).to_have_attribute("type", "text" if pressed == "false" else "password")

    def test_repeated_submit_sends_one_request_and_restores_controls_after_failure(self):
        pending = []
        self.page.route("**/api/login", lambda route: pending.append(route))
        self.user.fill(self.username)
        self.password_field.fill("unused")
        self.page.get_by_role("button", name="نمایش رمز عبور").click()
        self.password_field.press("Enter")
        action = self.page.get_by_role("button", name="در حال بررسی…")
        expect(action).to_be_disabled()
        expect(self.password_field).to_have_attribute("type", "password")
        expect(self.user).not_to_be_editable()
        expect(self.password_field).not_to_be_editable()
        self.page.locator("#login").evaluate("form => { form.requestSubmit(); form.requestSubmit() }")
        self.password_field.press("Enter")
        self.assertEqual(len(pending), 1)
        pending[0].fulfill(status=503, json={"error": "بعداً تلاش کنید."})
        expect(self.page.get_by_role("alert")).to_have_text("بعداً تلاش کنید.")
        expect(self.page.get_by_role("button", name="ورود به پنل")).to_be_enabled()
        expect(self.user).to_be_editable()
        expect(self.password_field).to_be_editable()

    def test_recover_from_network_error_and_show_server_wait_message(self):
        self.user.fill(self.username)
        self.password_field.fill("unused")
        self.page.route("**/api/login", lambda route: route.abort())
        self.password_field.press("Enter")
        expect(self.page.get_by_role("alert")).to_contain_text("ارتباط با پنل برقرار نشد")
        self.page.unroute("**/api/login")
        message = "تلاشِ زیاد — چند دقیقه صبر کن"
        self.page.route("**/api/login", lambda route: route.fulfill(status=429, json={"error": message}))
        self.password_field.press("Enter")
        expect(self.page.get_by_role("alert")).to_have_text(message)
        expect(self.page.get_by_role("button", name="ورود به پنل")).to_be_enabled()


if __name__ == "__main__":
    unittest.main()
