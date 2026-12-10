"""Run after npm run build with Python Playwright, Chromium and the panel's Python dependencies."""

import mimetypes
import os
import re
import sys
import threading
from unittest.mock import patch
from urllib.parse import parse_qs
import runpy
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


UI = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(UI.parent))
from test_operations import OperationHarness, p
DIST = Path(os.environ.get("TNL_TEST_DIST", UI / "dist"))
ORIGIN = "http://panel.test/"
RECEIVER_BUFFER_HINT = "از 43 کیلوبایت به بالا، بافر گیرنده از ۴ میبی‌بایت بزرگ‌تر می‌شود."


class ResponsivePanel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        panel = runpy.run_path(str(UI.parent / "tnl-central.py"))
        config = panel["api_ui_config"]({})
        nodes = [
            {"id": str(i), "name": f"node-{i}", "host": f"192.0.2.{i}", "online": False,
             "uptime": [100] * config["uptime_cells"], "uptime_pct": 100}
            for i in range(1, 7)
        ]
        cls.data = {
            "ui-config": config,
            "summary": {"nodes_total": len(nodes), "ev_seq": "0-0", "ui_interval": 30},
            "readiness": {"ok": True},
            "acts": {"acts": []},
            "operations": {"ok": True, "jobs": [], "latest": {}, "tuning": {}, "version": "0"},
            "nodes": {"nodes": nodes, "uptime_window": 24},
            "node-names": {"nodes": [
                {**node, "name": "long-datacenter-" + "q" * 36 + node["id"], "online": True}
                for node in nodes
            ]},
            "fleet": {"links": [], "total": 0},
            "portfw-list": {"portfw": [], "total": 0},
            "proxies": {"proxies": []},
            "settings": {**panel["settings_full"]({}), "tuning": config["tuning_defaults"]},
            "agent-info": {"none": True, "delivery": "push"},
            "core-versions": {"versions": [], "missing": [], "delivery": "push"},
            "push-status": {"idle": True, "done": True},
            "cdn": {"cdn": {"cf": {}, "ar": {}, "hosts": [], "edges": [], "fronts": []}},
            "cdn-edge": {"ok": True, "edges": []},
        }
        cls.runtime = sync_playwright().start()
        cls.addClassCleanup(cls.runtime.stop)
        cls.browser = cls.runtime.chromium.launch(executable_path=os.environ.get("TNL_TEST_CHROMIUM"))
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page(reduced_motion="reduce")
        self.addCleanup(self.page.close)
        self.page.route(ORIGIN + "**", self.serve)
        self.page.goto(ORIGIN)
        expect(self.page.locator(".gauges")).to_be_visible()
        self.page.evaluate("document.fonts.ready")

    def serve(self, route):
        path = urlsplit(route.request.url).path
        if path.startswith("/api/"):
            name = path[5:]
            if name in self.data:
                route.fulfill(json=self.data[name])
            else:
                route.fulfill(status=404, json={"error": name})
            return
        file = DIST / (path.lstrip("/") or "index.html")
        route.fulfill(path=file, content_type=mimetypes.guess_type(file)[0])

    def resize(self, width, height):
        self.page.set_viewport_size({"width": width, "height": height})

    def click_route_action(self, card, label):
        button = card.get_by_role("button", name=label, exact=True)
        point = self.page.wait_for_function("""button => {
            const pane = button.closest('.lpane')
            const side = pane.getBoundingClientRect()
            if (pane.inert || side.left < -1 || side.right > innerWidth + 1) return false
            const box = button.getBoundingClientRect()
            const x = box.left + box.width / 2, y = box.top + box.height / 2
            if (button.contains(document.elementFromPoint(x, y))) return {x, y}
            window.scrollBy({ top: y - innerHeight / 2, behavior: 'instant' })
            return false
        }""", arg=button.element_handle()).json_value()
        self.page.mouse.click(point["x"], point["y"])

    def task_engine(self, *, route=None, link=None, nodes=None, lost_reply=None):
        h = OperationHarness(nodes or self.data["nodes"]["nodes"])
        self.addCleanup(h.close)
        if link:
            h.stack.enter_context(patch.object(p._LINKS, "snap", p._Snap([{"a_node": "1", "b_node": "2", **link}])))
        if route:
            target = p._operation_target
            def resolve(scope, rid):
                if scope != "directional":
                    return target(scope, rid)
                record = route()
                self.assertEqual(record["id"], rid)
                return record, [record["ingress"]]
            h.stack.enter_context(patch.object(p, "_operation_target", resolve))
        def serve(req):
            path = urlsplit(req.request.url)
            args = req.request.post_data_json if req.request.method == "POST" else {k: v[0] for k, v in parse_qs(path.query).items()}
            try:
                fn = {"operations": h.ops.read, "operation-start": p.api_operation_start,
                      "operation-control": h.ops.control, "operations-clear": h.ops.clear_history}[path.path.split("/")[-1]]
                result = fn(args)
                if lost_reply is not None and path.path.endswith("/operation-start"):
                    lost_reply.append(args["id"])
                    if len(lost_reply) == 1:
                        req.abort()
                        return
                req.fulfill(json=result)
            except p.Bad as e:
                req.fulfill(status=404 if e.code == "operation_not_found" else 400, json={"error": str(e)})
        self.page.route("**/api/operation*", serve)
        return h

    def swipe_tab(self, page, pager, direction, preview=None, during_swipe=None):
        box = pager.bounding_box()
        y = max(120, min(page.viewport_size["height"] - 150, box["y"] + 90))
        self.assertTrue(pager.evaluate("""(el,y) => document.elementFromPoint(innerWidth / 2,y)?.closest('.lpager') === el""", y))
        start, end = (48, 340) if direction > 0 else (340, 48)
        cdp = page.context.new_cdp_session(page)
        try:
            for i in range(13):
                cdp.send("Input.dispatchTouchEvent", dict(type="touchStart" if i == 0 else "touchMove",
                         touchPoints=[dict(x=start + (end - start) * i / 12, y=y)]))
            if preview is not None:
                self.assertTrue(preview.evaluate("""el => {
                    const b = el.getBoundingClientRect()
                    return Math.min(b.right, innerWidth) - Math.max(b.left, 0) > innerWidth / 2
                        && [...el.children].some(child => {
                            const r = child.getBoundingClientRect()
                            return Math.min(r.bottom, innerHeight) - Math.max(0, r.top) > 40
                        })
                }"""))
            if during_swipe is not None:
                during_swipe()
            cdp.send("Input.dispatchTouchEvent", dict(type="touchEnd", touchPoints=[]))
        finally:
            cdp.detach()

    def expect_swipe_tab(self, page, pager, index, route):
        page.wait_for_function("""([selector, i, route]) => {
            const box = document.querySelector(selector)
            return box && Math.abs(Math.abs(box.scrollLeft) - i * box.clientWidth) < 2
                && !box.children[i].inert && location.hash === '#page=' + route
        }""", arg=[pager, index, route], timeout=4000)

    def test_swipe_shows_a_visible_loading_indicator_until_the_list_resolves(self):
        with self.browser.new_context(viewport={"width": 393, "height": 785}, is_mobile=True, has_touch=True) as ctx:
            page = ctx.new_page()
            page.route(ORIGIN + "**", self.serve)
            pending = []
            page.route("**/api/portfw-list*", lambda r: pending.append(r))
            page.goto(ORIGIN + "#page=core")
            self.expect_swipe_tab(page, ".lpager", 1, "core")
            pager = page.locator(".lpager")
            expect(pager.locator(":scope > section").nth(1).locator(".card.empty")).to_be_visible()
            page.evaluate("document.fonts.ready")
            page.evaluate("Promise.all(document.querySelector('#view').getAnimations().map(a => a.finished))")
            target = pager.locator(":scope > section").nth(2)
            ring = target.locator(".tab-loading > .bspin")
            expect(ring).not_to_be_in_viewport()
            expect(ring).to_have_css("animation-play-state", "paused")

            def check_preview():
                self.assertTrue(target.evaluate("el => el.inert"))
                expect(ring).to_be_in_viewport()
                expect(ring).to_have_css("animation-play-state", re.compile(r"^running(, running)*$"))
                expect(target.locator(".skc")).to_have_count(0)
                self.assertFalse(pending)

            self.swipe_tab(page, pager, 1, target, during_swipe=check_preview)
            self.expect_swipe_tab(page, ".lpager", 2, "portfw")
            status = target.get_by_role("status")
            expect(status).to_contain_text("در حال بارگذاری")
            expect(ring).to_be_in_viewport()
            expect(ring).to_have_css("animation-name", re.compile(r"\bisp\b"))
            page.emulate_media(reduced_motion="reduce")
            expect(ring).to_have_css("animation-name", "none")
            expect(status).to_be_visible()
            self.assertEqual(len(pending), 1)
            pending.pop().fulfill(status=503, json={"error": "busy"})
            error = target.get_by_role("alert")
            expect(error).to_be_visible()
            expect(status).to_have_count(0)
            with page.expect_request("**/api/portfw-list*"):
                error.get_by_role("button").click()
            pending.pop().fulfill(json=self.data["portfw-list"])
            expect(target.locator(".card.empty")).to_be_visible()
            expect(status).to_have_count(0)

    def test_mobile_swipe_at_both_cdn_edges_selects_the_adjacent_settings_tab(self):
        outer = ".lpager:not(.nested)"
        inner = ".lpager.nested"
        for native_end in (True, False):
            with self.subTest(native_end=native_end), self.browser.new_context(
                viewport={"width": 393, "height": 785}, is_mobile=True, has_touch=True
            ) as ctx:
                if not native_end:
                    ctx.add_init_script("delete window.onscrollend")
                page = ctx.new_page()
                page.route(ORIGIN + "**", self.serve)
                page.goto(ORIGIN + "#page=set-cdn")
                public = page.locator(inner)
                main = page.locator(outer)
                self.expect_swipe_tab(page, outer, 1, "set-cdn")
                self.assertEqual(page.evaluate("'onscrollend' in window"), native_end)
                initial_history = page.evaluate("history.length")
                self.swipe_tab(page, public, -1, main.locator(":scope > section").first)
                self.expect_swipe_tab(page, outer, 0, "set-api")
                self.swipe_tab(page, main, 1)
                self.expect_swipe_tab(page, outer, 1, "set-cdn")
                self.swipe_tab(page, public, 1)
                self.expect_swipe_tab(page, inner, 1, "set-cdn")
                self.expect_swipe_tab(page, outer, 1, "set-cdn")
                self.swipe_tab(page, public, 1)
                self.expect_swipe_tab(page, outer, 2, "set-upkeep")
                self.assertEqual(page.evaluate("history.length"), initial_history + 3)
                page.go_back()
                self.expect_swipe_tab(page, outer, 1, "set-cdn")
                self.expect_swipe_tab(page, inner, 1, "set-cdn")
                self.swipe_tab(page, public, -1)
                self.expect_swipe_tab(page, inner, 0, "set-cdn")
                self.expect_swipe_tab(page, outer, 1, "set-cdn")

    def test_mobile_swipes_select_tabs_in_both_directions_on_nodes_and_tunnels(self):
        outer = ".lpager:not(.nested)"
        with self.browser.new_context(viewport={"width": 393, "height": 785}, is_mobile=True, has_touch=True) as ctx:
            page = ctx.new_page()
            page.route(ORIGIN + "**", self.serve)
            for tabs in (("nodes", "proxies"), ("tunnels", "core", "portfw", "directional")):
                page.goto(ORIGIN + "#page=" + tabs[0])
                self.expect_swipe_tab(page, outer, 0, tabs[0])
                for i in range(1, len(tabs)):
                    self.swipe_tab(page, page.locator(outer), 1)
                    self.expect_swipe_tab(page, outer, i, tabs[i])
                for i in range(len(tabs) - 2, -1, -1):
                    self.swipe_tab(page, page.locator(outer), -1)
                    self.expect_swipe_tab(page, outer, i, tabs[i])

    def test_swiping_between_long_tunnel_lists_keeps_the_viewport_during_load(self):
        outer = ".lpager:not(.nested)"
        native = [dict(id="native" + str(i), name="native" + str(i), type="gre",
                       a_name="east", b_name="west") for i in range(60)]
        core = [dict(link, id="core" + str(i), name="core" + str(i), type="core", transport="raw", raw_profile="esp")
                for i, link in enumerate(native)]
        for source, target, loaded, incoming, direction in (
            ("tunnels", "core", native, core, 1),
            ("core", "tunnels", core, native, -1),
        ):
            with self.subTest(target=target), self.browser.new_context(
                viewport={"width": 393, "height": 785}, is_mobile=True, has_touch=True
            ) as ctx:
                page = ctx.new_page()
                page.route(ORIGIN + "**", self.serve)
                page.route(f"**/api/fleet?kind={source}*", lambda r: r.fulfill(json={"links": loaded}))
                pending = []
                page.route(f"**/api/fleet?kind={target}*", lambda r: pending.append(r))
                page.goto(ORIGIN + "#page=" + source)
                cards = page.locator(".lpane:not([inert]) .flist [data-rid]")
                expect(cards).to_have_count(60)
                page.evaluate("document.fonts.ready")
                page.evaluate("Promise.all(document.querySelector('#view').getAnimations().map(a => a.finished))")
                page.evaluate("window.scrollTo(0, 1600)")
                pager = page.locator(outer)
                index = int(direction > 0)
                self.swipe_tab(page, pager, direction, pager.locator(":scope > section").nth(index))
                self.expect_swipe_tab(page, outer, index, target)
                expect(page.locator(".lpane:not([inert]) > .tab-loading")).to_be_in_viewport()
                self.assertAlmostEqual(page.evaluate("window.scrollY"), 1600, delta=3)
                page.evaluate("""() => {
                    const list = document.querySelector(".lpane:not([inert]) > .flist")
                    window.batches = []
                    let last = 0
                    const watch = new MutationObserver(() => {
                        const cards = [...list.querySelectorAll("[data-rid]")]
                        if (last === cards.length) return
                        const visible = el => {
                            const r = el.getBoundingClientRect()
                            return r.top < innerHeight && r.bottom > 0
                        }
                        const onScreen = cards.filter(visible).length
                        const incomplete = [...list.children].filter(el => !el.dataset.rid && visible(el)).length
                        batches.push([cards.length - last, onScreen, incomplete])
                        last = cards.length
                        if (last === 60) watch.disconnect()
                    })
                    watch.observe(list, { childList: true })
                }""")
                self.assertEqual(len(pending), 1)
                pending.pop().fulfill(json={"links": incoming})
                expect(cards).to_have_count(60)
                batches = page.evaluate("batches")
                self.assertTrue(batches[0][1], batches)
                self.assertLessEqual(batches[0][0], batches[0][1] + 5, batches)
                self.assertEqual(max(incomplete for _, _, incomplete in batches), 0, batches)
                self.assertLessEqual(max(size for size, _, _ in batches[1:]), 10, batches)
                self.assertEqual(cards.evaluate_all("rows => rows.map(el => el.dataset.rid)"),
                                 [link["id"] for link in incoming])
                self.assertAlmostEqual(page.evaluate("window.scrollY"), 1600, delta=3)
                card = cards.nth(25)
                card.locator(".chead").click()
                expect(card.locator(".chead")).to_have_attribute("aria-expanded", "true")
                card.locator(".chead").click()
                self.swipe_tab(page, pager, -direction)
                self.expect_swipe_tab(page, outer, 1 - index, source)
                expect(cards).to_have_count(60)
                self.assertAlmostEqual(page.evaluate("window.scrollY"), 1600, delta=3)

    def test_first_read_does_not_scroll_through_placeholder_cards(self):
        for route, endpoint, result in (
            ("nodes", "nodes", {"nodes": [], "uptime_window": 24}),
            ("logs", "events", {"events": [], "hidden": [], "hidden_out": 0}),
        ):
            for height in (568, 785):
                with self.subTest(route=route, height=height), self.browser.new_context(
                    viewport={"width": 393, "height": height}, is_mobile=True, has_touch=True
                ) as ctx:
                    page = ctx.new_page()
                    page.route(ORIGIN + "**", self.serve)
                    pending = []
                    page.route("**/api/" + endpoint + "*", lambda req: pending.append(req))
                    page.goto(ORIGIN + "#page=" + route)
                    expect(page.locator("#view .tab-loading").first).to_be_attached()
                    expect(page.locator("#view .skz")).to_have_count(0)
                    page.wait_for_function("document.querySelector('#view .toolbar')")
                    page.evaluate("window.scrollTo(0, document.scrollingElement.scrollHeight)")
                    position = page.evaluate("scrollY")
                    self.assertTrue(pending)
                    pending.pop().fulfill(json=result)
                    expect(page.locator("#view .card.empty").first).to_be_visible()
                    self.assertAlmostEqual(page.evaluate("scrollY"), position, delta=1)

    def test_mobile_card_reorder_uses_its_grip_without_blocking_page_swipes(self):
        with self.browser.new_context(viewport={"width": 393, "height": 785}, is_mobile=True, has_touch=True) as ctx:
            page = ctx.new_page()
            page.route(ORIGIN + "**", self.serve)
            page.route("**/api/reorder", lambda r: r.fulfill(json={"ok": True}))
            page.goto(ORIGIN + "#page=nodes")
            cards = page.locator(".lpane:not([inert]) .card.node")
            expect(cards).to_have_count(6)
            cdp = ctx.new_cdp_session(page)
            doc = cdp.send("Runtime.evaluate", {"expression": "document"})["result"]["objectId"]
            listeners = cdp.send("DOMDebugger.getEventListeners", {"objectId": doc})["listeners"]
            self.assertFalse(any(l["type"] == "touchmove" and not l["passive"] for l in listeners))
            page.locator(".reordbtn").tap()
            handle = cards.first.locator(".rgrip")
            handle.scroll_into_view_if_needed()
            first = handle.bounding_box()
            second = cards.nth(1).locator(".rgrip").bounding_box()
            x = first["x"] + first["width"] / 2
            y = first["y"] + first["height"] / 2
            end = second["y"] + second["height"]
            with page.expect_response("**/api/reorder") as sent:
                for i in range(13):
                    cdp.send("Input.dispatchTouchEvent", dict(type="touchStart" if i == 0 else "touchMove",
                             touchPoints=[dict(x=x, y=y + (end - y) * i / 12)]))
                cdp.send("Input.dispatchTouchEvent", dict(type="touchEnd", touchPoints=[]))
            cdp.detach()
            self.assertEqual(sent.value.request.post_data_json, {"kind": "nodes", "id": "1", "targets": ["2"]})
            self.expect_swipe_tab(page, ".lpager", 0, "nodes")
            button = page.locator(".reordbtn")
            button.press("Enter")
            expect(button).to_have_attribute("aria-pressed", "false")
            self.swipe_tab(page, page.locator(".lpager"), 1)
            self.expect_swipe_tab(page, ".lpager", 1, "proxies")

    def test_switching_shorter_settings_tabs_preserves_vertical_scroll(self):
        for motion in ("no-preference", "reduce"):
            with self.subTest(motion=motion), self.browser.new_context(
                viewport={"width": 393, "height": 785}, is_mobile=True, has_touch=True, reduced_motion=motion
            ) as ctx:
                page = ctx.new_page()
                page.route(ORIGIN + "**", self.serve)
                page.goto(ORIGIN + "#page=set-cdn")
                tabs = page.locator(".lseg.nested button")
                expect(tabs.nth(1)).to_be_visible()
                page.evaluate("document.fonts.ready")
                page.wait_for_function("document.querySelector('.lpager.nested > .lpane').offsetHeight > 700")
                page.evaluate("Promise.all(document.querySelector('#view').getAnimations().map(a => a.finished))")
                page.wait_for_function("document.documentElement.scrollHeight > innerHeight + 100")
                page.evaluate("window.scrollTo(0, 100)")
                for i in (1, 0, 1):
                    tabs.nth(i).tap()
                    expect(tabs.nth(i)).to_have_attribute("aria-pressed", "true")
                    page.wait_for_function("""i => Math.abs(Math.abs(document.querySelector('.lpager.nested').scrollLeft)
                        - document.querySelector('.lpager.nested').clientWidth * i) < 2""", arg=i)
                    self.assertEqual(page.evaluate("window.scrollY"), 100)
                main = page.locator(".lseg:not(.nested) button")
                tabs.nth(0).tap()
                main.nth(0).tap()
                expect(main.nth(0)).to_have_attribute("aria-pressed", "true")
                page.wait_for_function("Math.abs(document.querySelector('.lpager:not(.nested)').scrollLeft) < 2")
                page.wait_for_function("document.documentElement.scrollHeight >= innerHeight + 550")
                page.evaluate("window.scrollTo(0, 550)")
                self.assertEqual(page.evaluate("window.scrollY"), 550)
                cdp = ctx.new_cdp_session(page)
                for x in range(45, 346, 25):
                    cdp.send("Input.dispatchTouchEvent", dict(type="touchStart" if x == 45 else "touchMove",
                             touchPoints=[dict(x=x, y=380)]))
                cdp.send("Input.dispatchTouchEvent", dict(type="touchEnd", touchPoints=[]))
                expect(main.nth(1)).to_have_attribute("aria-pressed", "true")
                self.assertEqual(page.evaluate("window.scrollY"), 550)

    def test_core_bulk_keeps_tunnel_actions_and_sends_the_tunnel_id(self):
        self.resize(390, 844)
        page = self.page
        link = dict(id="raw1", name="core1", type="core", transport="raw", a_node="a", b_node="b",
                    a_name="alpha", b_name="beta", a_ip="192.0.2.1", b_ip="192.0.2.2",
                    subnet="192.168.1.0/24", tunnel_id=1, server_side="a")
        page.route("**/api/fleet?kind=core*", lambda r: r.fulfill(json=dict(links=[link], total=1)))
        posted = []
        h = self.task_engine(link=link)
        def reset(body):
            posted.append(body)
            return {"ok": True}
        h.stack.enter_context(patch.object(p, "api_traffic_reset", reset))
        page.locator(".tabbar button").nth(2).click()
        expect(page.locator(".lpane:not([inert]) [data-rid=raw1]")).to_be_visible()
        page.locator(".lpane:not([inert]) .bulkbtn").click()
        page.locator(".bulkbar .all").click()
        page.locator(".bulkbar .go").click()
        menu = page.get_by_role("dialog", name="عملیات روی 1 تونل")
        expect(menu.locator(".btile")).to_have_count(6)
        menu.get_by_role("button", name="ریستِ حجم").click()
        page.get_by_role("alertdialog").locator("button.primary").click()
        expect(page.locator(".toasts")).to_contain_text("1 از 1 انجام شد")
        self.assertEqual(posted, [{"id": "raw1"}])

    def test_moved_node_displays_both_full_hosts_without_the_agent_ports(self):
        page = self.page
        self.resize(390, 844)
        pairs = [
            ("203.123.145.167", "198.154.203.219", 8099),
            ("2001:db8:1234:5678:9abc:def0:1234:8099", "2001:db8:abcd:9876:1234:5678:9abc:8123", 18099),
        ]
        nodes = [dict(node, host=old, port=8099, moved_to=f"{new}:{port}")
                 for node, (old, new, port) in zip(self.data["nodes"]["nodes"], pairs)]
        page.route("**/api/nodes?*", lambda r: r.fulfill(json={"nodes": nodes, "uptime_window": 24}))
        page.locator(".tabbar button").nth(1).click()
        for node, (old, new, _) in zip(nodes, pairs):
            page.locator(f'[data-rid="{node["id"]}"] .mvwarn').click()
            dialog = page.get_by_role("dialog")
            hosts = dialog.locator(".nd-tile b")
            expect(hosts).to_have_text([new, old], timeout=2000)
            for width in (320, 390, 1024):
                with self.subTest(host=old, width=width):
                    self.resize(width, 844)
                    for host in hosts.all():
                        self.assertTrue(host.evaluate("""el => {
                            const range = document.createRange()
                            range.selectNodeContents(el.querySelector('.mono'))
                            const box = el.getBoundingClientRect()
                            return box.width > 0 && box.left >= 0 && box.right <= innerWidth &&
                                [...range.getClientRects()].every(r => r.left >= box.left - 1 &&
                                    r.right <= box.right + 1 && r.top >= box.top - 1 && r.bottom <= box.bottom + 1)
                        }"""))
            dialog.get_by_role("button", name="بستن", exact=True).last.click()
            expect(dialog).to_have_count(0)

    def test_search_clear_restores_nodes_palette_and_picker_without_losing_focus(self):
        page = self.page
        self.resize(390, 844)
        nodes = self.data["nodes"]["nodes"]
        queries = []
        def listing(request):
            query = parse_qs(urlsplit(request.request.url).query).get("q", [""])[0]
            queries.append(query)
            request.fulfill(json={"nodes": [n for n in nodes if p._q_match(query, [n["name"]])], "uptime_window": 24})
        page.route("**/api/nodes?*", listing)
        page.locator(".tabbar button").nth(1).click()
        def clear(scope):
            field = scope.locator("input")
            button = scope.get_by_role("button", name="پاک‌کردن جست‌وجو", exact=True)
            expect(button).to_be_visible()
            button.click()
            expect(field).to_have_value("")
            expect(field).to_be_focused()
            expect(button).to_have_count(0)
        toolbar = page.locator(".lpane:not([inert]) .toolbar")
        field = toolbar.locator("input")
        field.fill('"node-1"')
        expect(page.locator(".node[data-rid]")).to_have_count(1)
        if folder := os.environ.get("TNL_FIX_SHOTS"):
            toolbar.screenshot(path=str(Path(folder) / "node-search-clear.png"))
        field.fill("stale")
        clear(toolbar)
        expect(page.locator(".node[data-rid]")).to_have_count(len(nodes))
        page.wait_for_timeout(350)
        self.assertEqual(queries[-1], "")
        field.blur()
        page.keyboard.press("Control+k")
        palette = page.locator(".palin")
        palette.locator("input").fill("no-such-command")
        clear(palette)
        expect(page.locator(".palrow").first).to_be_visible()
        palette.locator("input").press("Escape")
        options = [dict(id=str(n), name=f"node-{n}") for n in range(12)]
        page.route("**/api/directional", lambda r: r.fulfill(json=dict(routes=[], paths=[], nodes=options)))
        page.locator(".tabbar button").nth(2).click()
        page.locator(".lseg button").filter(has_text="جهت‌دار").click()
        page.get_by_role("button", name="مسیر جدید").click()
        page.get_by_label("نود ورودی", exact=True).click()
        picker = page.locator(".sspop")
        picker.locator("input").fill("node-11")
        expect(picker.get_by_role("radio")).to_have_count(1)
        clear(picker)
        expect(picker.get_by_role("radio")).to_have_count(len(options))

    def test_node_bulk_filters_the_selection_and_stops_before_the_next_node(self):
        page = self.page
        self.resize(360, 800)
        nodes = self.data["nodes"]["nodes"]
        def listing(route):
            from urllib.parse import parse_qs
            query = parse_qs(urlsplit(route.request.url).query).get("q", [""])[0]
            rows = nodes[2:4] if query == "sample" else nodes
            route.fulfill(json=dict(nodes=rows, uptime_window=24))
        page.route("**/api/nodes?*", listing)
        release = threading.Event()
        pending = []
        h = self.task_engine()
        def reset(body):
            pending.append(body)
            release.wait(25)
            return {"ok": True}
        h.stack.enter_context(patch.object(p, "api_traffic_reset", reset))
        self.addCleanup(release.set)
        page.locator(".tabbar button").nth(1).click()
        page.locator(".bulkbtn:visible").click()
        bar = page.locator(".bulkbar:not(.leaving)")
        bar.locator(".all").click()
        page.locator(".lpane:not([inert]) .toolbar input").fill("sample")
        expect(bar.locator(".cnt")).to_have_text("2 از 2")
        bar.locator(".go").click()
        menu = page.get_by_role("dialog")
        expect(menu.locator(".bss")).to_contain_text("node-3")
        expect(menu.locator(".bss")).not_to_contain_text("node-1")
        menu.get_by_role("button", name="ریست ترافیک").click()
        page.get_by_role("alertdialog").locator("button.primary").click()
        expect(page.locator(".bulkrun:visible")).to_contain_text("جزئیات")
        page.reload()
        page.locator(".bulkrun:visible").click()
        expect(page.get_by_role("heading", name="ریست ترافیک")).to_be_visible()
        page.get_by_role("button", name="توقف عملیات", exact=True).click()
        page.get_by_role("alertdialog").locator("button.primary").click()
        expect(page.locator(".op-rows")).to_contain_text("اجرا نشد")
        release.set()
        expect(page.locator(".op-counts")).to_contain_text("1 موفق")
        self.assertEqual(pending, [{"node": "3"}])

    def test_kernel_batch_survives_reload_and_restores_its_details_and_results(self):
        page = self.page
        self.resize(390, 844)
        template = self.data["nodes"]["nodes"][0]
        nodes = [dict(template, id=str(i), name=f"node-{i:02}", host=f"192.0.2.{i}") for i in range(1, 89)]
        receipts = []
        h = self.task_engine(nodes=nodes, lost_reply=receipts)
        page.route("**/api/nodes?*", lambda r: r.fulfill(json={"nodes": nodes, "uptime_window": 24}))
        release = threading.Event()
        seen = []
        def kernel(d):
            seen.append(d["id"])
            if len(seen) == 5:
                release.wait(50)
            return dict(ok=True, active=True, overridden=[])
        h.stack.enter_context(patch.object(p, "api_node_kernel_tune", kernel))
        self.addCleanup(release.set)
        page.locator(".tabbar button").nth(1).click()
        page.locator(".bulkbtn:visible").click()
        page.locator(".bulkbar .all").click()
        page.locator(".bulkbar .go").click()
        dialog = page.get_by_role("dialog")
        dialog.get_by_role("button", name="تیونینگ کرنل", exact=True).click()
        dialog.get_by_role("button", name="فعال‌کردن تیونینگ").click()
        page.get_by_role("alertdialog").locator("button.primary").click()
        h.until(lambda: len(seen) == 5)
        expect(page.locator(".bulkbar:not(.leaving)")).to_have_count(0)
        self.assertEqual(len(receipts), 2)
        page.reload()
        expect(page.locator(".bulkrun:visible")).to_contain_text("جزئیات")
        page.locator(".op-shortcut:visible").click()
        card = page.locator(".op-link")
        expect(card).to_contain_text("اعمال تیونینگ کرنل")
        expect(card).to_contain_text("4 از 88")
        for width in (320, 390, 1280):
            self.resize(width, 844)
            for selector in (".op-back", ".op-tabs button", ".op-link", ".op-pill", ".op-stat", ".op-foot"):
                font = page.locator(selector).first.evaluate("e => getComputedStyle(e).fontFamily")
                self.assertEqual(font, page.evaluate("getComputedStyle(document.body).fontFamily"), selector)
            self.assertTrue(page.evaluate("Array.from(document.fonts).some(f => f.family === 'Vazirmatn' && f.status === 'loaded')"))
            self.assertNotRegex(page.locator(".op-page").inner_text(), r"[۰-۹٠-٩]")
            self.assertFalse(page.evaluate("document.documentElement.scrollWidth > innerWidth"))
        self.resize(390, 844)
        if folder := os.environ.get("TNL_OP_SHOTS"):
            page.screenshot(path=str(Path(folder) / "implemented-list.png"), animations="disabled")
        card.click()
        expect(page.locator(".op-counts")).to_contain_text("83 در صف")
        page.reload()
        expect(page.locator(".op-counts")).to_contain_text("4 موفق")
        if folder:
            page.screenshot(path=str(Path(folder) / "implemented-detail.png"), animations="disabled")
        search = page.get_by_role("searchbox", name="جستجوی نام")
        results = page.locator(".op-card").filter(has=page.locator(".op-rows"))
        for width in (320, 390, 1280):
            self.resize(width, 844)
            expect(search).to_be_visible()
            box = search.bounding_box()
            self.assertLess(box["y"] + box["height"], results.bounding_box()["y"])
            self.assertFalse(page.evaluate("document.documentElement.scrollWidth > innerWidth"))
        search.fill("node-05")
        page.get_by_label("فیلتر وضعیت").click()
        page.get_by_role("radio", name="در حال اجرا", exact=True).click()
        expect(page.locator(".op-rows li")).to_have_count(1)
        page.locator(".op-page .toolbar").get_by_role("button", name="پاک‌کردن جست‌وجو").click()
        expect(search).to_have_value("")
        expect(page.get_by_label("فیلتر وضعیت")).to_contain_text("در حال اجرا")
        page.get_by_role("button", name="توقف عملیات", exact=True).click()
        page.get_by_role("alertdialog").locator("button.primary").click()
        expect(page.locator(".op-counts")).to_contain_text("83 اجرا نشد")
        release.set()
        expect(page.locator(".op-counts")).to_contain_text("5 موفق")
        page.reload()
        expect(page.locator(".op-counts")).to_contain_text("83 اجرا نشد")
        expect(page.locator(".op-pill")).to_have_text("پایان با موارد اجرا نشده")
        self.assertEqual(seen, ["1", "2", "3", "4", "5"])
        self.assertEqual(*receipts)
        self.assertEqual(len(h.ops.read({})["jobs"]), 1)
        page.get_by_role("button", name="همهٔ عملیات").click()
        expect(page.locator(".op-tabs button[aria-pressed=true]")).to_contain_text("پایان‌یافته")
        self.resize(390, 844)
        page.locator(".mtop button").last.click()
        expect(page.locator("html")).to_have_class("dark")
        expect(page.locator(".op-tabs button.on i")).to_have_text("1")
        self.assertNotRegex(page.locator(".op-link").inner_text(), r"[۰-۹٠-٩]")
        if folder:
            page.screenshot(path=str(Path(folder) / "finished-dark.png"), animations="disabled")

    def test_node_bulk_actions_use_selected_nodes_and_report_failures(self):
        self.resize(390, 844)
        page = self.page
        nodes = list(self.data["nodes"]["nodes"])
        requests = []
        page.route("**/api/nodes?*", lambda r: r.fulfill(json=dict(nodes=nodes, uptime_window=24)))

        h = self.task_engine()
        def record(path, body):
            requests.append((path, body))
            if path == "node-test":
                ok = body["id"] == "1"
                return dict(ok=ok, info=dict(hostname="alpha", rtt_ms=31), error="" if ok else "timeout")
            if path == "node-kernel-tune":
                applying = body["action"] == "apply"
                overrides = [{"key": "net.core.rmem_max"}] if applying and body["id"] == "1" else []
                return dict(ok=True, active=applying, overridden=overrides)
            if path == "node-del":
                if body["id"] == "1":
                    return dict(ok=False, error="خطای پاک‌سازی")
                nodes[:] = [n for n in nodes if n["id"] != body["id"]]
            return dict(ok=True)
        for endpoint, fn in (("node-test", "api_node_test"), ("node-kernel-tune", "api_node_kernel_tune"),
                             ("node-del", "api_node_del"), ("traffic-reset", "api_traffic_reset")):
            h.stack.enter_context(patch.object(p, fn, lambda d, key=endpoint: record(key, d)))

        page.locator(".tabbar button").nth(1).click()
        cards = page.locator(".node.acc")
        expect(cards).to_have_count(6)
        start = page.locator(".bulkbtn:visible")
        bar = page.locator(".bulkbar:not(.leaving)")
        menu = page.get_by_role("dialog")
        confirm = page.get_by_role("alertdialog")
        def select():
            start.click()
            expect(bar.locator(".go")).to_be_disabled()
            bar.locator(".all").click()
            expect(cards.locator(".selck.on")).to_have_count(6)
            bar.locator(".all").click()
            cards.nth(0).locator(".chead").press("Space")
            cards.nth(2).locator(".chead").click()
            bar.locator(".go").click()
            expect(menu).to_have_accessible_name("عملیات روی 2 نود")
            expect(menu.locator(".bss")).to_contain_text("node-3")
            expect(menu.locator(".btile")).to_have_count(4)

        select()
        if folder := os.environ.get("TNL_FIX_SHOTS"):
            page.screenshot(path=str(Path(folder) / "node-bulk-mobile.png"), animations="disabled")
        menu.get_by_role("button", name="تستِ پینگ").click()
        expect(page.locator(".toasts")).to_contain_text("1 از 2 وصل")
        self.assertCountEqual(requests, [("node-test", {"id": i}) for i in ("1", "3")])
        cards.nth(0).locator(".chead").click()
        expect(cards.nth(0)).to_contain_text("31 میلی‌ثانیه")

        for key, title, action, yes in (
            ("traffic-reset", "ریست ترافیک", None, "صفر کردن شمارنده‌ها"),
            ("node-kernel-tune", "تیونینگ کرنل", "apply", "اعمال تیونینگ"),
            ("node-kernel-tune", "تیونینگ کرنل", "revert", "بازگرداندن تنظیمات"),
            ("node-del", "حذف نود", None, "حذف نودهای انتخاب‌شده"),
        ):
            requests.clear()
            select()
            menu.get_by_role("button", name=title, exact=True).click()
            if action:
                menu.get_by_role("button", name="بازگشت").click()
                menu.get_by_role("button", name=title).click()
                menu.get_by_role("button", name="فعال‌کردن تیونینگ" if action == "apply" else "بازگرداندن تنظیمات کرنل").click()
            if key == "node-del":
                expect(confirm).to_contain_text("تونل‌های وابسته")
                confirm.get_by_role("button", name="انصراف").click()
                expect(bar).to_be_visible()
                self.assertEqual(requests, [])
                bar.locator(".go").click()
                menu.get_by_role("button", name=title).click()
            confirm.get_by_role("button", name=yes, exact=True).click()
            expect(start).to_be_visible()
            bodies = [{"node": i} if key == "traffic-reset" else {"id": i, "action": action}
                      if action else {"id": i} for i in ("1", "3")]
            h.until(lambda: len(requests) == 2)
            self.assertEqual(requests, [(key, body) for body in bodies])
            if action == "apply":
                expect(page.locator(".toasts")).to_contain_text("1 خطا")
        expect(cards).to_have_count(5)
        expect(cards.nth(0)).to_contain_text("node-1")
        latest = next(j for j in h.ops.read({})["jobs"] if j["action"] == "deleteNode")
        self.assertIn("خطای پاک‌سازی", h.detail(latest["id"])["rows"][0]["detail"])
        self.assertFalse(page.evaluate("document.documentElement.scrollWidth > innerWidth"))

    def test_directional_carrier_ip_and_transit_are_submitted_from_the_form(self):
        self.resize(390, 844)
        nodes = [{"id": n, "name": label} for n, label in (("i", "DE01"), ("a", "SHATEL"), ("b", "RESP-1"))]
        def link(rid, a, b, ip, a_carrier, b_carrier):
            return dict(id=rid, name=rid, a_node=a, b_node=b, a_ip="192.0.2.1", b_ip=ip, fixed=True, pin=rid,
                        a_carrier=a_carrier, b_carrier=b_carrier)
        paths = [link("core1", "i", "a", "192.0.2.2", "RAW · ESP", "RAW · ICMP"),
                 link("core2", "i", "a", "192.0.2.3", "TCP", "TCP"),
                 link("core40", "i", "b", "192.0.2.4", "RAW · AH", "RAW · SCTP"),
                 link("core4", "a", "b", "192.0.2.4", "UDP", "UDP")]
        rows, submitted = [], []
        self.page.route("**/api/directional", lambda r: r.fulfill(json=dict(routes=rows, nodes=nodes, paths=paths)))
        def save(route):
            row = route.request.post_data_json
            submitted.append(row)
            rows[:] = [] if row.get("delete") else [dict(row, name="route1", revision="rev", steps=[dict(node=n, role=role, state="applied", detail="")
                            for n, role in (("i", "entry"), ("a", "exit"))], error="",
                            traffic=dict(rx_bps=1200000, tx_bps=24000, rx_total=1073741824, tx_total=12000))]
            route.fulfill(json={"ok": True})
        self.page.route("**/api/directional-set", save)
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").filter(has_text="جهت‌دار").click()
        self.page.get_by_role("button", name="مسیر جدید").click()
        def pick(scope, label, name):
            scope.get_by_label(label, exact=True).click()
            self.page.get_by_role("radio", name=name, exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("نود ورودی", exact=True)).to_contain_text("انتخاب نود ورودی")
        pick(dialog, "نود ورودی", "SHATEL")
        expect(dialog.get_by_role("group", name="دانلود از SHATEL", exact=True)).to_be_visible()
        expect(dialog.get_by_role("group", name="آپلود به SHATEL", exact=True)).to_be_visible()
        pick(dialog, "نود ورودی", "DE01")
        download = dialog.get_by_role("group", name="دانلود از DE01", exact=True)
        upload = dialog.get_by_role("group", name="آپلود به DE01", exact=True)
        pick(download, "نود مقصد", "SHATEL")
        pick(upload, "نود مبدأ", "RESP-1")
        expect(download.get_by_label("کریر", exact=True)).to_have_text("RAW · ESP")
        expect(upload.get_by_label("کریر", exact=True)).to_have_text("RAW · SCTP")
        upload.get_by_label("آی‌پی مبدأ و تونل").click()
        expect(dialog.get_by_role("radio").filter(has_text="core40")).to_contain_text("آی‌پی DE01 · 192.0.2.1")
        self.page.keyboard.press("Escape")
        if folder := os.environ.get("TNL_FIX_SHOTS"):
            dialog.screenshot(path=str(Path(folder) / "route-node-labels.png"))
        self.page.get_by_label("شبکهٔ داخلی مسیر").fill("10.242.4.0/30")
        expect(self.page.get_by_label("تونل رابط آپلود")).to_contain_text("core4")
        self.assertFalse(self.page.evaluate("document.documentElement.scrollWidth > innerWidth"))
        if folder := os.environ.get("TNL_DIRECTION_SHOTS"):
            self.page.screenshot(path=str(Path(folder) / "direction-mobile.png"))
        self.page.get_by_role("button", name="ثبت مسیر").click()
        expect(self.page.locator(".direction-record .route-status")).to_have_text("اعمال شده")
        card = self.page.locator(".direction-record")
        expect(card.locator(".hname")).to_have_text("route1")
        expect(card.locator(".chead")).not_to_contain_text("10.242.4.0/30")
        search = self.page.get_by_placeholder("جستجوی مسیر، نود، تونل یا آی‌پی…")
        search.fill("route2")
        expect(card).to_have_count(0)
        search.fill("ROUTE1")
        expect(card.locator(".hname")).to_have_text("route1")
        search.fill("")
        if card.locator(".chead").get_attribute("aria-expanded") == "false":
            card.locator(".chead").click()
        h = self.task_engine(route=lambda: rows[0])
        h.stack.enter_context(patch.object(p, "_direction_test", lambda d, speed: dict(ok=True, up_mbit=21, down_mbit=42,
            secs=5, up_streams=2, down_streams=3) if speed else dict(ok=True, sent=5, received=4, rtt_ms=72)))
        self.click_route_action(card, "تست اتصال (پینگ)")
        expect(card.get_by_role("status").filter(has_text="بی‌پاسخ 20٪")).to_be_visible()
        self.click_route_action(card, "تست سرعت مسیر")
        result = card.get_by_role("status")
        expect(result.locator(".chh")).to_contain_text("سرعت مسیر")
        expect(result.locator(".chl").nth(0)).to_contain_text("21 Mbps")
        expect(result.locator(".chl").nth(1)).to_contain_text("42 Mbps")
        expect(result).not_to_contain_text("بی‌پاسخ 20٪")
        traffic = card.get_by_label("ترافیک مسیر")
        expect(traffic.locator(":scope > .din")).to_contain_text("24 Kbps")
        expect(traffic.locator(":scope > .dout")).to_contain_text("1.2 Mbps")
        expect(traffic.locator(".tot .din")).to_contain_text("11.7 KB")
        expect(traffic.locator(".tot .dout")).to_contain_text("1.00 GB")
        for width in (320, 390, 1280):
            self.resize(width, 844)
            expect(card.get_by_role("button", name="تست سرعت مسیر")).to_be_visible()
            self.assertTrue(self.page.locator(".lseg").last.evaluate("""e => [...e.querySelectorAll('button')].every(b =>
                b.scrollWidth <= b.clientWidth + 1)"""))
            self.assertTrue(card.evaluate("e => e.scrollWidth <= e.clientWidth + 1"))
            if folder := os.environ.get("TNL_DIRECTION_SHOTS"):
                self.page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                self.page.locator(".lseg button").filter(has_text="جهت‌دار").click()
                self.page.wait_for_function("""() => {
                    const e = document.querySelector('.direction-record')
                    const r = e?.getBoundingClientRect()
                    return r && r.left >= 0 && r.right <= innerWidth + 1
                }""")
                self.page.screenshot(path=str(Path(folder) / f"route-card-{width}.png"))
        self.assertEqual([submitted[0][k] for k in ("ingress", "up", "down", "via")], ["i", "core1", "core40", "core4"])
        self.assertEqual(submitted[0]["pins"], {"up": "core1", "down": "core40", "via": "core4"})
        lane_colors = {}
        self.page.add_style_tag(content="* { transition: none !important }")
        for dark in (True, False):
            self.page.evaluate("dark => document.documentElement.classList.toggle('dark', dark)", dark)
            for direction, metric in (("download", "din"), ("upload", "dout")):
                color = traffic.locator(":scope > ." + metric).evaluate("e => getComputedStyle(e).color")
                expect(card.locator(f".route-leg.{direction} h4")).to_have_css("color", color)
                lane_colors[dark, direction] = color
        self.page.get_by_role("button", name="ویرایش", exact=True).filter(visible=True).click()
        for dark in (True, False):
            self.page.evaluate("dark => document.documentElement.classList.toggle('dark', dark)", dark)
            for group, direction in ((download, "download"), (upload, "upload")):
                color = lane_colors[dark, direction]
                expect(group.locator("legend")).to_have_css("color", color)
                expect(group.locator("legend svg")).to_have_css("stroke", color)
        pick(upload, "نود مبدأ", "SHATEL")
        pick(upload, "کریر", "TCP")
        expect(upload.get_by_label("آی‌پی مبدأ و تونل")).to_contain_text("192.0.2.3")
        self.assertEqual(self.page.get_by_label("تونل رابط آپلود").count(), 0)
        self.resize(1280, 850)
        if folder := os.environ.get("TNL_DIRECTION_SHOTS"):
            self.page.screenshot(path=str(Path(folder) / "direction-desktop.png"))
        self.page.get_by_role("button", name="ثبت مسیر").click()
        expect(self.page.locator(".direction-record .route-status")).to_have_text("اعمال شده")
        self.assertEqual([submitted[1][k] for k in ("ingress", "up", "down", "via", "revision")],
                         ["i", "core1", "core2", "", "rev"])
        legs = card.locator(".route-leg")
        expect(legs).to_have_count(2)
        expect(card.get_by_role("region", name="آپلود به DE01").get_by_role("listitem")).to_have_count(1)
        expect(legs.locator(".tnn")).to_have_text(["DE01", "SHATEL", "SHATEL", "DE01"])
        expect(legs.locator(".tna")).to_have_text(["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.1"])
        card.get_by_role("button", name="حذف", exact=True).click()
        self.page.get_by_role("button", name="حذف مسیر", exact=True).click()
        expect(self.page.locator(".direction-record")).to_have_count(0)
        self.assertEqual(submitted[2], dict(id=submitted[0]["id"], revision="rev", delete=True))

    def test_route_picker_explains_excluded_members_and_distinguishes_an_empty_node(self):
        self.resize(390, 844)
        nodes = [dict(id=n, name=n) for n in ("RESP-01", "DE01", "DE02", "SHATEL", "IR02")]
        long_name = "DE-" + "west-12." * 7
        nodes.append(dict(id="long", name=long_name))
        reason = "آی‌پی رفت و برگشت این تونل متفاوت است. مسیر جهت‌دار برای هر نود یک آی‌پی مشترک می‌خواهد."
        def member(name, a, b, explanation=""):
            return dict(id=name, name=name, a_node=a, b_node=b, a_ip="192.0.2.1", b_ip="192.0.2.2",
                        fixed=not explanation, unavailable_reason=explanation, a_carrier="SCTP", b_carrier="AH")
        paths = [member("core40", "RESP-01", "DE01", reason), member("core1", "DE01", "SHATEL"),
                 member("core2", "SHATEL", "DE02"), member("bridge42", "DE01", "DE02", "چرخش آی‌پی روی این تونل فعال است.")]
        paths.append(member("long-member", "long", "DE02"))
        self.page.route("**/api/directional", lambda r: r.fulfill(json=dict(routes=[], paths=paths, nodes=nodes)))
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").filter(has_text="جهت‌دار").click()
        create = self.page.get_by_role("button", name="مسیر جدید")
        expect(create).to_be_enabled()
        self.page.wait_for_function("""button => {
            const rect = button.getBoundingClientRect()
            return rect.left >= 0 && rect.right <= innerWidth && !button.closest('[inert]')
        }""", arg=create.element_handle())
        create.press("Enter")
        dialog = self.page.get_by_role("dialog")
        def select_node(name):
            dialog.get_by_label("نود ورودی").click()
            self.page.get_by_role("radio", name=name, exact=True).click()
        select_node("RESP-01")
        expect(dialog.get_by_text(reason, exact=False)).to_have_count(1)
        expect(dialog.locator(".direction-excluded li")).to_have_text("core40 · " + reason)
        expect(dialog.locator(".direction-lane")).to_have_count(0)
        expect(dialog.get_by_role("button", name="ثبت مسیر")).to_be_disabled()
        if folder := os.environ.get("TNL_FIX_SHOTS"):
            dialog.screenshot(path=str(Path(folder) / "route-reason.png"))
        select_node("DE01")
        expect(dialog.locator(".direction-lane")).to_have_count(2)
        expect(dialog.locator(".direction-excluded")).to_contain_text("core40")
        select_node("SHATEL")
        for group, label, name in (("دانلود از SHATEL", "نود مقصد", "DE01"), ("آپلود به SHATEL", "نود مبدأ", "DE02")):
            dialog.get_by_role("group", name=group).get_by_label(label).click()
            self.page.get_by_role("radio", name=name, exact=True).click()
        expect(dialog.get_by_label("تونل رابط آپلود")).to_be_disabled()
        expect(dialog.locator(".direction-bridge")).to_contain_text("bridge42 · چرخش آی‌پی")
        expect(dialog.get_by_role("button", name="ثبت مسیر")).to_be_disabled()
        self.resize(320, 844)
        select_node(long_name)
        for prefix in ("دانلود از ", "آپلود به "):
            lane = dialog.get_by_role("group", name=prefix + long_name, exact=True)
            self.assertTrue(lane.locator("legend").evaluate("""e => {
                const b = e.getBoundingClientRect(), p = e.closest('fieldset').getBoundingClientRect()
                return b.left >= p.left && b.right <= p.right && e.scrollWidth <= e.clientWidth + 1
            }"""))
        select_node("IR02")
        expect(dialog.get_by_text("برای این نود هیچ تونلی ثبت نشده است.")).to_be_visible()
        expect(dialog.locator(".direction-excluded")).to_have_count(0)

    def test_directional_card_controls_follow_node_acknowledgements(self):
        self.resize(390, 844)
        nodes = [dict(id="i", name="ایران"), dict(id="d", name="خارج")]
        path = dict(id="core1", name="core1", a_node="i", b_node="d", a_ip="192.0.2.1",
                    b_ip="192.0.2.2", a_carrier="AH", b_carrier="ESP", subnet="10.99.0.0/30", fixed=True)
        row = dict(id="123456789abc", name="route1", revision="r0", subnet="10.241.8.0/30", mtu=1180, up="core1", down="core1",
                   ingress="i", error="", steps=[dict(node=n, role=r, state="applied", detail="")
                                                 for n, r in (("i", "entry"), ("d", "exit"))],
                   traffic=dict(rx_bps=1200, tx_bps=3000, rx_total=1024, tx_total=400))
        actions = []
        self.page.route("**/api/directional", lambda r: r.fulfill(json=dict(routes=[row], paths=[path], nodes=nodes)))
        rebuild_requests, stop_requests = [], []
        def act(req):
            d = req.request.post_data_json
            self.assertEqual((d["revision"], d["id"]), (row["revision"], row["id"]))
            actions.append(d["action"])
            row["revision"] = "r" + str(len(actions))
            if d["action"] == "reset":
                row["traffic"].update(rx_total=0, tx_total=0)
            elif d["action"] == "disable":
                row.update(paused=True)
                row["traffic"].update(rx_bps=None, tx_bps=None)
                stop_requests.append(req)
                return
            elif d["action"] == "enable":
                row.update(paused=False)
            elif d["action"] == "rebuild":
                row["steps"][0]["state"] = "pending"
                rebuild_requests.append(req)
                return
            req.fulfill(json={"ok": True})
        self.page.route("**/api/directional-action", act)
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").filter(has_text="جهت‌دار").click()
        card = self.page.locator(".direction-record")
        switch = card.get_by_role("switch", name="توقف مسیر")
        expect(switch).to_be_checked()
        expect(card.locator(".chead")).to_have_attribute("aria-expanded", "false")
        self.assertEqual(actions, [])
        card.locator(".chead").press("Enter")
        expect(card.get_by_role("button", name="تست اتصال (پینگ)")).to_be_enabled()
        legs = card.locator(".route-leg")
        self.assertEqual(legs.locator("h4").all_text_contents(), ["دانلود از ایران", "آپلود به ایران"])
        for leg in legs.all():
            expect(leg.get_by_role("listitem")).to_have_count(1)
            expect(leg.locator(".route-stage")).to_have_count(0)
        self.assertEqual(legs.locator(".tna").all_text_contents(), ["192.0.2.1", "192.0.2.2", "192.0.2.2", "192.0.2.1"])
        self.assertEqual(legs.locator(".ctag").all_text_contents(), ["AH", "ESP"])
        meta = card.locator(".route-meta")
        expect(meta.locator("dt")).to_have_text(["آی‌پی داخلی ایران", "آی‌پی داخلی خارج"])
        expect(meta.locator("dd")).to_have_text(["10.241.8.1", "10.241.8.2"])
        def confirm(name):
            card.get_by_role("button", name=name).click()
            self.page.get_by_role("alertdialog").get_by_role("button", name=name).click()
        release = threading.Event()
        h = self.task_engine(route=lambda: row)
        def check(d, speed):
            release.wait(20)
            return dict(ok=True, sent=20, received=0, rtt_ms=None)
        h.stack.enter_context(patch.object(p, "_direction_test", check))
        self.addCleanup(release.set)
        self.click_route_action(card, "تست اتصال (پینگ)")
        expect(card.get_by_role("status")).to_contain_text("در حال بررسی اتصال")
        expect(card.get_by_role("button", name="تست سرعت مسیر")).to_be_disabled()
        release.set()
        failure = card.get_by_role("alert")
        expect(failure.locator(".chh")).to_have_text("مشکل در اتصال")
        expect(failure).to_contain_text("بی‌پاسخ 100٪")
        expect(failure).not_to_contain_text("تأخیر")
        confirm("صفر کردن مصرف")
        expect(card.get_by_role("alert")).to_have_count(0)
        expect(card.get_by_label("ترافیک مسیر")).to_contain_text("0 B")
        switch.click()
        expect(self.page.get_by_role("alertdialog")).to_have_count(0)
        expect(card.get_by_role("switch")).to_be_disabled()
        self.assertEqual(actions, ["reset", "disable"])
        stop_requests.pop().fulfill(json={"ok": True})
        expect(card.get_by_role("switch", name="روشن کردن مسیر")).not_to_be_checked()
        expect(card.get_by_role("button", name="تست سرعت مسیر")).to_be_disabled()
        expect(card.get_by_label("ترافیک مسیر")).to_contain_text("نرخ لحظه‌ای در دسترس نیست")
        card.get_by_role("switch", name="روشن کردن مسیر").press("Space")
        expect(self.page.get_by_role("alertdialog")).to_have_count(0)
        expect(switch).to_be_checked()
        expect(card.get_by_role("button", name="تست سرعت مسیر")).to_be_enabled()
        confirm("بازسازی مسیر")
        progress = card.locator(".arow")
        bar = progress.get_by_role("progressbar")
        expect(bar).to_have_accessible_name("ارسال درخواست بازسازی مسیر")
        self.assertIsNone(bar.get_attribute("aria-valuenow"))
        rebuild_requests.pop().fulfill(json={"ok": True})
        expect(bar).to_have_accessible_name("اعمال روی نود ورودی ایران · در انتظار گزارش نود")
        expect(bar).to_have_attribute("aria-valuenow", "50")
        expect(progress.locator(".aend")).to_have_text("1 از 2 نود")
        expect(card.locator(".iwrap")).to_have_count(0)
        expect(card.get_by_role("button", name="تست اتصال (پینگ)")).to_be_disabled()
        self.assertEqual(actions, ["reset", "disable", "enable", "rebuild"])

        def poll():
            with self.page.expect_response(lambda r: r.url.endswith("/api/directional")):
                self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")

        for width in (320, 390, 1280):
            self.resize(width, 844)
            self.assertTrue(progress.evaluate("""e => {
                const r = e.getBoundingClientRect()
                const card = e.closest('.direction-record')
                return e.scrollWidth <= e.clientWidth + 1 &&
                    r.top >= card.querySelector('.ltraf').getBoundingClientRect().bottom - 1 &&
                    r.bottom <= card.querySelector('.nact').getBoundingClientRect().top + 1
            }"""))
            if folder := os.environ.get("TNL_DIRECTION_SHOTS"):
                progress.evaluate("e => e.scrollIntoView({block:'center', behavior:'instant'})")
                progress.screenshot(path=str(Path(folder) / f"route-progress-{width}.png"))

        row["steps"][0].update(state="failed", detail="رابط تونل عضو در دسترس نیست")
        row["steps"][1]["state"] = "offline"
        poll()
        expect(progress.locator(".ast")).to_have_text("ناموفق")
        expect(progress.locator(".astep")).to_contain_text("ورودی ایران · رابط تونل عضو در دسترس نیست")
        expect(progress.locator(".astep")).to_contain_text("خروجی خارج · نود در دسترس نیست")
        for step in row["steps"]:
            step.update(state="applied", detail="")
        poll()
        expect(bar).to_have_attribute("aria-valuenow", "100")
        expect(progress.locator(".ast")).to_have_text("انجام شد")
        progress.get_by_role("button", name="بستن").click()
        expect(progress).to_have_count(0)
        expect(card.get_by_role("button", name="تست اتصال (پینگ)")).to_be_enabled()

        details = card.get_by_role("button", name="جزئیات مسیر")
        self.click_route_action(card, "جزئیات مسیر")
        expect(details).to_have_attribute("aria-expanded", "true")
        expect(progress).to_have_count(0)
        poll()
        expect(progress).to_have_count(0)

        row.update(paused=True, revision="stopping")
        row["steps"][1]["state"] = "sending"
        poll()
        expect(bar).to_have_accessible_name("توقف روی نود خروجی خارج · در حال ارسال تنظیمات")
        row["steps"][1]["state"] = "applied"
        poll()
        expect(bar).to_have_accessible_name("روی نودها متوقف شد")
        progress.get_by_role("button", name="بستن").click()
        expect(progress).to_have_count(0)
        expect(details).to_have_attribute("aria-expanded", "true")
        expect(card.locator(".route-meta")).to_contain_text("اندازهٔ بسته")
        poll()
        expect(progress).to_have_count(0)

        row.update(paused=False, revision="started-again")
        poll()
        expect(bar).to_have_accessible_name("روی نودها اعمال شد")
        progress.get_by_role("button", name="بستن").click()
        expect(progress).to_have_count(0)
        row["steps"][0]["state"] = "sending"
        poll()
        expect(bar).to_have_attribute("aria-valuenow", "50")
        row.update(error="تونل عضو حذف شده است", steps=[])
        poll()
        expect(progress.locator(".ast")).to_have_text("ناموفق")
        expect(bar).to_have_accessible_name("تونل عضو حذف شده است")
        expect(bar).not_to_have_class("abar spin")

    def assert_download_total_on_right(self, bar):
        download = bar.locator(".tot .din")
        upload = bar.locator(".tot .dout")
        expect(download).to_be_visible()
        expect(upload).to_be_visible()
        down, up = bar.locator(".tot").evaluate("""e => ['.din', '.dout'].map(selector =>
            e.querySelector(selector).getBoundingClientRect().toJSON())""")
        self.assertAlmostEqual(down["top"], up["top"], delta=1)
        self.assertGreaterEqual(down["left"], up["right"])

    def test_node_traffic_totals_match_rate_order(self):
        traffic = dict(rx_bps=12000, tx_bps=3000, rx_total=7 * 1024**3, tx_total=2 * 1024**3)
        node = dict(self.data["nodes"]["nodes"][0], online=True, traffic=traffic)
        self.page.route("**/api/nodes?*", lambda r: r.fulfill(json=dict(nodes=[node], uptime_window=24)))
        self.page.route("**/api/traffic?*", lambda r: r.fulfill(json=dict(
            node=traffic, tunnels=[dict(name="core1", **traffic)], portfw=[])))
        self.resize(390, 844)
        self.page.locator(".tabbar button").nth(1).click()
        card = self.page.locator(".card.node")
        bar = card.locator(".ndtraf")
        expect(bar.locator(".tot .din")).to_contain_text("7.00 GB")
        expect(bar.locator(".tot .dout")).to_contain_text("2.00 GB")
        self.assert_download_total_on_right(bar)
        card.locator(".chead").click()
        card.get_by_role("button", name="مشخصات", exact=True).click()
        self.assert_download_total_on_right(self.page.get_by_role("dialog").locator(".tf-fig"))

    def test_directional_cards_identify_source_destination_and_foreign_connector(self):
        nodes = [dict(id=k, name=v) for k, v in (("entry", "DE01"), ("exit", "SHATEL"), ("relay", "RESP-01"))]
        def lane(key, a, b, ip1, ip2, profile_a, profile_b):
            return dict(id=key, name=key, a_node=a, b_node=b, a_ip=ip1, b_ip=ip2, subnet="192.168.1.0/24",
                        a_carrier=profile_a, b_carrier=profile_b, fixed=True)
        paths = [lane("core1", "exit", "entry", "198.51.100.2", "192.0.2.1", "RAW · AH", "RAW · ESP"),
                 lane("core40", "entry", "relay", "192.0.2.4", "203.0.113.3", "RAW · ESP", "RAW · AH"),
                 lane("native41", "exit", "relay", "198.51.100.5", "203.0.113.6", "GRE", "GRE")]
        row = dict(id="123456789abc", name="route1", revision="r0", subnet="10.240.0.0/30", mtu=1180, up="core1", down="core40",
                   via="native41", ingress="entry", steps=[dict(node=n, role=r, state="applied", detail="")
                            for n, r in (("entry","entry"), ("exit","exit"), ("relay","relay"))],
                   traffic=dict(rx_bps=448000, tx_bps=418000, rx_total=int(1.38*1024**3), tx_total=int(3.75*1024**3)))
        self.page.route("**/api/directional", lambda r: r.fulfill(json=dict(routes=[row], paths=paths, nodes=nodes)))
        link = dict(id="member", name="core1", type="core", a_name="SHATEL", b_name="DE01", a_ip="192.0.2.1",
                    b_ip="198.51.100.2", a_online=True, b_online=True, a_health=dict(up=True, alive=True),
                    b_health=dict(up=True, alive=True), transport="raw", raw_profile="ah", raw_profile_down="esp",
                    subnet="192.168.1.0/24", enabled=True, **row["traffic"])
        self.page.route("**/api/fleet?*", lambda r: r.fulfill(json=dict(links=[link], total=1)))
        self.resize(390, 844)
        self.page.locator(".tabbar button").nth(2).click()
        seg = self.page.locator(".lseg button")
        seg.nth(1).click()
        core = self.page.locator(".lpane:not([inert]) .card.acc").first
        core.locator(".chead").click()
        route = self.page.locator(".direction-record")
        def metrics(card):
            return card.evaluate("""e => {
                const end = getComputedStyle(e.querySelector('.tnnode'))
                const sw = e.querySelector('.tsw').getBoundingClientRect()
                return [getComputedStyle(e).padding, end.borderRadius, end.padding, end.fontFamily,
                        sw.width, sw.height]
            }""")
        for width in (320,390,1280):
            self.resize(width,844)
            seg.nth(1).click()
            baseline = metrics(core)
            seg.nth(3).click()
            if route.locator(".chead").get_attribute("aria-expanded") == "false":
                route.locator(".chead").press("Enter")
            self.assertEqual(metrics(route), baseline)
            for box in route.locator(".hpeers .pn").all():
                self.assertGreaterEqual(box.evaluate("e => e.offsetWidth"), 24)
            download = route.get_by_role("region", name="دانلود از DE01", exact=True)
            upload = route.get_by_role("region", name="آپلود به DE01", exact=True)
            expect(route.get_by_role("region")).to_have_count(2)
            expect(download.get_by_role("listitem")).to_have_count(1)
            expect(upload.get_by_role("listitem")).to_have_count(2)
            expect(upload.locator(".route-stage")).to_have_text(["۱. ارسال به نود رابط", "۲. ارسال از رابط به مقصد"])
            for hop, member, profile, names, ips in (
                    (download.get_by_role("listitem"), "core1", "RAW · ESP", ["DE01","SHATEL"], ["192.0.2.1","198.51.100.2"]),
                    (upload.get_by_role("listitem").first, "native41", "GRE", ["SHATEL","RESP-01"], ["198.51.100.5","203.0.113.6"]),
                    (upload.get_by_role("listitem").last, "core40", "RAW · AH", ["RESP-01","DE01"], ["203.0.113.3","192.0.2.4"])):
                expect(hop.locator(".route-member")).to_have_text(member)
                expect(hop.locator(".ctag")).to_have_text(profile)
                expect(hop.locator(".route-role")).to_have_text(["فرستنده", "گیرنده"])
                expect(hop.locator(".tnn")).to_have_text(names)
                expect(hop.locator(".tna")).to_have_text(ips)
                self.assertTrue(hop.evaluate("""e => {
                    const [from, to] = [...e.querySelectorAll('.route-end')].map(n => n.getBoundingClientRect())
                    return from.left >= to.right
                }"""))
            expect(route.locator(".hpeers")).to_contain_text("ورودی DE01")
            expect(route.get_by_label("ترافیک مسیر")).to_be_visible()
            for tab, card in ((1, core), (3, route)):
                seg.nth(tab).click()
                bar = card.locator(".ltraf")
                self.assert_download_total_on_right(bar)
                positions = bar.locator(":scope > .iso, .tot b").evaluate_all(
                    "els => els.map(e => {const r=e.getBoundingClientRect();return r.top+r.height/2})")
                self.assertEqual(len(positions), 4)
                self.assertLess(max(positions) - min(positions), 2, (width, positions))
                self.assertTrue(bar.evaluate("e => e.scrollWidth <= e.clientWidth+1"))
            self.assertEqual(len(set(route.locator(".nact button").evaluate_all("bs => bs.map(b => b.offsetTop)"))), 1)
            self.assertTrue(route.evaluate("e => e.scrollWidth <= e.clientWidth+1"))
            expect(route.locator(".iwrap")).to_have_count(0)
            detail = route.get_by_role("button", name="جزئیات مسیر")
            self.click_route_action(route, "جزئیات مسیر")
            expect(detail).to_have_attribute("aria-expanded","true")
            expect(upload.get_by_role("listitem").first.locator(".route-leg-meta")).to_contain_text("192.168.1.0/24")
            info = route.locator(".route-meta")
            expect(info.locator("dt")).to_have_text(["آی‌پی داخلی DE01", "آی‌پی داخلی SHATEL", "شبکهٔ داخلی مسیر", "اندازهٔ بسته"])
            expect(info.locator("dd")).to_have_text(["10.240.0.1", "10.240.0.2", "10.240.0.0/30", "1180 بایت"])
            positions = info.locator("dt").evaluate_all("ds => ds.map(d => [d.offsetTop, d.offsetWidth])")
            self.assertEqual(positions[0], positions[1])
            self.assertEqual(positions[2], positions[3])
            self.assertGreater(positions[2][0], positions[0][0])
            expect(route.get_by_text("روی نودها اعمال شد")).to_be_visible()
            self.click_route_action(route, "جزئیات مسیر")
            if folder := os.environ.get("TNL_DIRECTION_SHOTS"):
                route.scroll_into_view_if_needed()
                route.screenshot(path=str(Path(folder) / f"parity-route-{width}.png"))
                seg.nth(1).click()
                core.scroll_into_view_if_needed()
                core.screenshot(path=str(Path(folder) / f"parity-core-{width}.png"))
        self.resize(390, 950)
        sample = dict(ok=True, secs=5, up_streams=2, down_streams=3, up_mbit=21, down_mbit=42)
        h = self.task_engine(route=lambda: row, link=link)
        h.stack.enter_context(patch.object(p, "api_link_speed", lambda d: sample))
        h.stack.enter_context(patch.object(p, "api_check_link", lambda d: dict(ok=True, a_online=True, b_online=True,
                                     a_health=link["a_health"], b_health=link["b_health"])))
        h.stack.enter_context(patch.object(p, "_direction_test", lambda d, speed: sample if speed else dict(ok=True, sent=20, received=20, rtt_ms=78.2)))
        def diagnostics(card, label):
            self.click_route_action(card, label)
            result = card.locator(".msg.ok")
            expect(result.locator(".chl")).to_have_count(2)
            return result
        seg.nth(1).click()
        expect(diagnostics(core, "تستِ پینگ").locator(".chh")).to_have_text("اتصال برقرار")
        baseline = diagnostics(core, "تستِ سرعتِ خودِ تونل")
        expect(baseline.locator(".chl").first).to_contain_text("42 Mbps")
        expect(baseline.locator(".chl").last).to_contain_text("21 Mbps")
        expect(baseline.locator(".chh .muted")).to_contain_text("2 جریانِ آپلود · 3 جریانِ دانلود")
        seg.nth(3).click()
        ping = diagnostics(route, "تست اتصال (پینگ)")
        expect(ping.locator(".chh")).to_have_text("اتصال برقرار")
        expect(ping.locator(".chl").first).to_have_text("20 پاسخ از 20 تلاش")
        expect(ping.locator(".chl").last).to_contain_text("78.2 میلی‌ثانیه")
        if folder := os.environ.get("TNL_ROUTE_RESULT_SHOTS"):
            ping.evaluate("e => e.scrollIntoView({block:'center', behavior:'instant'})")
            ping.screenshot(path=str(Path(folder) / "ping.png"))
        speed = diagnostics(route, "تست سرعت مسیر")
        expect(speed.locator(".chh .muted")).to_contain_text("3 جریانِ آپلود · 2 جریانِ دانلود")
        expect(speed.locator(".chl").first).to_contain_text("21 Mbps")
        expect(speed.locator(".chl").last).to_contain_text("42 Mbps")
        expect(speed).to_contain_text("زمان تست")
        if folder := os.environ.get("TNL_ROUTE_RESULT_SHOTS"):
            speed.evaluate("e => e.scrollIntoView({block:'center', behavior:'instant'})")
            speed.screenshot(path=str(Path(folder) / "speed.png"))
            self.resize(390, 1600)
            self.click_route_action(route, "جزئیات مسیر")
            route.evaluate("e => e.scrollIntoView({block:'center', behavior:'instant'})")
            route.screenshot(path=str(Path(folder) / "card.png"))
        sample["up_mbit"] = 0
        self.click_route_action(route, "تست سرعت مسیر")
        failed = route.get_by_role("alert")
        expect(failed.locator(".chl").first).to_contain_text("0 bps")
        expect(failed.locator(".chl").last).to_contain_text("42 Mbps")


        self.resize(390, 844)
        self.page.locator(".mtop button").last.click()
        expect(self.page.locator("html")).to_have_class("dark")
        seg.nth(1).click()
        core_surface = core.locator(".tnnode").first.evaluate("e => getComputedStyle(e).backgroundColor")
        seg.nth(3).click()
        expect(route.locator(".tnnode").first).to_have_css("background-color", core_surface)
        if folder := os.environ.get("TNL_DIRECTION_SHOTS"):
            route.evaluate("e => window.scrollBy(0, e.getBoundingClientRect().top + (e.offsetHeight - innerHeight) / 2)")
            route.screenshot(path=str(Path(folder) / "parity-route-dark.png"))

    def test_clear_finished_history_includes_all_pages_and_stays_empty_after_reload(self):
        self.resize(390, 844)
        page = self.page
        h = self.task_engine()
        for n in range(55):
            h.ops.observe(f"install-{n}", "nodes", "install", [p._operation_row("node", "test", "ok")], True)
        for state in ("run", "wait"):
            h.ops.observe(state, "nodes", "install", [p._operation_row("node", "test", state)], False)
        page.reload()
        page.locator(".op-shortcut:visible").click()
        clear = page.get_by_role("button", name="پاک‌کردن تاریخچه", exact=True)
        tabs = page.get_by_role("group", name="وضعیت عملیات")
        heading = page.get_by_role("heading", name="عملیات", exact=True)
        waiting = tabs.get_by_role("button", name="در صف")
        for width in (320, 390, 1280):
            self.resize(width, 844)
            for tab in tabs.get_by_role("button").all():
                tab.click()
                expect(clear).to_be_enabled()
                hbox, button, group = (el.bounding_box() for el in (heading, clear, tabs))
                self.assertLessEqual(hbox["y"] + hbox["height"], button["y"])
                self.assertLessEqual(button["y"] + button["height"], group["y"])
        self.resize(390, 844)
        done = page.get_by_role("button", name="پایان‌یافته")
        done.click()
        expect(done).to_contain_text("55")
        expect(page.locator(".op-link")).to_have_count(50)
        clear.click()
        confirm = page.get_by_role("alertdialog")
        confirm.get_by_role("button", name="انصراف").click()
        expect(done).to_contain_text("55")
        if folder := os.environ.get("TNL_FIX_SHOTS"):
            page.screenshot(path=str(Path(folder) / "clear-finished-history.png"), animations="disabled")
        waiting.click()
        clear.click()
        confirm.get_by_role("button", name="پاک‌کردن تاریخچه").click()
        expect(waiting).to_have_attribute("aria-pressed", "true")
        expect(page.locator(".op-link")).to_have_count(1)
        expect(waiting).to_contain_text("1")
        expect(tabs.get_by_role("button", name="در حال اجرا")).to_contain_text("1")
        expect(done).to_contain_text("0")
        expect(clear).to_be_disabled()
        page.reload()
        done.click()
        expect(page.locator(".op-page .empty")).to_have_text("عملیاتی در این بخش نیست.")
        expect(page.locator(".op-link")).to_have_count(0)

    def test_expired_operation_and_retryable_read_use_distinct_actions(self):
        self.resize(360, 800)
        self.task_engine()
        page = self.page
        url = "**/api/operations?id=missing"
        def temporary_failure(route):
            route.fulfill(status=503, json={"error": "دریافت اطلاعات ناموفق بود."})
        page.route(url, temporary_failure)
        page.goto(ORIGIN + "#operation=missing")
        notice = page.get_by_role("alert").filter(has_text="دریافت اطلاعات ناموفق بود.")
        retry = notice.get_by_role("button", name="تلاشِ دوباره")
        expect(retry).to_be_visible()
        self.assertEqual(retry.evaluate("e => getComputedStyle(e).fontFamily"),
                         page.locator(".op-page h1").evaluate("e => getComputedStyle(e).fontFamily"))
        page.unroute(url, temporary_failure)
        retry.click()
        expect(page.get_by_text("این عملیات در تاریخچه پیدا نشد.", exact=True)).to_be_visible()
        expect(page.get_by_role("button", name="تلاشِ دوباره")).to_have_count(0)
        expect(page.get_by_role("heading", name="جزئیات عملیات")).to_be_visible()
        if os.environ.get("TNL_MISSING_SHOT"):
            page.screenshot(path=os.environ["TNL_MISSING_SHOT"])
        page.get_by_role("button", name="همهٔ عملیات").click()
        expect(page.get_by_role("heading", name="عملیات", exact=True)).to_be_visible()

    def test_each_known_operation_renders_an_action_icon_in_the_history(self):
        h = self.task_engine()
        observed = {
            "nodes": ("install", "installBatch", "transfer", "stage", "updateAgent", "updateCore"),
            "tunnels": ("createLink", "editLink", "deleteLink"),
            "directional": ("routeApply", "enable", "disable"),
        }
        cases = {(scope, action) for groups in (p._OPERATION_ACTIONS, observed)
                 for scope, actions in groups.items() for action in actions}
        for scope, action in cases:
            h.ops.observe(scope + "-" + action, scope, action, [p._operation_row("1", "test1", "ok")], True)
        page = self.page
        self.resize(390, 844)
        page.reload()
        page.locator(".op-shortcut:visible").click()
        page.get_by_role("button", name="پایان‌یافته").click()
        icons = page.locator(".op-link .op-icon svg")
        expect(icons).to_have_count(len(cases))
        queue = page.locator(".op-page h1 svg").inner_html()
        for markup in icons.evaluate_all("icons => icons.map(icon => icon.innerHTML)"):
            self.assertTrue(markup)
            self.assertNotEqual(markup, queue)

    def test_operation_tunnel_rows_open_the_exact_core_or_system_card(self):
        page = self.page
        self.resize(390, 844)
        h = self.task_engine()
        links = [dict(id="link-" + name, name=name, type=kind, a_node="1", b_node="2", a_name="A", b_name="B",
                      a_ip="192.0.2.1", b_ip="192.0.2.2", enabled=True, transport="raw", raw_profile="ah",
                      subnet="192.168.1.0/24", tunnel_id=1)
                 for name, kind in (("core1", "core"), ("core10", "core"), ("native41", "gre"), ("native410", "gre"))]
        h.stack.enter_context(patch.object(p._LINKS, "snap", p._Snap(links)))
        h.stack.enter_context(patch.object(p, "api_traffic_reset", lambda _: {"ok": True}))
        h.stack.enter_context(patch.object(p, "api_check_link", lambda _: dict(ok=True, a_online=True, b_online=True,
            a_health={"up": False}, b_health={"up": False})))
        def listing(request):
            args = parse_qs(urlsplit(request.request.url).query)
            kind = args["kind"][0]
            query = args.get("q", [""])[0]
            matches = [link for link in links if (link["type"] == "core") == (kind == "core")
                       and p._q_match(query, [link["name"]])]
            request.fulfill(json={"links": matches, "total": len(matches)})
        page.route("**/api/fleet?*", listing)
        for index, scope, action in ((0, "core", "reset"), (2, "tunnels", "ping")):
            name, lid = links[index]["name"], links[index]["id"]
            jid = h.post(action, [lid], scope)
            self.assertEqual(h.end(jid)["counts"]["fail" if action == "ping" else "ok"], 1)
            page.goto(ORIGIN + "#operation=" + jid)
            page.get_by_role("button", name="مشاهدهٔ تونل " + name, exact=True).wait_for()
            page.locator(".op-rows li").first.click(position={"x": 40, "y": 15})
            pane = page.locator(".lpane:not([inert])").filter(has=page.locator("[data-rid]"))
            expect(pane.locator(".toolbar input")).to_have_value('"' + name + '"')
            expect(pane.locator("[data-rid]")).to_have_count(1)
            expect(pane.locator(f'[data-rid="{lid}"] .chead')).to_have_attribute("aria-expanded", "true")

    def test_operation_rows_open_live_nodes_proxies_and_routes(self):
        page = self.page
        self.resize(390, 844)
        h = self.task_engine()
        nodes = self.data["nodes"]["nodes"]
        def node_list(req):
            term = parse_qs(urlsplit(req.request.url).query).get("q", [""])[0]
            req.fulfill(json=dict(nodes=[n for n in nodes if p._q_match(term, [n["name"]])], uptime_window=24))
        page.route("**/api/nodes?*", node_list)
        proxies = [dict(id="p" + n, name="proxy-" + n, addr="192.0.2.9", nodes=[], tunnels=[], cdn=[], status={}) for n in ("1", "10")]
        routes = [dict(id="r" + n, name="route" + n, revision="v", ingress="1", up="l", down="l",
                       steps=[], traffic={}, subnet="10.240.0.0/30", mtu=1180) for n in ("1", "10")]
        path = dict(id="l", name="core1", a_node="1", b_node="2", a_ip="192.0.2.1", b_ip="192.0.2.2")
        page.route("**/api/proxies", lambda r: r.fulfill(json=dict(proxies=proxies)))
        page.route("**/api/directional", lambda r: r.fulfill(json=dict(routes=routes, paths=[path], nodes=nodes)))
        h.stack.enter_context(patch.object(p._PROXIES, "snap", p._Snap(proxies)))
        h.stack.enter_context(patch.object(p._M, "directional", {r["id"]: r for r in routes}))
        cases = [
            ("nodes", "updateCore", "1", "node-1", "1", {}),
            ("nodes", "installBatch", "0", "node-2", "2", {"node_id": "2"}),
            ("proxies", "ping", "p1", "proxy-1", "p1", {}),
            ("directional", "speed", "r1", "route1", "dir-r1", {}),
            ("directional", "routeApply", "2", "node-2", "2", {}),
        ]
        for scope, action, rid, name, card, fields in cases:
            with self.subTest(action=action):
                row = dict(p._operation_row(rid, name, "fail"), **fields)
                h.ops.observe(action, scope, action, [row], True, handle="r1")
                page.goto(ORIGIN + "#operation=" + action)
                expect(page.locator(".op-rows bdi")).to_have_text(name)
                page.locator(".op-rows li").click(position={"x": 40, "y": 15})
                pane = page.locator(".lpane:not([inert])").filter(has=page.locator("[data-rid]"))
                expect(pane.locator(".toolbar input")).to_have_value('"' + name + '"')
                expect(pane.locator("[data-rid]")).to_have_count(1)
                expect(pane.locator(f'[data-rid="{card}"] .chead')).to_have_attribute("aria-expanded", "true")

    def test_operation_rows_without_live_cards_have_no_navigation(self):
        page = self.page
        self.resize(390, 844)
        h = self.task_engine()
        h.stack.enter_context(patch.object(p._LINKS, "snap", p._Snap([dict(id="new", name="core40", type="core")])))
        for scope, action, rid, name in (
            ("core", "deleteLink", "old", "core40"), ("nodes", "deleteNode", "old", "DE01"),
            ("tunnels", "ping", "old", "native41"), ("directional", "speed", "old", "route1"),
            ("proxies", "ping", "old", "proxy1"), ("nodes", "installBatch", "0", "new-node"),
            ("nodes", "stage", "panel", "v1"),
        ):
            with self.subTest(scope=scope, action=action):
                jid = scope + "-" + action
                h.ops.observe(jid, scope, action, [p._operation_row(rid, name, "ok")], True)
                page.goto(ORIGIN + "#operation=" + jid)
                row = page.locator(".op-rows li")
                expect(row.locator("bdi")).to_have_text(name)
                expect(row.locator("button, a[href], [tabindex], [role=button], [role=link]")).to_have_count(0)
                row.click()
                expect(page).to_have_url(ORIGIN + "#operation=" + jid)
                expect(row.locator(".op-state")).to_be_visible()
        row = p._operation_row("link:new", "core40", "fail")
        h.ops.observe("failed-delete", "core", "deleteLink", [dict(row, link_id="new")], True)
        page.goto(ORIGIN + "#operation=failed-delete")
        expect(page.get_by_role("button", name="مشاهدهٔ تونل core40")).to_be_visible()

    def test_core_diagnostic_previews_expire_and_history_survives_reload(self):
        self.check_tunnel_previews("core", "core", 1)

    def test_system_diagnostic_previews_expire_and_history_survives_reload(self):
        self.check_tunnel_previews("gre", "tunnels", 0)

    def check_tunnel_previews(self, kind, scope, tab):
        page = self.page
        self.resize(390, 844)
        link = dict(id="l", name="test13", type=kind, a_name="SHATEL", b_name="DE01", enabled=True,
                    a_ip="192.0.2.1", b_ip="192.0.2.2", transport="raw", raw_profile="ah", raw_profile_down="esp", subnet="192.168.13.0/24")
        page.route("**/api/fleet?kind=" + scope + "*", lambda r: r.fulfill(json=dict(links=[link], total=1)))
        h = self.task_engine(link=link)
        release = threading.Event()
        self.addCleanup(release.set)
        def ping(_):
            release.wait(25)
            return dict(ok=True, a_online=True, b_online=True, a_health=dict(up=True, alive=True, rtt_ms=91),
                        b_health=dict(up=True, alive=True, rtt_ms=80))
        h.stack.enter_context(patch.object(p, "api_check_link", ping))
        h.stack.enter_context(patch.object(p, "api_link_speed", lambda _: dict(ok=True, secs=5, up_mbit=21, down_mbit=42,
                                                                             up_streams=2, down_streams=3)))
        page.locator(".tabbar button").nth(2).click()
        page.locator(".lseg button").nth(tab).click()
        card = page.locator(".lpane:not([inert]) [data-rid=l]")
        def expand():
            expect(card).to_be_visible()
            header = card.locator(".chead")
            if header.get_attribute("aria-expanded") != "true":
                header.press("Enter")
            expect(header).to_have_attribute("aria-expanded", "true")
        expand()
        def glyph(container):
            svg = container.locator("svg")
            expect(svg).to_be_visible()
            return svg.inner_html()
        ping_icon = glyph(card.get_by_role("button", name="تستِ پینگ", exact=True))
        speed_icon = glyph(card.get_by_role("button", name="تستِ سرعتِ خودِ تونل", exact=True))
        self.click_route_action(card, "تستِ پینگ")
        expect(card.locator(".msg")).to_contain_text("در حال")
        page.reload()
        expand()
        expect(card.locator(".msg")).to_contain_text("در حال")
        release.set()
        expect(card.locator(".chl")).to_have_count(2)
        expect(card.locator(".msg")).to_contain_text("91ms")
        expect(card.locator(".mres")).to_have_count(0, timeout=8000)
        self.click_route_action(card, "تستِ سرعتِ خودِ تونل")
        expect(card.locator(".msg")).to_contain_text("42 Mbps")
        page.reload()
        expand()
        with page.expect_response(lambda r: "/api/operations?" in r.url):
            page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        expect(card.locator(".mres")).to_have_count(0)
        page.locator(".op-shortcut:visible").click()
        page.get_by_role("button", name="پایان‌یافته").click()
        if scope == "tunnels":
            page.get_by_role("button", name="تمِ تیره").click()
            expect(page.locator("html")).to_have_class("dark")
        speed_card = page.locator(".op-link").filter(has_text="تست سرعت")
        ping_card = page.locator(".op-link").filter(has_text="تست پینگ")
        self.assertEqual(glyph(speed_card.locator(".op-icon")), speed_icon)
        self.assertEqual(glyph(ping_card.locator(".op-icon")), ping_icon)
        if folder := os.environ.get("TNL_OP_SHOTS"):
            page.screenshot(path=str(Path(folder) / ("diagnostic-icons-" + scope + ".png")), animations="disabled")
        speed_card.click()
        self.assertEqual(glyph(page.get_by_role("heading", name="تست سرعت", exact=True)), speed_icon)
        expect(page.locator(".op-rows")).to_contain_text("42 Mbps")
        expect(page.locator(".op-rows")).to_contain_text("21 Mbps")
        page.reload()
        expect(page.locator(".op-rows")).to_contain_text("2 جریانِ آپلود")
        page.get_by_role("button", name="همهٔ عملیات").click()
        ping_card.click()
        self.assertEqual(glyph(page.get_by_role("heading", name="تست پینگ", exact=True)), ping_icon)
        expect(page.locator(".op-rows")).to_contain_text("SHATEL")
        expect(page.locator(".op-rows")).to_contain_text("91ms")
        expect(page.locator(".op-rows")).to_contain_text("DE01")
        expect(page.locator(".op-rows")).to_contain_text("80ms")
        self.assertEqual(len(h.ops.read({})["jobs"]), 2)
        if folder := os.environ.get("TNL_OP_SHOTS"):
            page.screenshot(path=str(Path(folder) / ("ping-history-" + scope + ".png")), animations="disabled")

    def test_proxy_ping_and_kernel_action_results_are_only_archived_after_reload(self):
        page = self.page
        self.resize(390, 844)
        node = dict(self.data["nodes"]["nodes"][0], online=True)
        proxy = dict(id="px", name="proxy-1", addr="192.0.2.9", online=True, nodes=[], tunnels=[], cdn=[], status={})
        page.route("**/api/nodes?*", lambda r: r.fulfill(json=dict(nodes=[node], uptime_window=24)))
        page.route("**/api/proxies", lambda r: r.fulfill(json=dict(proxies=[proxy])))
        status = dict(ok=True, active=False, bbr_available=True, overridden=[])
        page.route("**/api/node-kernel-tune", lambda r: r.fulfill(json=status))
        h = self.task_engine(nodes=[node])
        h.stack.enter_context(patch.object(p._PROXIES, "snap", p._Snap([proxy])))
        h.stack.enter_context(patch.object(p, "api_proxy_test", lambda _: dict(ok=True, ms=31, reach=40)))
        def tune(_):
            status["active"] = True
            return dict(status)
        h.stack.enter_context(patch.object(p, "api_node_kernel_tune", tune))
        page.locator(".tabbar button").nth(1).click()
        node_card = page.locator(".lpane:not([inert]) [data-rid='1']")
        def open_tuning():
            node_card.locator(".chead").press("Enter")
            node_card.get_by_role("button", name="تیونینگِ شبکه").click()
            return page.get_by_role("dialog")
        modal = open_tuning()
        modal.get_by_role("button", name="روشن کردن", exact=True).click()
        expect(modal).to_contain_text("تیونینگ روشن شد")
        page.reload()
        modal = open_tuning()
        expect(modal.get_by_role("button", name="خاموش کردن", exact=True)).to_be_visible()
        expect(modal).not_to_contain_text("تیونینگ روشن شد")
        modal.get_by_role("button", name="انصراف").click()
        page.locator(".lseg button").nth(1).click()
        proxy_card = page.locator(".lpane:not([inert]) [data-rid=px]")
        proxy_card.locator(".chead").click()
        self.click_route_action(proxy_card, "تستِ اتصال")
        expect(proxy_card).to_contain_text("40ms")
        page.reload()
        proxy_card.locator(".chead").click()
        expect(proxy_card.get_by_role("button", name="تستِ اتصال")).to_be_visible()
        expect(proxy_card).not_to_contain_text("40ms")
        page.locator(".op-shortcut:visible").click()
        page.get_by_role("button", name="پایان‌یافته").click()
        expect(page.locator(".op-link")).to_have_count(2)
        page.locator(".op-link").filter(has_text="تست پینگ").click()
        expect(page.locator(".op-rows")).to_contain_text("31ms")
        expect(page.locator(".op-rows")).to_contain_text("40ms")

    def test_core_operation_keeps_its_timer_cancel_and_dismiss_controls(self):
        self.resize(390, 844)
        link = dict(id="member", name="core1", type="core", a_name="SHATEL", b_name="DE01",
                    a_ip="192.0.2.1", b_ip="198.51.100.1", subnet="192.168.1.0/24", transport="udp", enabled=True)
        act = dict(key="link:member", link="member", state="run", step="بازسازی تونل", started=10, sn=2, pct=50, can=True)
        self.page.route("**/api/fleet?*", lambda r: r.fulfill(json=dict(links=[link], total=1)))
        self.page.route("**/api/acts", lambda r: r.fulfill(json=dict(acts={act["key"]: act}, now=13)))
        def cancel(req):
            self.assertEqual(req.request.post_data_json, {"act": act["key"]})
            act.update(state="cancel", ended=13, can=False)
            req.fulfill(json={"ok": True})
        self.page.route("**/api/act-cancel", cancel)
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").nth(1).click()
        self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        progress = self.page.locator(".lpane:not([inert]) .arow")
        expect(progress.locator(".aclock")).to_have_text("00:03")
        expect(progress.get_by_role("progressbar", name="بازسازی تونل")).to_have_attribute("aria-valuenow", "50")
        progress.get_by_role("button", name="لغو").click()
        expect(progress.locator(".ast")).to_have_text("لغو شد")
        progress.get_by_role("button", name="بستن").click()
        expect(progress).to_have_count(0)

    def test_tunnel_actions_share_one_row_and_the_panel_font(self):
        self.resize(390, 844)
        self.page.locator(".tabbar button").nth(2).click()
        for tab in (0, 1):
            self.resize(390, 844)
            if tab == 1:
                self.page.locator(".mtop button").last.click()
            self.page.locator(".lseg button").nth(tab).click()
            self.page.mouse.move(0, 0)
            buttons = self.page.locator(".lpane:not([inert]) .tunnel-actions > button")
            expect(buttons).to_have_count(2)
            for width in (320, 360, 390, 768, 1280):
                with self.subTest(tab=tab, width=width):
                    self.resize(width, 844)
                    metrics = buttons.evaluate_all("""buttons => buttons.map(b => {
                        const {width, height, top, left, right} = b.getBoundingClientRect()
                        const r = document.createRange()
                        r.selectNodeContents(b.lastChild)
                        const text = r.getBoundingClientRect()
                        const css = getComputedStyle(b)
                        return {width, height, top, fits: text.left >= left && text.right <= right,
                            font: css.fontFamily, bg: css.backgroundColor}
                    })""")
                    first = metrics[0]
                    for button in metrics:
                        self.assertAlmostEqual(button["width"], first["width"], delta=1)
                        self.assertAlmostEqual(button["top"], first["top"], delta=1)
                        self.assertEqual(button["height"], first["height"])
                        self.assertGreaterEqual(button["height"], 44)
                        self.assertTrue(button["fits"])
                        self.assertIn("Vazirmatn", button["font"])
                        self.assertEqual(button["bg"], first["bg"])
                    if tab == 1 and width in (320, 390) and (folder := os.environ.get("TNL_DIRECTION_SHOTS")):
                        self.page.screenshot(path=str(Path(folder) / f"toolbar-{width}.png"))

    def test_foreign_bridge_builders_use_the_selected_legs(self):
        self.resize(390, 844)
        nodes = [dict(id=name, name=name, online=True, info={"ips": {"eth0": [f"192.0.2.{i}"]}})
                 for i, name in enumerate(("IR", "DE01", "DE03", "DE02"), 1)]
        def path(key, a, b):
            return dict(id=key, name=key, a_node=a, b_node=b, a_ip="192.0.2.1", b_ip="192.0.2.2",
                        a_carrier="AH", b_carrier="ESP", fixed=True, pin=key)
        paths = [path("core1", "DE02", "IR"), path("core2", "IR", "DE01")]
        self.page.route("**/api/node-names*", lambda r: r.fulfill(json={"nodes": nodes}))
        self.page.route("**/api/directional", lambda r: r.fulfill(json=dict(nodes=nodes, paths=paths, routes=[])))
        self.page.route("**/api/next-port", lambda r: r.fulfill(json={"port": 44000}))
        built, acts = [], {}
        def create(r):
            payload = r.request.post_data_json
            key = "new:" + payload["type"]
            built.append(payload)
            acts[key] = dict(key=key, state="run", si=1, page="core" if payload["type"] == "core" else "tunnels")
            r.fulfill(json={"ok": True, "act": key})
        self.page.route("**/api/create-tunnel", create)
        self.page.route("**/api/acts", lambda r: r.fulfill(json={"acts": acts, "now": 1}))
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").filter(has_text="جهت‌دار").click()
        self.page.get_by_role("button", name="مسیر جدید").click()
        modal = self.page.get_by_role("dialog").first
        def choose(scope, field, name):
            scope.get_by_label(field, exact=True).click()
            self.page.get_by_role("radio", name=name, exact=True).click()
        choose(modal, "نود ورودی", "IR")
        up, down = modal.locator("fieldset").all()
        choose(up, "نود مقصد", "DE02")
        choose(down, "نود مبدأ", "DE01")
        subnet = modal.get_by_label("شبکهٔ داخلی مسیر")
        subnet.fill("10.241.8.0/30")
        for selector in (".msticky h3", "legend", ".fld label", ".fld .msbtn", ".fldhint", ".mfoot button"):
            element = modal.locator(selector).first
            self.assertEqual(element.evaluate("e => getComputedStyle(e).fontFamily"),
                             self.page.evaluate("getComputedStyle(document.body).fontFamily"))
        self.assertEqual(subnet.get_attribute("dir"), "ltr")
        self.assertTrue(self.page.evaluate("Array.from(document.fonts).some(f => f.family === 'Vazirmatn' && f.status === 'loaded')"))

        for native in (False, True):
            with self.subTest(native=native):
                source, target = ("DE01", "DE02") if native else ("DE02", "DE01")
                if native:
                    choose(up, "نود مقصد", source)
                    choose(down, "نود مبدأ", target)
                button = modal.get_by_role("button", name="ساخت تونل سیستمی" if native else "ساخت تونل هسته")
                button.click()
                client = modal.get_by_label("نودِ مبدأ" if native else "نودِ کلاینت", exact=True)
                server = modal.get_by_label("نودِ مقصد" if native else "نودِ سرور", exact=True)
                expect(client).to_have_text(source)
                expect(server).to_have_text(target)
                if not native:
                    if folder := os.environ.get("TNL_DIRECTION_SHOTS"):
                        self.page.screenshot(path=str(Path(folder) / "bridge-core.png"))
                    modal.locator(".mx").click()
                    expect(subnet).to_have_value("10.241.8.0/30")
                    button.click()
                modal.locator(".mfoot .primary").click()
                expect(subnet).to_have_value("10.241.8.0/30")
                payload = built[-1]
                self.assertEqual((payload["a_node"], payload["b_node"]), (source, target))
                if not native:
                    self.assertEqual((payload["type"], payload["server_side"]), ("core", "b"))
                else:
                    self.assertEqual(payload["type"], "vxlan")
                rid = "bridge-" + payload["type"]
                paths.append(path(rid, source, target))
                acts["new:" + payload["type"]].update(state="done", link=rid)
                via = modal.get_by_label("تونل رابط آپلود", exact=True)
                if not native:
                    expect(via).to_contain_text(rid)
                else:
                    via.click()
                    expect(self.page.get_by_role("radio").filter(has_text=rid)).to_be_visible()
                    self.page.keyboard.press("Escape")
        for n in nodes:
            if n["id"] == "DE01":
                n["online"] = False
        for label in ("ساخت تونل هسته", "ساخت تونل سیستمی"):
            modal.get_by_role("button", name=label).click()
            expect(self.page.get_by_text("یکی از نودهای انتخاب‌شده برای تونل رابط در دسترس نیست.").first).to_be_visible()
            expect(subnet).to_have_value("10.241.8.0/30")
        self.assertEqual(len(built), 2)

    def test_tab_highlight_follows_the_button_when_scrollbars_or_labels_change_width(self):
        nodes = [{**self.data["nodes"]["nodes"][0], "id": str(i)} for i in range(88)]
        with self.runtime.chromium.launch(executable_path=os.environ.get("TNL_TEST_CHROMIUM"),
                                          ignore_default_args=["--hide-scrollbars"],
                                          args=["--disable-features=OverlayScrollbar"]) as browser:
            page = browser.new_page(viewport={"width": 1366, "height": 768}, reduced_motion="reduce")
            page.route(ORIGIN + "**", self.serve)
            page.route("**/api/nodes?*", lambda route: route.fulfill(json={"nodes": nodes, "uptime_window": 24}))
            page.goto(ORIGIN)
            expect(page.locator(".gauges")).to_be_visible()

            def aligned(selector):
                page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                page.wait_for_function("""selector => {
                    const track = document.querySelector(selector)
                    const button = track.querySelector('button[aria-pressed=true]').getBoundingClientRect()
                    const thumb = track.querySelector('.lthumb').getBoundingClientRect()
                    return thumb.width > 0 && Math.abs(thumb.left - button.left) <= 1
                        && Math.abs(thumb.right - button.right) <= 1
                }""", arg=selector, timeout=3000)

            outer = ".lseg:not(.nested)"
            for nav in (1, 2, 4):
                page.locator(".nav .navi").nth(nav).click()
                if nav == 1:
                    expect(page.locator(".card.node")).to_have_count(len(nodes))
                    page.wait_for_function("document.documentElement.scrollHeight > innerHeight")
                    aligned(outer)
                tabs = page.locator(outer + " button")
                expect(tabs.first).to_be_visible()
                for tab in tabs.all():
                    tab.click()
                    aligned(outer)
                if nav == 4:
                    tabs.nth(1).click()
                    nested = ".lseg.nested"
                    for tab in page.locator(nested + " button").all():
                        tab.click()
                        aligned(nested)
                    # A late font or wider label can resize the selected tab without resizing the pager.
                    page.add_style_tag(content=".lseg.snug button[aria-pressed=true] { padding-inline: 32px }")
                    aligned(outer)

    def card_boxes(self, cards):
        return cards.evaluate_all("""async cards => {
            const bodies = cards.flatMap(card => [...card.querySelectorAll('.cbody, .cbody-in')])
            await Promise.all(bodies.flatMap(el => el.getAnimations().map(animation => animation.finished)))
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(resolve, 0))))
            return cards.map(c => [c.offsetLeft, c.offsetTop, c.offsetWidth, c.offsetHeight])
        }""")

    def test_login_uses_panel_theme_icons_and_system_motion_preference(self):
        self.resize(393, 851)
        panel_theme = self.page.locator(".mtop button").last
        glyph = "svg => svg.innerHTML"
        moon = panel_theme.locator("svg").evaluate(glyph)
        panel_theme.click()
        sun = panel_theme.locator("svg").evaluate(glyph)
        self.assertNotEqual(moon, sun)
        self.page.goto(ORIGIN + "login.html")
        theme = self.page.locator("button:not(main button)")
        expect(theme).to_have_count(1)
        for name, shape in (("نمایش تم روشن", sun), ("نمایش تم تیره", moon)):
            expect(theme).to_have_accessible_name(name)
            self.assertEqual(theme.locator("svg").evaluate(glyph), shape)
            expect(self.page.locator("#seal svg")).to_have_css("stroke", theme.evaluate("el => getComputedStyle(el).color"))
            theme.click()

        pulse = self.page.locator("#relayDot")
        fixed = pulse.get_attribute("cx")
        self.page.clock.install()
        self.page.clock.run_for(240)
        expect(pulse).to_have_attribute("cx", fixed)
        self.page.emulate_media(reduced_motion="no-preference")
        self.page.clock.run_for(240)
        expect(pulse).not_to_have_attribute("cx", fixed)
        expect(theme).to_have_count(1)

    def test_dashboard_keeps_one_sky_across_navigation_theme_and_motion_changes(self):
        self.resize(393, 851)
        sky = self.page.locator(".orbital-sky")
        canvas = sky.locator("canvas")
        pulse = sky.locator("#relayDot")
        expect(sky).to_have_count(1)
        expect(sky).to_have_attribute("aria-hidden", "true")
        expect(sky).to_have_css("pointer-events", "none")
        expect(sky.locator("svg")).to_have_attribute("viewBox", "0 0 393 851")

        original = canvas.element_handle()
        light_stars = canvas.evaluate("el => el.getContext('2d').fillStyle")
        self.page.locator(".mtop button").last.click()
        self.page.wait_for_function("light => document.querySelector('.orbital-sky canvas').getContext('2d').fillStyle !== light", arg=light_stars)
        self.page.locator(".tabbar button").nth(1).click()
        expect(self.page.locator(".card.node").first).to_be_visible()
        self.assertTrue(canvas.evaluate("(el, original) => el === original", original))
        self.resize(1280, 812)
        expect(sky.locator("svg")).to_have_attribute("viewBox", "0 0 1280 812")

        self.page.clock.install()
        fixed = pulse.get_attribute("cx")
        self.page.clock.run_for(250)
        expect(pulse).to_have_attribute("cx", fixed)
        self.page.emulate_media(reduced_motion="no-preference")
        self.page.clock.run_for(250)
        expect(pulse).not_to_have_attribute("cx", fixed)

    def open_core_editor(self, ips, names, **changes):
        nodes = [dict(id=k, name=names[k], info={"ips": {"eth0": v}}, online=True) for k, v in ips.items()]
        link = dict(id="raw1", name="core1", tunnel_id=1, type="core", transport="raw", subnet="192.168.1.0/24",
                    a_node="1", b_node="2", a_name=names["1"], b_name=names["2"], a_ip=ips["1"][0], b_ip=ips["2"][0],
                    server_side="a", raw_profile="ah", raw_profile_down="esp")
        link.update(changes)
        self.page.route("**/api/node-names*", lambda r: r.fulfill(json={"nodes": nodes}))
        self.page.route("**/api/fleet?kind=core*", lambda r: r.fulfill(json={"links": [link], "total": 1}))
        posted = []
        def capture(route):
            posted.append(route.request.post_data_json)
            route.fulfill(json={"ok": True, "act": "test"})
        self.page.route("**/api/edit-link", capture)
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").nth(1).click()
        card = self.page.locator(".lpane:not([inert]) [data-rid='raw1']")
        card.locator(".chead").click()
        card.get_by_role("button", name="ویرایش", exact=True).click()
        editor = self.page.locator(".modal.edit")
        editor.get_by_role("tab", name="اتصال").click()
        return editor, posted

    def test_raw_profiles_and_addresses_submit_one_edited_tunnel(self):
        self.resize(393, 851)
        ips = {"1": ["198.51.100.1", "198.51.100.11"], "2": ["192.0.2.2", "192.0.2.12"]}
        editor, posted = self.open_core_editor(ips, {"1": "DE01", "2": "SHATEL"}, a_raw_down_ip=ips["1"][1])
        up = editor.get_by_role("button", name="آپلود به DE01", exact=True)
        down = editor.get_by_role("button", name="دانلود از DE01", exact=True)
        expect(up).to_have_text(ips["1"][0])
        expect(down).to_have_text(ips["1"][1])
        pick = editor.get_by_role("button", name="دانلود به SHATEL", exact=True)
        pick.click()
        menu = self.page.get_by_role("dialog", name="دانلود به SHATEL", exact=True)
        inherited = menu.get_by_role("radio", name="مانند آپلود " + ips["2"][0], exact=True)
        expect(inherited).to_be_checked()
        menu.get_by_role("radio", name=ips["2"][1], exact=True).press("Enter")
        expect(pick).to_be_focused()
        expect(pick).to_have_text(ips["2"][1])
        editor.get_by_role("button", name="آپلود با gre", exact=True).click()
        editor.get_by_role("button", name="آپلود با ah", exact=True).click()
        editor.locator(".dirsum").scroll_into_view_if_needed()
        self.assertTrue(editor.locator(".dirsum").evaluate("(el) => el.scrollWidth <= el.clientWidth"))
        if os.environ.get("TNL_RAW_SCREENSHOT"):
            self.page.screenshot(path=os.environ["TNL_RAW_SCREENSHOT"])
        with self.page.expect_request("**/api/edit-link"):
            editor.locator(".mfoot .primary").click()
        self.assertEqual(len(posted), 1)
        self.assertEqual([posted[0][k] for k in ("id", "raw_profile", "raw_profile_down", "a_ip", "a_raw_down_ip", "b_raw_down_ip")],
                         ["raw1", "ah", "esp", ips["1"][0], ips["1"][1], ips["2"][1]])

    def test_http_direction_methods(self):
        self.check_direction_methods("http", False)

    def test_grpc_direction_methods(self):
        self.check_direction_methods("grpc", True)

    def test_ws_direction_methods(self):
        self.check_direction_methods("ws", False)

    def test_create_flow_fields_follow_the_selected_paths(self):
        self.resize(360, 800)
        nodes = [dict(id=str(i), name=name, host=ip, online=True, info={"ips": {"eth0": [ip]}})
                 for i, name, ip in [(1, "DE01", "192.0.2.1"), (2, "SHATEL", "198.51.100.2")]]
        self.page.route("**/api/node-names*", lambda r: r.fulfill(json={"nodes": nodes}))
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").nth(1).click()
        self.page.locator(".lpane:not([inert])").get_by_role("button", name="افزودن تونل").click()
        editor = self.page.locator(".modal").last
        editor.get_by_role("tab", name="اتصال").click()
        editor.get_by_role("radiogroup", name="نوعِ اتصال", exact=True).get_by_role("radio", name=re.compile("CDN")).click()
        editor.get_by_role("radiogroup", name="نوعِ اتصال روی CDN").get_by_role("radio", name=re.compile("http", re.I)).click()
        cards = editor.locator(".cdn-path-choice")
        for card in cards.all():
            card.get_by_role("radio", name="تکه‌ای و موازی").click()
        batch = editor.get_by_label(re.compile("مبنای بافر گیرنده"))
        streams = editor.get_by_label(re.compile("تعداد جریان‌های پایه"))
        expect(batch).to_have_accessible_description(RECEIVER_BUFFER_HINT)
        workers = editor.get_by_label(re.compile("کارگرِ آپلود"))
        workers.fill("4")
        expect(batch).to_have_count(0)
        workers.fill("8")
        expect(batch).to_have_accessible_description(re.compile("از 257 کیلوبایت"))
        expect(streams).to_have_accessible_description(re.compile("چهار جریان.*خودکار"))
        batch.fill("32")
        streams.fill("3")
        self.assertTrue(editor.locator(".cdn-shape-fields").evaluate("e => e.scrollWidth <= e.clientWidth"))
        cards.first.get_by_role("radio", name="مستقیم").click()
        expect(editor.locator(".cdn-shape-fields")).to_have_count(0)
        cards.last.get_by_role("radio", name="مستقیم").click()
        expect(editor.get_by_label(re.compile("اندازهٔ آپلود"))).to_have_value("32")
        expect(editor.get_by_label(re.compile("جریانِ حامل"))).to_have_value("3")
        with self.page.expect_request("**/api/create-tunnel") as sent:
            editor.locator(".mfoot .primary").click()
        body = sent.value.post_data_json
        self.assertEqual((body["cdn_uplink"], body["cdn_downlink"], body["http_up_batch_kb"], body["http_streams"]),
                         ("direct", "direct", 32, 3))

    def check_direction_methods(self, carrier, ech):
        self.resize(390, 844)
        editor, posted = self.open_core_editor({"1": ["192.0.2.1"], "2": ["198.51.100.2"]},
            {"1": "DE01", "2": "SHATEL"}, transport="ws", cdn_carrier=carrier, ws_tls=True, ech=ech,
            ws_host="cdn.example.org", edge_ip="203.0.113.1:443", port=25303, http_direct_return=True,
            cdn_uplink="direct", cdn_downlink="chunked")
        up_name, down_name = "آپلود از SHATEL به DE01", "دانلود از DE01 به SHATEL"
        up = editor.get_by_role("radiogroup", name=up_name, exact=True)
        down = editor.get_by_role("radiogroup", name=down_name, exact=True)
        up_method = editor.get_by_role("radiogroup", name="روش اتصال برای " + up_name)
        down_method = editor.get_by_role("radiogroup", name="روش اتصال برای " + down_name)
        expect(up.get_by_role("radio", name="مستقیم")).to_be_checked()
        expect(up_method).to_have_count(0)
        expect(down_method.get_by_role("radio", name="تکه‌ای و موازی")).to_be_checked()
        carrier_title = "نوعِ اتصال روی CDN"
        def typography(text):
            return text.evaluate("""el => {
                const s = getComputedStyle(el)
                return [s.fontFamily, s.fontSize, s.fontWeight, s.lineHeight, s.letterSpacing]
            }""")
        carrier_label = editor.get_by_text(carrier_title, exact=True)
        heading = typography(carrier_label)
        label_color = carrier_label.evaluate("e => getComputedStyle(e).color")
        carrier_options = editor.get_by_role("radiogroup", name=carrier_title)
        option = typography(carrier_options.get_by_text("http", exact=True))
        cards = editor.locator(".cdn-paths > fieldset")
        expect(cards).to_have_count(2)
        for card, title in zip(cards.all(), (up_name, down_name)):
            legend = card.locator("legend")
            expect(legend).to_have_text(title)
            self.assertEqual(typography(legend), heading)
            self.assertEqual(legend.evaluate("e => getComputedStyle(e).color"), label_color)
            self.assertEqual(card.evaluate("e => getComputedStyle(e).borderTopStyle"), "solid")
        for group, choice in ((up, "مستقیم"), (down, "CDN"), (down_method, "تکه‌ای و موازی")):
            self.assertEqual(typography(group.get_by_text(choice, exact=True)), option)
            self.assertEqual(group.get_by_text(choice, exact=True).evaluate("e => getComputedStyle(e).textAlign"), "center")
        up.get_by_role("radio", name="CDN").click()
        up_method.get_by_role("radio", name="تکه‌ای و موازی").press("Space")
        expect(up_method.get_by_role("radio", name="تکه‌ای و موازی")).to_be_checked()
        expect(editor.get_by_label(re.compile("مبنای بافر گیرنده"))).to_have_accessible_description(RECEIVER_BUFFER_HINT)
        expect(editor.get_by_label(re.compile("کارگرِ آپلود"))).to_have_value("48")
        editor.get_by_label(re.compile("کارگرِ آپلود")).fill("4")
        expect(editor.get_by_label(re.compile("مبنای بافر گیرنده"))).to_have_count(0)
        if carrier != "ws":
            expect(editor.get_by_label(re.compile("تعداد جریان‌های پایه"))).to_have_accessible_description(re.compile("چهار جریان.*خودکار"))
        down.get_by_role("radio", name="مستقیم").click()
        expect(down_method).to_have_count(0)
        down.get_by_role("radio", name="CDN").click()
        expect(down_method.get_by_role("radio", name="اتصال ماندگار")).to_be_checked()
        expect(editor.get_by_label(re.compile("تعداد جریان‌های پایه"))).to_have_count(0)
        for box in (up, down, up_method, down_method):
            self.assertTrue(box.evaluate("(e) => e.scrollWidth <= e.clientWidth"))
        if os.environ.get("TNL_PATH_SHOT"):
            editor.locator(".cdn-paths").scroll_into_view_if_needed()
            self.page.screenshot(path=os.environ["TNL_PATH_SHOT"])
        with self.page.expect_request("**/api/edit-link"):
            editor.locator(".mfoot .primary").click()
        body, = posted
        self.assertEqual(body["http_up_workers"], 4)
        self.assertNotIn("http_up_batch_kb", body)
        self.assertEqual((body["cdn_uplink"], body["cdn_downlink"], body.get("ech", False)),
                         ("chunked", "stream", ech))

    def test_raw_address_menu_aligns_fixed_and_selectable_endpoints(self):
        self.resize(390, 844)
        ips = {"1": ["192.0.2.201"], "2": ["198.51.100.184", "198.51.100.185"]}
        editor, posted = self.open_core_editor(ips, {"1": "DE01", "2": "RESP-01"}, raw_profile="ipcomp",
                                              raw_profile_down="ipcomp", b_raw_down_ip=ips["2"][1])
        summary = editor.locator(".dirsum")
        up = summary.get_by_role("button", name="آپلود از RESP-01")
        down = summary.get_by_role("button", name="دانلود به RESP-01")
        folder = os.environ.get("TNL_RAW_SHOTS")
        for width in (320, 390, 768):
            self.resize(width, 844)
            summary.scroll_into_view_if_needed()
            self.assertTrue(editor.locator(".pgrid").evaluate("""grid => {
                const bounds = grid.getBoundingClientRect()
                return [...grid.querySelectorAll(".dirchip")].every(chip => {
                    const r = chip.getBoundingClientRect()
                    return r.left >= bounds.left - 1 && r.right <= bounds.right + 1
                })
            }"""))
            self.assertEqual(summary.locator("select").count(), 0)
            for lane in summary.locator(".dirpick").all():
                fixed = lane.locator("output")
                pick = lane.locator(".msbtn")
                expect(fixed).to_have_text(ips["1"][0])
                f, p = fixed.bounding_box(), pick.bounding_box()
                self.assertAlmostEqual(f["width"], p["width"], delta=1)
                self.assertAlmostEqual(f["height"], p["height"], delta=1)
                self.assertGreaterEqual(p["height"], 44)
                if width == 320:
                    self.assertAlmostEqual(f["x"], p["x"], delta=1)
                else:
                    self.assertAlmostEqual(f["y"], p["y"], delta=1)
            if folder and width in (320, 390):
                self.page.screenshot(path=str(Path(folder) / f"endpoints-{width}.png"))
            down.click()
            menu = self.page.get_by_role("dialog", name="دانلود به RESP-01", exact=True)
            selected = menu.get_by_role("radio", name=ips["2"][1], exact=True)
            expect(selected).to_be_checked()
            expect(selected).to_be_in_viewport()
            self.assertEqual(selected.locator(".msl").get_attribute("dir"), "ltr")
            if folder and width == 390:
                self.page.screenshot(path=str(Path(folder) / "address-list.png"))
            self.page.keyboard.press("Escape")
            expect(down).to_be_focused()
        down.click()
        self.page.get_by_role("radio", name="مانند آپلود " + ips["2"][0], exact=True).click()
        up.click()
        self.page.get_by_role("radio", name=ips["2"][1], exact=True).click()
        expect(down).to_have_text(ips["2"][1])
        expect(summary.locator(".down .fldhint")).to_have_text("مانند آپلود")
        with self.page.expect_request("**/api/edit-link"):
            editor.locator(".mfoot .primary").click()
        self.assertEqual((posted[0]["b_ip"], posted[0]["b_raw_down_ip"]), (ips["2"][1], ""))

    def test_removed_raw_address_can_be_replaced_with_the_single_current_address(self):
        self.resize(390, 844)
        ips = {"1": ["192.0.2.10"], "2": ["198.51.100.20"]}
        missing = "192.0.2.19"
        editor, posted = self.open_core_editor(ips, {"1": "DE01", "2": "RESP-01"}, a_raw_down_ip=missing)
        down = editor.get_by_role("button", name="دانلود از DE01", exact=True)
        expect(down).to_have_text(missing)
        expect(down).to_have_attribute("aria-invalid", "true")
        down.click()
        menu = self.page.get_by_role("dialog", name="دانلود از DE01", exact=True)
        old = menu.get_by_role("radio", name=missing + " روی نود نیست", exact=True)
        expect(old).to_be_disabled()
        expect(old).to_be_checked()
        option = menu.get_by_role("radio", name="مانند آپلود " + ips["1"][0], exact=True)
        expect(option).to_be_focused()
        option.press("Enter")
        expect(editor.locator(".dirsum .dirpick.has-ips")).to_have_count(0)
        expect(editor.locator(".dirsum .dirpick")).to_have_count(2)
        with self.page.expect_request("**/api/edit-link"):
            editor.locator(".mfoot .primary").click()
        self.assertEqual(posted[0]["a_raw_down_ip"], "")

    def test_touch_dismisses_deep_tunnel_editor_before_the_next_scroll(self):
        links = [dict(id=f"core{i}", name=f"core{i}", type="core", transport="udp", a_node="1",
                      b_node="2", a_name="east", b_name="west", a_ip="192.0.2.1", b_ip="192.0.2.2")
                 for i in range(60)]
        with self.browser.new_context(viewport={"width": 393, "height": 785}, is_mobile=True, has_touch=True) as ctx:
            page = ctx.new_page()
            page.route(ORIGIN + "**", self.serve)
            page.route("**/api/fleet?kind=core*", lambda r: r.fulfill(json={"links": links, "total": len(links)}))
            page.goto(ORIGIN + "#page=core")
            card = page.locator("[data-rid='core58']")
            card.locator(".chead").tap()
            edit = card.get_by_role("button", name="ویرایش", exact=True)
            edit.scroll_into_view_if_needed()
            edit.tap()
            close = page.locator(".modal.edit .mfoot button.ghost")
            expect(close).to_be_visible()
            before = page.evaluate("scrollY")
            self.assertGreater(before, 2000)
            page.evaluate("""() => {
                window.departingForms = []
                new MutationObserver(records => {
                    for (const record of records) for (const el of record.addedNodes)
                        if (el.matches?.('.modalov.leaving')) departingForms.push(el.childElementCount)
                }).observe(document.body, { childList: true })
            }""")
            close.tap()
            expect(edit).to_be_focused()
            self.assertAlmostEqual(page.evaluate("scrollY"), before, delta=1)
            cdp = ctx.new_cdp_session(page)
            try:
                for i in range(13):
                    cdp.send("Input.dispatchTouchEvent", dict(type="touchStart" if i == 0 else "touchMove",
                             touchPoints=[dict(x=196, y=175 + 27 * i)]))
                cdp.send("Input.dispatchTouchEvent", dict(type="touchEnd", touchPoints=[]))
            finally:
                cdp.detach()
            page.wait_for_function("before => scrollY < before - 150", arg=before)
            self.assertEqual(page.evaluate("departingForms"), [])
            expect(card.locator(".chead")).to_have_attribute("aria-expanded", "true")
            self.assertEqual(page.evaluate("location.hash"), "#page=core")

    def test_core_editor_and_nested_picker_hide_and_pause_the_sky_until_closed(self):
        self.resize(393, 851)
        link = {"id": "core10", "name": "core10", "type": "core", "transport": "udp",
                "a_node": "1", "b_node": "2", "a_name": "east", "b_name": "west",
                "a_ip": "192.0.2.1", "b_ip": "192.0.2.2"}
        self.page.route("**/api/fleet?kind=core*", lambda route: route.fulfill(json={"links": [link], "total": 1}))
        self.page.locator(".tabbar button").nth(2).click()
        self.page.locator(".lseg button").nth(1).click()
        card = self.page.locator(".lpane:not([inert]) [data-rid='core10']")
        card.locator(".chead").click()
        edit = card.get_by_role("button", name="ویرایش", exact=True)
        expect(edit).to_be_visible()
        self.page.emulate_media(reduced_motion="no-preference")
        sky = self.page.locator(".orbital-sky-panel")
        pulse = sky.locator("#relayDot")
        expect(sky).to_be_visible()
        expect(pulse).not_to_have_attribute("cx", pulse.get_attribute("cx"))
        self.click_route_action(card, "ویرایش")
        editor = self.page.locator(".modal.edit")
        expect(editor).to_contain_text("core10")
        expect(sky).to_be_hidden()
        editor.locator(".grid2 .msbtn").first.click()
        expect(self.page.locator(".selpop")).to_be_visible()
        expect(sky).to_be_hidden()
        self.page.keyboard.press("Escape")
        expect(self.page.locator(".selpop")).to_have_count(0)
        expect(editor).to_be_visible()
        expect(sky).to_be_hidden()
        frozen = pulse.get_attribute("cx")
        self.page.evaluate("() => new Promise(resolve => setTimeout(resolve, 180))")
        self.assertEqual(pulse.get_attribute("cx"), frozen)
        editor.locator(".mx").click()
        expect(sky).to_be_visible()
        expect(pulse).not_to_have_attribute("cx", frozen)

    def test_transfer_checkboxes_and_completed_steps(self):
        page = self.browser.new_page(viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True, reduced_motion="reduce")
        self.addCleanup(page.close)
        page.route(ORIGIN + "**", self.serve)
        nodes = [dict(self.data["nodes"]["nodes"][0], name="RESP-01", online=True)]
        page.route("**/api/nodes?*", lambda r: r.fulfill(json={"nodes": nodes}))
        page.route("**/api/transfer-prepare", lambda r: r.fulfill(json={"ok": True, "job": "transfer-test"}))
        details = dict(type="core", a_name="RESP-01", b_name="DE01", overlay=["10.1.0.1", "10.1.0.2"])
        tunnels = [dict(id=k, name=k, kind="core", peer="DE01", blocked=blocked, details=details)
                   for k, blocked in (("core40", ""), ("core41", ""), ("core42", "از قبل روی مقصد وجود دارد"))]
        inventory = dict(agent="present", core="present", existing=[], sourceTunnels=tunnels)
        job = dict(done=True, success=True, steps=[dict(label="آماده", state="ok")], transfer=inventory)
        page.route("**/api/install-status?*", lambda r: r.fulfill(json=job))
        sent = []
        def submit(r):
            sent.append(r.request.post_data_json)
            r.fulfill(json={"ok": True})
        page.route("**/api/transfer-run", submit)
        page.goto(ORIGIN)
        page.locator(".tabbar button").nth(1).tap()
        node = page.locator(".card.node").first
        node.locator(".chead").click()
        node.get_by_role("button", name="انتقال نود").click()
        dialog = page.get_by_role("dialog")
        dialog.get_by_placeholder("IR-02").fill("RESP-1")
        dialog.get_by_placeholder("192.0.2.22").fill("192.0.2.44")
        dialog.locator("input[type=password]").fill("test")
        dialog.get_by_role("button", name="آماده‌سازی مقصد").click()
        dialog.get_by_role("button", name="انتخاب تونل‌ها").click()
        all_links = dialog.get_by_role("checkbox", name="انتخاب همه")
        first = dialog.get_by_role("checkbox", name="core40", exact=False)
        second = dialog.get_by_role("checkbox", name="core41", exact=False)
        blocked = dialog.get_by_role("checkbox", name="core42", exact=False)
        clean = dialog.get_by_role("checkbox", name="پاک‌کردن تونل", exact=False)
        review = dialog.get_by_role("button", name="مرور انتقال")
        expect(review).to_be_disabled()
        expect(blocked).to_be_disabled()
        expect(clean).not_to_be_checked()
        dialog.get_by_role("button", name="نمایش جزئیات core40").click()
        expect(first).not_to_be_checked()
        dialog.get_by_role("button", name="بستن جزئیات core40").click()
        dialog.locator("label.nt-choice").filter(has_text="core40").click()
        expect(first).to_be_checked()
        self.assertTrue(all_links.evaluate("e => e.indeterminate"))
        expect(all_links).to_have_css("box-shadow", "none")
        all_links.press("Space")
        expect(first).to_be_checked()
        expect(second).to_be_checked()
        expect(blocked).not_to_be_checked()
        expect(all_links).to_be_checked()
        expect(dialog.locator(".nt-heading")).to_contain_text("2 از 2 انتخاب شده")
        self.assertTrue(all_links.evaluate("e => e.matches(':focus-visible') && getComputedStyle(e).outlineStyle !== 'none'"))
        all_links.press("Space")
        expect(review).to_be_disabled()
        clean.tap()
        expect(clean).to_be_checked()
        expect(clean).to_have_css("box-shadow", "none")
        expect(clean).to_have_css("outline-style", "none")
        for width, themed in ((390, False), (320, True)):
            page.set_viewport_size({"width": width, "height": 844})
            if themed:
                page.evaluate("document.documentElement.classList.add('dark')")
            for box in (all_links, first, clean):
                self.assertEqual(box.evaluate("e => [e.offsetWidth, e.offsetHeight, getComputedStyle(e).padding]"), [20, 20, "0px"])
            for el in dialog.locator(".nt-steps .done span").all():
                expect(el).to_have_css("background-color", "rgba(0, 0, 0, 0)")
            contrast = clean.evaluate(r"""e => {
                const luminance = rgb => rgb.match(/\d+/g).slice(0, 3).map(Number).map(c => {
                    const v = c / 255
                    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
                }).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0)
                const css = getComputedStyle(e)
                const values = [luminance(css.color), luminance(css.backgroundColor)].sort((a, b) => a - b)
                return (values[1] + 0.05) / (values[0] + 0.05)
            }""")
            self.assertGreaterEqual(contrast, 3)
            self.assertIn("Vazirmatn", dialog.locator(".nt-route strong").first.evaluate("e => getComputedStyle(e).fontFamily"))
            self.assertTrue(dialog.evaluate("e => e.scrollWidth <= e.clientWidth + 1"))
            if folder := os.environ.get("TNL_FIX_SHOTS"):
                dialog.screenshot(path=str(Path(folder) / f"transfer-{width}.png"))
        first.check()
        review.click()
        expect(dialog.get_by_text("نسخهٔ قبلی هر تونل موفق از مبدأ پاک می‌شود.")).to_be_visible()
        dialog.get_by_role("button", name="شروع انتقال").click()
        self.assertEqual(sent, [dict(job="transfer-test", links=["core40"], clean=True)])

    def test_fleet_traffic_reset_aligns_with_both_total_tiles(self):
        card = self.page.locator(".otraf")
        for width in (320, 393, 768, 1280):
            with self.subTest(width=width):
                self.resize(width, 844)
                self.page.wait_for_function("width => window.innerWidth === width", arg=width)
                left, right = card.evaluate("""card => {
                    const button = card.querySelector('.fleet-reset').getBoundingClientRect()
                    const tiles = Array.from(card.querySelectorAll('.ttile'), tile => tile.getBoundingClientRect())
                    return [button.left - Math.min(...tiles.map(t => t.left)),
                            button.right - Math.max(...tiles.map(t => t.right))]
                }""")
                self.assertAlmostEqual(left, 0, delta=0.5)
                self.assertAlmostEqual(right, 0, delta=0.5)

    def test_fleet_traffic_reset_confirms_and_refreshes_totals(self):
        summary = dict(self.data["summary"], fleet_rx_total=1024**3, fleet_tx_total=2*1024**3,
                       fleet_rx_bps=12000000, fleet_tx_bps=4000000)
        requests = []
        self.page.route("**/api/summary*", lambda r: r.fulfill(json=summary))
        self.page.route("**/api/traffic-reset", lambda r: requests.append(r))
        self.resize(360, 800)
        self.page.reload()
        card = self.page.locator(".otraf")
        totals = card.locator(".ttile b")
        reset = card.get_by_role("button", name="صفر کردن ترافیک کل")
        expect(totals).to_have_text(["1.00 GB", "2.00 GB"])
        reset.click()
        dialog = self.page.get_by_role("alertdialog")
        dialog.get_by_role("button", name="انصراف").click()
        expect(dialog).to_have_count(0)
        self.assertEqual(requests, [])
        for success in (False, True):
            reset.click()
            with self.page.expect_request("**/api/traffic-reset"):
                dialog.get_by_role("button", name="صفر کن").click()
            expect(reset).to_be_disabled()
            request = requests.pop()
            self.assertEqual(request.request.post_data_json, {"fleet": True})
            if success:
                summary.update(fleet_rx_total=0, fleet_tx_total=0)
            request.fulfill(status=200 if success else 500, json={"ok": success})
            expect(reset).to_be_enabled()
            expect(totals).to_have_text(["0 B", "0 B"] if success else ["1.00 GB", "2.00 GB"])
        expect(card.locator(".tf-top b")).to_have_text(["12 Mbps", "4.0 Mbps"])
        self.assertTrue(card.evaluate("e => e.scrollWidth <= e.clientWidth"))

    def test_resource_dials_fit_inside_phone_cards(self):
        self.resize(320, 568)
        gauges = self.page.locator(".gauge")
        expect(gauges).to_have_count(3)
        boxes = gauges.evaluate_all("""elements => elements.map(el => {
            const rect = node => { const r = node.getBoundingClientRect(); return [r.left, r.right] }
            return [rect(el.closest('.ocentral')), rect(el), rect(el.querySelector('svg'))]
        })""")
        for card, gauge, bounds in boxes:
            self.assertGreaterEqual(bounds[0], max(card[0], gauge[0]))
            self.assertLessEqual(bounds[1], gauge[1] + 1)
            self.assertLessEqual(gauge[1], card[1])

    def test_touch_controls_and_autofilled_fields_in_node_form(self):
        with self.browser.new_context(viewport={"width": 393, "height": 851}, has_touch=True,
                                      is_mobile=True, reduced_motion="reduce") as context:
            page = context.new_page()
            page.route(ORIGIN + "**", self.serve)
            page.goto(ORIGIN)
            expect(page.locator(".gauges")).to_be_visible()
            devtools = context.new_cdp_session(page)
            devtools.send("DOM.enable")
            devtools.send("CSS.enable")
            root = devtools.send("DOM.getDocument")["root"]["nodeId"]

            def force(selector, states):
                node = devtools.send("DOM.querySelector", {"nodeId": root, "selector": selector})["nodeId"]
                devtools.send("CSS.forcePseudoState", {"nodeId": node, "forcedPseudoClasses": states})

            def check_autofill(selector):
                field = page.locator(selector).first
                field.fill("sample")
                for focused in (True, False):
                    with self.subTest(theme=theme, field=selector, focused=focused):
                        if not focused:
                            field.blur()
                        field.scroll_into_view_if_needed()
                        bounds = field.bounding_box()
                        sample = {"x": int(bounds["x"] + bounds["width"] / 2),
                                  "y": int(bounds["y"] + bounds["height"] / 3), "width": 8, "height": 6}
                        ordinary = page.screenshot(clip=sample, caret="hide")
                        force(selector, ["autofill"])
                        try:
                            self.assertTrue(field.evaluate("el => el.matches(':autofill')"))
                            self.assertEqual(ordinary, page.screenshot(clip=sample, caret="hide"))
                            expect(field).to_have_value("sample")
                        finally:
                            force(selector, [])
                field.fill("")
                field.blur()

            page.locator(".tabbar button").nth(1).tap()
            for theme in ("light", "dark"):
                if theme == "dark":
                    page.locator(".mtop button").last.tap()
                    expect(page.locator("html")).to_have_class("dark")
                check_autofill(".lpane:not([inert]) input.search")
                page.keyboard.press("Control+k")
                check_autofill(".palin input")
                page.locator(".palin input").press("Escape")
                page.locator(".lpane:not([inert]) .tbtnrow button").first.tap()
                modal = page.get_by_role("dialog")
                expect(modal).to_be_visible()
                close = ".modal .mx"
                original = page.locator(close).evaluate("el => getComputedStyle(el).backgroundColor")
                force(close, ["hover"])
                expect(page.locator(close)).to_have_css("background-color", original)
                expect(page.locator(close)).to_have_css("-webkit-tap-highlight-color", "rgba(0, 0, 0, 0)")
                force(close, [])
                for selector in ('.modal input[placeholder="DE02"]', '.modal .authbox input[type="password"]',
                                 '.modal .authbox textarea', '.modal textarea.blist'):
                    if selector.endswith(".blist"):
                        modal.locator(".seg").first.get_by_role("radio").nth(1).tap()
                    elif selector.endswith("textarea"):
                        modal.locator(".authseg button").nth(1).tap()
                    check_autofill(selector)
                page.locator(close).tap()
                page.get_by_role("button", name="بستن بدون ذخیره").click()
                expect(modal).to_have_count(0)

    def test_fleet_reflows_and_keeps_the_form_footer_reachable(self):
        self.page.locator(".nav .navi").nth(1).click()
        cards = self.page.locator(".lpane:not([inert]) .card.node")
        expect(cards).to_have_count(6)
        for width, columns in [(320, 1), (840, 2), (841, 1), (1024, 2), (1280, 2), (1920, 4)]:
            with self.subTest(width=width):
                self.resize(width, 720)
                first_row = cards.evaluate_all("(cards) => cards.filter(c => c.offsetTop === cards[0].offsetTop).length")
                self.assertEqual(first_row, columns)
                self.assertEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
        self.page.locator(".lpane:not([inert]) .tbtnrow button").first.click()
        modal = self.page.get_by_role("dialog")
        expect(modal).to_be_visible()
        self.assertGreater(modal.bounding_box()["width"], 480)
        for width, height in [(320, 568), (844, 390)]:
            self.resize(width, height)
            footer = modal.locator(".mfoot button").first
            expect(footer).to_be_in_viewport(ratio=1)
            body = modal.locator(".mbody")
            body.evaluate("e => e.scrollTop = e.scrollHeight")
            self.assertLessEqual(body.evaluate("e => e.scrollWidth - e.clientWidth"), 1)
            expect(footer).to_be_in_viewport(ratio=1)

    def test_long_endpoint_names_fit_in_both_tunnel_forms(self):
        self.resize(320, 568)
        self.page.locator(".tabbar button").nth(2).click()
        for tab in (0, 1):
            self.page.locator(".lseg button").nth(tab).click()
            self.page.locator(".lpane:not([inert]) .tbtnrow button").first.click()
            body = self.page.locator(".modal .mbody")
            ordinary = self.data["node-names"]["nodes"]
            labels = ("نودِ مبدأ", "نودِ مقصد") if tab == 0 else ("نودِ سرور", "نودِ کلاینت")
            for label, node in zip(labels, ordinary):
                expect(body.get_by_label(label, exact=True)).to_have_text(node["name"])
            picker = body.locator(".grid2 .msbtn").first
            picker.click()
            options = self.page.locator(".selpop [role=radio]")
            options.nth(2).click()
            expect(picker).to_contain_text("long-datacenter-")
            self.assertLessEqual(body.evaluate("e => e.scrollWidth - e.clientWidth"), 1)
            for group in body.locator(".grid2:visible, .seg2:visible").all():
                self.assertLessEqual(group.evaluate("e => e.scrollWidth - e.clientWidth"), 1)
            self.page.locator(".modal .mx").click()
            self.page.get_by_role("button", name="بستن بدون ذخیره").click()
            expect(body).to_have_count(0)

    def test_expanding_cards_only_moves_their_own_column(self):
        def fleet(route):
            core = "kind=core" in route.request.url
            family = "core" if core else "gre"
            links = [
                {"id": family + str(i), "name": family + str(i), "type": family,
                 "a_name": "east", "b_name": "west", "transport": "udp"}
                for i in range(8)
            ]
            route.fulfill(json={"links": links, "total": len(links)})

        self.page.route("**/api/fleet?*", fleet)
        routes = [dict(id=str(i), name=f"route{i+1}", revision="r0", subnet=f"10.240.{i}.0/30", mtu=1180, up="up", down="up",
                       ingress="ir", error="", steps=[dict(node=n, role=r, state="applied", detail="")
                                for n, r in (("ir", "entry"), ("de", "exit"))]) for i in range(8)]
        path = dict(id="up", name="core1", a_node="ir", b_node="de", a_ip="192.0.2.1",
                    b_ip="192.0.2.2", a_carrier="AH", b_carrier="ESP", fixed=True)
        self.page.route("**/api/directional", lambda r: r.fulfill(json=dict(routes=routes, paths=[path], nodes=[])))
        for section in ("nodes", "tunnels", "core", "directional"):
            self.page.locator(".nav .navi").nth(1 if section == "nodes" else 2).click()
            if section != "nodes":
                self.page.locator(".lseg button").nth({"tunnels": 0, "core": 1, "directional": 3}[section]).click()
            cards = self.page.locator(".lpane:not([inert]) .flist > [data-rid]")
            expect(cards).to_have_count(6 if section == "nodes" else 8)
            for width, columns in [(1280, 2), (1920, 4)]:
                self.resize(width, 900)
                self.page.wait_for_function("""width => Math.abs(parseFloat(getComputedStyle(document.querySelector('.main')).paddingLeft)
                    - Math.min(26, Math.max(16, width * .016))) < .1""", arg=width)
                for index in (0, 1):
                    with self.subTest(section=section, width=width, index=index):
                        before = self.card_boxes(cards)
                        head = cards.nth(index).locator(".chead")
                        head.click()
                        try:
                            expect(head).to_have_attribute("aria-expanded", "true")
                            after = self.card_boxes(cards)
                            growth = after[index][3] - before[index][3]
                            self.assertGreater(growth, 10)
                            for i, (x, y, w, h) in enumerate(before):
                                below = i > index and i % columns == index
                                self.assertEqual(after[i][:3], [x, y + (growth if below else 0), w])
                        finally:
                            head.click()
                        self.assertEqual(self.card_boxes(cards), before)

    def test_open_cards_reflow_on_resize_and_reorder(self):
        self.resize(1280, 900)
        self.page.locator(".nav .navi").nth(1).click()
        pane = self.page.locator(".lpane:not([inert])")
        cards = pane.locator(".card.node")
        expect(cards).to_have_count(6)
        for i in (0, 1, 3):
            cards.nth(i).locator(".chead").press("Enter")
        for width, columns in [(390, 1), (1280, 2), (1920, 4), (1280, 2)]:
            with self.subTest(width=width):
                self.resize(width, 840)
                boxes = self.card_boxes(cards)
                self.assertEqual(len({box[0] for box in boxes}), columns)
                for i in range(columns, len(boxes)):
                    x, y, _, h = boxes[i - columns]
                    self.assertEqual(boxes[i][:2], [x, y + h + 12])
        for columns in (1, 2):
            pane.locator(".reordbtn").click()
            boxes = self.card_boxes(cards)
            self.assertEqual(len({box[0] for box in boxes}), columns)
            for i in range(columns, len(boxes)):
                self.assertEqual(boxes[i][1], boxes[i - columns][1] + boxes[i - columns][3] + 12)


    def test_failed_search_has_no_bulk_targets_and_retry_uses_the_current_query(self):
        page = self.page
        self.resize(390, 844)
        rows = self.data["nodes"]["nodes"]
        failed = True
        def nodes(route):
            if failed:
                route.fulfill(status=503, json={"error": "temporary_failure"})
            else:
                route.fulfill(json={"nodes": rows[-1:], "uptime_window": 24})
        page.route("**/api/nodes?q=sample", nodes)
        page.locator(".tabbar button").nth(1).click()
        expect(page.locator(".node[data-rid]")).to_have_count(len(rows))
        page.locator(".bulkbtn:visible").click()
        bar = page.locator(".bulkbar:not(.leaving)")
        bar.locator(".all").click()
        page.locator(".lpane:not([inert]) input.search").fill("sample")
        retry = page.get_by_role("alert").get_by_role("button")
        expect(retry).to_be_visible()
        expect(page.locator(".node[data-rid]")).to_have_count(0)
        expect(bar.locator(".go")).to_be_disabled()
        failed = False
        retry.click()
        expect(page.locator(".node[data-rid]")).to_have_count(1)
        expect(bar.locator(".cnt")).to_have_text("1 از 1")

    def test_settings_save_only_the_selected_scope_and_preserve_the_other_draft(self):
        page = self.page
        saved = self.data["settings"].copy()
        tuning = dict(saved["tuning"], dead_retest_secs=75, suspect_backoff=[61, 90, 125])
        saved["tuning"] = tuning
        page.route("**/api/settings", lambda route: route.fulfill(json=saved))
        posted = []
        def save(route):
            body = route.request.post_data_json
            posted.append(body)
            saved.update(body)
            route.fulfill(json={"ok": True, "settings": saved})
        page.route("**/api/settings-set", save)
        page.locator(".nav .navi").nth(4).click()
        tabs = page.locator(".lseg:not(.nested) button")
        tabs.first.click()
        toggle = page.locator(".apcard [role=switch]")
        toggle.click()
        chosen = toggle.get_attribute("aria-checked") == "true"
        tabs.nth(3).click()
        bar = page.locator(".savedock:not([inert])")
        expect(bar).to_have_count(0)
        field = page.locator(".lpane:not([inert]) input:visible").first
        value = str(int(field.input_value()) + 1)
        field.fill(value)
        expect(bar).to_be_visible()
        tabs.first.click()
        bar.locator(".primary").click()
        expect(bar).to_have_count(0)
        self.assertEqual(posted, [{"api_external": chosen}])
        tabs.nth(3).click()
        expect(field).to_have_value(value)
        expect(bar).to_be_visible()
        bar.locator(".primary").click()
        expect(bar).to_have_count(0)
        self.assertEqual(len(posted), 2)
        self.assertNotIn("api_external", posted[1])
        self.assertEqual(posted[1]["tuning"], tuning)

    def test_logs_advance_the_cursor_only_after_success_and_never_rewind_it(self):
        page = self.page
        failed = True
        events = [{"id": "4-0", "cat": "node", "level": "warn", "text": "نمونه", "detail": "", "ts": 2}]
        def read(route):
            if failed:
                route.fulfill(status=503, json={"error": "temporary_failure"})
            else:
                route.fulfill(json={"events": events, "hidden": [], "hidden_out": 0})
        page.route("**/api/events", read)
        page.evaluate("localStorage.setItem('tnl_logs_seen','1-0')")
        page.locator(".nav .navi").nth(3).click()
        retry = page.get_by_role("alert").get_by_role("button")
        expect(retry).to_be_visible()
        self.assertEqual(page.evaluate("localStorage.getItem('tnl_logs_seen')"), "1-0")
        failed = False
        retry.click()
        page.wait_for_function("localStorage.getItem('tnl_logs_seen') === '4-0'")
        events.clear()
        page.reload()
        expect(page.locator(".loadfail")).to_have_count(0)
        expect(page.locator("#view .empty")).to_be_visible()
        self.assertEqual(page.evaluate("localStorage.getItem('tnl_logs_seen')"), "4-0")

    def test_operation_search_matches_a_group_member_before_loading_details(self):
        page = self.page
        h = self.task_engine()
        rows = [p._operation_row(str(i), "target-" + str(i), "ok") for i in range(12)]
        h.ops.observe("batch-search", "nodes", "installBatch", rows, True)
        h.ops.observe("separate", "nodes", "install", [p._operation_row("99", "other", "ok")], True)
        details = []
        page.on("request", lambda r: details.append(r.url) if "/api/operations?id=" in r.url else None)
        page.reload()
        page.locator(".op-shortcut:visible").click()
        page.locator(".op-tabs button").last.click()
        expect(page.locator(".op-link")).to_have_count(2)
        page.locator(".op-page input[type=search]").fill("target-11")
        expect(page.locator(".op-link")).to_have_count(1)
        self.assertEqual(details, [])
        page.locator(".op-link").click()
        expect(page.locator(".op-rows")).to_contain_text("target-11")
        self.assertTrue(details)

    def test_history_returns_to_the_previous_tunnel_tab_and_forward_restores_it(self):
        page = self.page
        self.resize(390, 844)
        page.locator(".tabbar button").nth(1).click()
        page.locator(".tabbar button").nth(2).click()
        tabs = page.locator(".lseg:not(.nested) button")
        tabs.nth(1).click()
        tabs.nth(2).click()
        destination = page.url
        page.go_back()
        expect(tabs.nth(1)).to_have_attribute("aria-pressed", "true")
        page.go_forward()
        expect(tabs.nth(2)).to_have_attribute("aria-pressed", "true")
        self.assertEqual(page.url, destination)

    def test_api_reference_lists_every_registered_endpoint_with_its_access_and_examples(self):
        self.page.locator(".nav .navi").nth(4).click()
        self.page.locator(".lseg:not(.nested) button").first.click()
        self.page.locator(".apcard [role=switch]").click()
        rows = self.page.locator(".apep")
        registered = self.data["ui-config"]["api"]
        expect(rows).to_have_count(len(registered))
        self.assertCountEqual(self.page.locator(".appath").all_text_contents(), ["/api/" + name for name, _, _ in registered])
        for name, method, token in registered:
            if not name.startswith(("operation", "directional", "transfer-")) and name not in ("create-tunnel", "edit-link"):
                continue
            with self.subTest(name=name):
                self.page.locator(".aplist input.search").fill("/api/" + name)
                row = rows.filter(has=self.page.get_by_text("/api/" + name, exact=True))
                expect(row.locator(".apm")).to_have_text(method)
                expect(row.locator(".apdeny")).to_have_count(int(not token))
                row.locator(".apsum").press("Enter")
                expect(row.locator(".apbody")).to_be_visible()
                expect(row.locator(".apjs").last).to_contain_text('"code": 200')
                if name in ("create-tunnel", "edit-link"):
                    for param in ("a_raw_down_ip", "b_raw_down_ip", "cdn_uplink", "cdn_downlink"):
                        expect(row.locator(".aprmh").get_by_text(param, exact=True)).to_have_count(1)
                row.locator(".apsum").press("Enter")

    def test_save_is_reachable_on_long_api_page_after_resizing(self):
        self.page.locator(".nav .navi").nth(4).click()
        self.page.locator(".lseg:not(.nested) button").first.click()
        self.page.locator(".apcard [role=switch]").click()
        bar = self.page.get_by_role("region").filter(has=self.page.locator("button.primary"))
        expect(self.page.locator(".apep").first).to_be_visible()
        api_search = self.page.locator(".aplist input.search")
        api_search.fill("no-such-endpoint")
        expect(self.page.locator(".apep")).to_have_count(0)
        self.page.locator(".aplist").get_by_role("button", name="پاک‌کردن جست‌وجو").click()
        expect(self.page.locator(".apep").first).to_be_visible()
        for width, height in [(1280, 720), (320, 568), (841, 360), (1920, 800)]:
            with self.subTest(width=width):
                self.resize(width, height)
                for fraction in (0, 0.5, 1):
                    self.page.evaluate("f => scrollTo(0, document.documentElement.scrollHeight * f)", fraction)
                    expect(bar.locator("button.primary")).to_be_in_viewport(ratio=1)
        bar.locator("button.ghost").click()
        expect(bar).to_have_count(0)

    def test_long_confirmation_can_be_read_and_dismissed_at_short_height(self):
        self.page.locator(".nav .navi").nth(4).click()
        self.page.locator(".stfoot button").click()
        dialog = self.page.get_by_role("alertdialog")
        self.resize(486, 180)
        expect(dialog).to_be_in_viewport(ratio=1)
        dialog.evaluate("e => e.scrollTop = e.scrollHeight")
        cancel = dialog.locator("button.ghost")
        expect(cancel).to_be_in_viewport(ratio=1)
        cancel.click()
        expect(dialog).to_have_count(0)


if __name__ == "__main__":
    unittest.main()
