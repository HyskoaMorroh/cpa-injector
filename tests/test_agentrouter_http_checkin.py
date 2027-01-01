import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import browser_inventory
import checkin_bridge


class AgentRouterCheckinTests(unittest.TestCase):
    def test_catalogue_ignores_persistent_notice_actions(self):
        from unittest.mock import Mock

        page = Mock()
        labels = ("Mark as read", "不再显示", "今日关闭", "标记已读", "Close", "Got it")
        buttons = [Mock() for _ in labels]
        for button, label in zip(buttons, labels):
            button.inner_text.return_value = label
            button.get_attribute.return_value = None
            button.evaluate.return_value = False
        page.locator.return_value.all.return_value = buttons
        browser_inventory._close_popups(page)
        for button in buttons[:4]:
            button.click.assert_not_called()
        for button in buttons[4:]:
            button.click.assert_called_once()

    def test_cookie_identity_and_site_receipt(self):
        state = {"checked": True, "id": 7}
        requests = []

        class Site(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, value, kind="application/json", cookie=False):
                body = value.encode() if isinstance(value, str) else json.dumps(value).encode()
                self.send_response(200)
                self.send_header("Content-Type", kind)
                if cookie:
                    self.send_header("Set-Cookie", "session=fixture; Path=/; HttpOnly")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                requests.append(self.path)
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path != "/session" or data != {"username": "fixture", "password": "test-only"}:
                    self.send_error(400)
                    return
                self.reply({"success": True, "data": {"id": 7, "checked_in": state["checked"]}}, cookie=True)

            def do_GET(self):
                if self.path == "/self" and self.headers.get("New-Api-User") == "7" and self.headers.get("Cookie") == "session=fixture":
                    self.reply({"success": True, "data": {"id": state["id"]}})
                elif self.path == "/pricing" and self.headers.get("Cookie") == "session=fixture":
                    self.reply('<html><meta charset="utf-8"><button onclick="this.remove();'
                               "document.querySelector('p').hidden=false\">Got it</button>"
                               '<p hidden>gpt-fixture-checkin</p></html>', "text/html")
                else:
                    self.send_error(404)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        recipe = {"BaseUrl": origin, "LoginUrl": "/login", "Api": {"Login": "/session", "UserSelf": "/self"}}
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "sites.json").write_text(json.dumps({"Sites": {"agentrouter": recipe}}))
            login = checkin_bridge.agentrouter_http_login(directory, "fixture", "test-only")
            def capture(evidence):
                return browser_inventory.capture_site(origin, page_url=origin + "/pricing", login_url=origin + "/login",
                                                      checkin_login=login, evidence=evidence, wait_ms=25)
            for flag, expected in ((True, True), ("true", False)):
                with self.subTest(flag=flag):
                    state["checked"] = flag
                    evidence = {}
                    self.assertEqual(capture(evidence), ["gpt-fixture-checkin"])
                    self.assertIs(evidence["checked_in"], expected)
                    self.assertTrue(evidence["account_verified"])
            state["id"] = 8
            with self.assertRaises(ValueError):
                capture({})
            with self.assertRaises(ValueError):
                login(None, "https://other.invalid/pricing")
            self.assertEqual(requests, ["/session"] * 3)
