"""Chrome end-to-end coverage with generated SSO sessions and two HTTP origins."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest

import browser_inventory as browser
import checkin_bridge


class BrowserAccountSessionTests(unittest.TestCase):
    def test_bound_sso_and_foreign_port(self):
        try:
            from playwright.sync_api import sync_playwright
            chrome = browser._chrome()
        except (ImportError, RuntimeError):
            self.skipTest("local Google Chrome and Playwright required")
        routes = []

        class App(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                p = self.path
                cookie = self.headers.get("Cookie", "")
                routes.append((self.server.server_port, p))
                if self.server is foreign:
                    if p == "/oauth" and "sso=alice" in cookie:
                        self.redirect(app + "/callback")
                    elif p == "/models":
                        self.reply(b'{"data":[{"id":"gpt-cross-port"}]}', mime="application/json")
                    else:
                        self.reply(b"<p>Choose your account</p>")
                elif p == "/callback":
                    self.redirect(app + "/models", "site=alice; Path=/; Max-Age=600; HttpOnly")
                elif p == "/sign-in":
                    self.reply(('<a href="%s/oauth">Continue with GitHub</a>' % idp).encode())
                elif p == "/models" and "site=alice" in cookie:
                    self.reply(('<p>gpt-alice</p><script>fetch("%s/models")</script>' % idp).encode())
                elif p == "/public":
                    self.reply(b"<p>gpt-public</p>")
                elif p == "/models":
                    self.reply(b"login", status=401)
                else:
                    self.reply(b"not found", status=404)

            def redirect(self, location, cookie=None):
                self.send_response(302)
                self.send_header("Location", location)
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()

            def reply(self, body, *, mime="text/html", status=200):
                self.send_response(status)
                self.send_header("Content-Type", mime)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body)

        with tempfile.TemporaryDirectory() as root:
            profile = Path(root)
            first = ThreadingHTTPServer(("127.0.0.1", 0), App)
            foreign = ThreadingHTTPServer(("127.0.0.1", 0), App)
            for server in first, foreign:
                self.addCleanup(server.server_close)
                self.addCleanup(server.shutdown)
                threading.Thread(target=server.serve_forever, daemon=True).start()
            app = "http://127.0.0.1:%d" % first.server_port
            idp = "http://localhost:%d" % foreign.server_port
            binding = "a" * 64
            specific = browser._account_profile(profile, checkin_bridge._http_origin(app), binding)
            with sync_playwright() as pw:
                ctx = pw.chromium.launch_persistent_context(str(specific), executable_path=chrome, headless=True)
                ctx.add_cookies([{"name":"sso","value":"alice","domain":"localhost","path":"/",
                                  "expires": 2000000000,"httpOnly":True,"sameSite":"Lax"}])
                ctx.close()
            opts = dict(login=True, account_binding=binding, login_url=app+"/sign-in",
                        login_method="passkey", headless=True, profile=profile, wait_ms=100, timeout_ms=2200)
            proof = {}
            self.assertEqual(browser.capture_site(app, page_url=app+"/public", evidence=proof, **opts), ["gpt-public"])
            self.assertEqual(proof["source_kind"], "public")
            self.assertFalse(proof["opened_login"])
            self.assertEqual(browser.capture_site(app, page_url=app+"/models", evidence=proof, **opts), ["gpt-alice"])
            self.assertTrue(proof["opened_login"])
            self.assertEqual(proof["source_kind"], "browser_session")
            self.assertIn((foreign.server_port, "/oauth"), routes)
            self.assertIn((foreign.server_port, "/models"), routes)
            routes.clear()
            self.assertEqual(browser.capture_site(app, page_url=app+"/models", evidence=proof, **opts), ["gpt-alice"])
            self.assertFalse(proof["opened_login"])
            self.assertNotIn((foreign.server_port, "/oauth"), routes)
            opts["account_binding"] = "b" * 64
            self.assertEqual(browser.capture_site(app, page_url=app+"/models", evidence=proof, **opts), [])
            self.assertTrue(proof["opened_login"])
            opts["account_binding"] = binding
            with sync_playwright() as pw:
                ctx = pw.chromium.launch_persistent_context(str(specific), executable_path=chrome, headless=True)
                ctx.clear_cookies()
                ctx.close()
            self.assertEqual(browser.capture_site(app, page_url=app+"/models", evidence=proof, **opts), [])
            with self.assertRaises(browser.InventoryError):
                browser.capture_site(app, page_url=idp+"/models", **opts)
