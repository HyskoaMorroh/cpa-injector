"""Check native catalog navigation using a real isolated Chrome incognito profile."""
import json
import os
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

import browser_inventory as inventory


@contextmanager
def seeded_browser(chrome, origin, dashboard):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
        reference = Path(temp)
        profile = reference / "chrome"
        profile.mkdir()
        (reference / "config.json").write_text(json.dumps({"browserUserDataDir": str(profile),
                                                          "browserProfile": "Default"}))
        dashboard.clear()
        browser = subprocess.Popen([chrome, "--user-data-dir=" + str(profile), "--incognito", "--no-first-run",
                                    "--profile-directory=Default", "--no-default-browser-check",
                                    "--disable-background-networking", "--no-proxy-server",
                                    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
                                    "--force-renderer-accessibility=complete", origin + "/seed"],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not dashboard.wait(20):
                raise AssertionError("The fixture browser did not reach its local dashboard")
            yield temp
        finally:
            if browser.poll() is None:
                subprocess.run(["taskkill", "/PID", str(browser.pid), "/T", "/F"], capture_output=True)
            browser.wait(timeout=10)


@unittest.skipUnless(os.name == "nt", "requires Windows native Chrome UI Automation")
class CatalogSessionTests(unittest.TestCase):
    def test_dashboard_session_and_login_fallback(self):
        events = []
        responses = []
        dashboard = threading.Event()

        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                path = self.path
                events.append(path)
                cookies = SimpleCookie(self.headers.get("Cookie", ""))
                has_session = "demo" in cookies and cookies["demo"].value == "1"
                if path == "/seed":
                    self.send_response(302)
                    self.send_header("Set-Cookie", "demo=1; Path=/; HttpOnly")
                    self.send_header("Location", "/console")
                    self.end_headers()
                    return
                body, status = "", 200
                if path == "/console":
                    dashboard.set()
                    body = "<h1>Console</h1>"
                elif path == "/models" and has_session:
                    body = ("<p>gpt-session-fixture</p>"
                            "<button onclick=location.href='/read-action'>Mark as read</button>"
                            "<button onclick=location.href='/read-action'>不再显示</button>")
                elif path == "/models/empty":
                    body = "<p>No models have been published</p>"
                elif path == "/models/zero":
                    body = "<p>Enabled models: 0</p>"
                elif path == "/models/external":
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{self.server.server_port}/foreign")
                    self.end_headers()
                    return
                elif path == "/models/denied":
                    body, status = "<p>Forbidden</p>", 403
                elif path == "/models/locked" and "/callback" not in events:
                    body, status = "<p>Login required</p>", 401
                elif path == "/models/locked":
                    body = "<p>gpt-after-login</p>"
                elif path == "/login":
                    body = '<button onclick="location.href=\'/callback\'">Continue with GitHub</button>'
                elif path == "/callback":
                    self.send_response(302)
                    self.send_header("Location", "/console")
                    self.end_headers()
                    return
                elif path == "/foreign":
                    body = "<p>gpt-foreign-decoy</p>"
                else:
                    status = 404
                responses.append((path, status, has_session))
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(("<html><title>Local catalog fixture</title><body>" + body + "</body></html>").encode())

        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        chrome = inventory._chrome()
        script = Path(inventory.__file__).with_name("chrome_current_inventory.ps1")
        for path, expected, logins in (("/models", ["gpt-session-fixture"], 0), ("/models/zero", [], 0),
                                       ("/models/empty", [], 0), ("/models/denied", [], 0),
                                       ("/models/external", [], 0), ("/models/locked", ["gpt-after-login"], 1)):
            with self.subTest(path=path), seeded_browser(chrome, origin, dashboard) as temp:
                events.clear()
                responses.clear()
                with tempfile.TemporaryFile() as out:
                    wait_seconds = 45 if expected or path == "/models/zero" else 15
                    run = subprocess.run(["pwsh", "-NoProfile", "-File", str(script), "-Url", origin+path,
                                          "-HostName", "127.0.0.1", "-LoginUrl", origin+"/login",
                                          "-IncognitoOnly", "-OpenIncognito", "-ChromePath", chrome,
                                          "-ReferenceDirectory", temp, "-TimeoutSec", str(wait_seconds)],
                                         stdout=out, stderr=out, stdin=subprocess.DEVNULL, timeout=30 + 3*wait_seconds)
                    out.seek(0)
                    rows = [json.loads(l) for l in out.read().splitlines() if l.startswith(b"{")]
                self.assertTrue(rows, (path, run.returncode, events))
                self.assertEqual(rows[-1].get("models", []), expected, (rows, responses))
                self.assertEqual(run.returncode, 0 if expected or path == "/models/zero" else 6, (rows, events))
                if path == "/models/zero":
                    self.assertIs(rows[-1].get("complete"), True)
                    self.assertEqual(rows[-1].get("page_count"), 1)
                    self.assertEqual(len(rows[-1]["directory_tables"]), 1)
                self.assertIn(path, events, (path, rows[-1].get("stage"), events))
                self.assertNotIn("/read-action", events)
                self.assertEqual(events.count("/login"), logins, events)
                self.assertEqual(events.count("/callback"), logins, events)
