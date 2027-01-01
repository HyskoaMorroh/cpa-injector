import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import sync_playwright
import browser_inventory as browser


def browser_server(handler):
    # Windows may allocate a browser-blocked port (e.g. 1719) when binding port 0.
    import errno
    import secrets
    for _ in range(64):
        try:
            return ThreadingHTTPServer(("127.0.0.1", 49152 + secrets.randbelow(16384)), handler)
        except OSError as exc:
            if exc.errno not in (errno.EADDRINUSE, errno.EACCES):
                raise
    raise OSError("No available loopback port in the dynamic range")


class ProjectSession(unittest.TestCase):
    def test_complete_empty_public_pricing_api_is_recorded_without_login(self):
        visits = []

        class Site(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.path == "/pricing":
                    status, content = 401, ""
                elif self.path == "/api/pricing":
                    status, content = 200, json.dumps({"success": True, "supported_endpoint": {}, "data": []})
                else:
                    status, content = 404, ""
                visits.append(self.path)
                self.send_response(status)
                self.send_header("Content-Type", "application/json" if self.path == "/api/pricing" else "text/html")
                self.end_headers()
                self.wfile.write(content.encode())

        server = browser_server(Site)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host = f"127.0.0.1:{server.server_port}"
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
            root = Path(temp).resolve()
            sites = root / "sites.json"
            sites.write_text(json.dumps({host: {"page": f"http://{host}/pricing", "login_url": f"http://{host}/login"}}))
            evidence = {}
            with patch("site_inventory.probe_only", return_value=False):
                names = browser.collect_logged_in_site(host, sites, root / "inventory.json", current_only=False,
                                                       allow_login=False, evidence=evidence)
            self.assertNotIn("/login", visits)
            self.assertEqual(names, [])
            self.assertEqual(evidence["endpoint_rows"], [])
            self.assertTrue(evidence["complete"])
            self.assertEqual(evidence["page_count"], 1)
            inventory = json.loads((root / "inventory.json").read_text(encoding="utf-8"))
            self.assertEqual(inventory[host]["site"]["public_listing"]["models"], [])
            self.assertFalse(evidence["opened_login"])
    @unittest.skipUnless(browser.os.name == "nt", "native Chrome reader uses Windows accessibility")
    def test_current_incognito_precedes_unbound_application_profile(self):
        class Gate(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                self.send_error(401)
        server = browser_server(Gate)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host = f"127.0.0.1:{server.server_port}"
        origin = "http://"+host
        rows = [{"name":"window-fixture", "endpoint_types":["anthropic"], "available":None}]
        def visible(url, authority, *, incognito_only, evidence):
            self.assertEqual((url,authority,incognito_only),(origin+"/pricing",host,True))
            evidence["endpoint_rows"] = rows
            return ["window-fixture"]
        with patch("site_inventory.probe_only",return_value=False), patch.object(browser, "_current_chrome_models", side_effect=visible) as reader:
            for binding in (None, "1"*64):
                evidence = {}
                found = browser.capture_site(host, page_url=origin+"/pricing", login_url=origin+"/login",
                    reuse_project_session=True, account_binding=binding, evidence=evidence, wait_ms=10)
                if binding is None:
                    self.assertEqual(found, ["window-fixture"])
                    self.assertEqual(evidence["endpoint_rows"], rows)
                    self.assertEqual(evidence["project_session"], "current_window")
                else:
                    self.assertEqual(found, [])
                    self.assertNotIn("endpoint_rows", evidence)
            reader.assert_called_once()

    def test_project_oauth_capture_does_not_prompt_or_open_a_login_page(self):
        visits = []
        requests = []
        class Site(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                status = 200
                body = ""
                cookie = None
                path = self.path.split("?")[0]
                requests.append(path)
                if path == "/pricing":
                    if self.headers.get("Cookie") == "fixture=session":
                        body = "<table><tr><th>Model Name</th><th>Supported endpoint types</th></tr><tr><td>private-fixture</td><td>anthropic</td></tr></table>"
                    else:
                        status = 401
                elif path == "/login":
                    body = '<button onclick="location.href=\'/dashboard\'"><svg><title>GitHub</title></svg>Continue with GitHub</button>'
                elif path == "/dashboard":
                    visits.append(path)
                    cookie = "fixture=session; Path=/; Max-Age=600"
                    body = "Dashboard"
                self.send_response(status)
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body.encode())
        server = browser_server(Site)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host = f"127.0.0.1:{server.server_port}"
        origin = "http://" + host
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/"browser-profile"/"Default").mkdir(parents=True)
            evidence = {}
            with patch.object(browser, "HERE", root), patch("site_inventory.probe_only", return_value=False):
                names = browser.capture_site(host, page_url=origin+"/pricing", login_url=origin+"/login",
                    login_method="passkey", reuse_project_session=True, project_oauth=True, evidence=evidence, wait_ms=50)
            self.assertEqual(visits, [], (requests, evidence))
            self.assertEqual(names, [])
            self.assertNotIn("/login", requests)
            self.assertFalse(evidence["opened_login"])

    def test_unknown_project_profile_session_is_not_written_as_verified_site_evidence(self):
        requests = []
        class Site(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                status, content = 200, ""
                if self.path == "/seed":
                    self.send_response(200)
                    self.send_header("Set-Cookie", "fixture=yes; Path=/; Max-Age=600")
                    self.end_headers()
                    return
                elif self.path == "/pricing":
                    scoped = self.headers.get("Cookie") == "fixture=yes"
                    requests.append("session" if scoped else "anonymous")
                    if scoped:
                        content = ("<table><tr><th>Model Name</th><th>Supported endpoint types</th></tr>"
                                   "<tr><td>custom-account-model</td><td>anthropic</td></tr></table>")
                    else:
                        status = 401
                elif self.path == "/login":
                    requests.append("login")
                else:
                    status = 404
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(content.encode())
        server = browser_server(Site)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host = "127.0.0.1:" + str(server.server_port)
        origin = "http://" + host
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
            root = Path(temp).resolve()
            with sync_playwright() as pw:
                context = pw.chromium.launch_persistent_context(str(root/"browser-profile"), executable_path=browser._chrome(),
                                                               headless=True, chromium_sandbox=True)
                context.new_page().goto(origin + "/seed")
                context.close()
            sites = root / "sites.json"
            sites.write_text(json.dumps({host: {"page": origin+"/pricing", "login_url": origin+"/login"}}))
            saved = root / "inventory.json"
            evidence = {}
            with patch.object(browser, "HERE", root), patch("site_inventory.probe_only", return_value=False):
                with self.assertRaises(browser.InventoryError):
                    browser.collect_logged_in_site(host, sites, saved, current_only=False, allow_login=False,
                                                   reference_directory=root, evidence=evidence)
            self.assertNotIn("login", requests)
            self.assertFalse(saved.exists())
