"""A tab-local model directory reached from the site's selected SSO button."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
from threading import Thread
import unittest

import browser_inventory


class PopupCaptureTests(unittest.TestCase):
    def test_popup_directory_and_rejected_pages(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                body = "<p>Please sign in to view models</p>"
                if path == "/login":
                    body = '<button onclick="window.open(' + "'" + self.server.destination + "'" + ')">Continue with GitHub</button>'
                elif path == "/authorize":
                    body = "<script>sessionStorage.setItem('authorized','yes');location.replace('/models')</script>"
                elif path == "/models":
                    body += "<script>if(sessionStorage.getItem('authorized'))document.body.innerHTML='<h1>Models</h1><p>gpt-6-popup</p><a href=/login>Sign in</a>'</script>"
                elif path == "/dashboard":
                    body = '<h1>Models</h1><p>gpt-6-decoy</p><form><button>Sign in</button></form>'
                payload = ("<!doctype html><body>" + body + "</body>").encode()
                self.send_response(200)
                self.send_header("Content-Type","text/html; charset=utf-8")
                self.send_header("Content-Length",str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        with ExitStack() as stack:
            servers = []
            for _ in range(2):
                server = ThreadingHTTPServer(("127.0.0.1",0),Handler)
                stack.callback(server.server_close)
                Thread(target=server.serve_forever,daemon=True).start()
                stack.callback(server.shutdown)
                servers.append(server)
            origin, foreign = ["http://127.0.0.1:" + str(s.server_port) for s in servers]
            for dest, expected in [(origin+"/authorize", ["gpt-6-popup"]), (origin+"/dashboard", []),
                                   (foreign+"/authorize", [])]:
                with self.subTest(destination=dest), tempfile.TemporaryDirectory() as private:
                    servers[0].destination = dest
                    evidence = {}
                    models = browser_inventory.capture_site(origin, page_url=origin+"/models", login_url=origin+"/login",
                        login=True, profile=Path(private), login_method="passkey", account_binding="a"*64,
                        headless=True, wait_ms=60, timeout_ms=2200, evidence=evidence)
                    self.assertEqual(models,expected)
                    self.assertTrue(evidence["opened_login"])
