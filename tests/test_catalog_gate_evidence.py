import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import browser_inventory as browser


class CatalogGateEvidence(unittest.TestCase):
    def test_pricing_table_has_no_implicit_endpoint_and_preserves_raw_spelling(self):
        cells = lambda *values: [{"text": x} for x in values]
        table = [cells("模型", "类型", "价格", "缓存", "供应商"),
                 cells("Family-4[free]", "按量计费", "1", "", "Example"),
                 cells("family-4[free]", "按量计费", "1", "", "Example")]
        rows = browser._directory_rows([table])
        self.assertEqual([r["name"] for r in rows], ["Family-4[free]", "family-4[free]"])
        self.assertTrue(all(r["endpoint_types"] == [] and r["available"] is None for r in rows))
        self.assertIsNone(browser._directory_rows([[cells("模型", "价格"), cells("demo", "1")]]))

    def test_protocol_badge_and_unknown_availability(self):
        header = [{"text": "Model Name"}, {"text": "Supported endpoint types"}, {"text": "Availability"}]
        rows = browser._directory_rows([[header, [{"text": "custom-model"},
                               {"text": "tag,openai,anthropic"}, {"text": "", "labels": []}]]])
        self.assertEqual(rows, [{"name": "custom-model", "endpoint_types": ["openai", "anthropic"], "available": None}])

    @classmethod
    def setUpClass(cls):
        class Page(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                path = self.path
                status = 200
                mime = "text/html; charset=utf-8"
                headers = "<tr><th>Model Name</th><th>Supported endpoint types</th></tr>"
                row = "<tr><td>custom-fixture</td><td>openai</td></tr>"
                denied = "<script>fetch('/api/models')</script>"
                if path == "/api/models":
                    status, mime, body = 401, "application/json", "{}"
                elif path == "/success/models":
                    mime, body = "application/json", json.dumps({"data": [{"id": "custom-success"}]})
                elif path == "/pricing/custom":
                    body = "<form><input type=password></form><table>" + headers + row + "</table>" + denied
                elif path == "/pricing/example":
                    body = "Example model gpt-5.1-demo" + denied
                elif path == "/pricing/empty-denied":
                    body = "<table>" + headers + "</table>" + denied
                elif path == "/pricing/empty":
                    body = "<table>" + headers + "</table>"
                elif path == "/pricing/success":
                    body = "<script>fetch('/success/models')</script>"
                elif path == "/pricing/instruction":
                    body = "<p>请登录后查看模型列表</p>"
                else:
                    body = "<button>Continue with GitHub</button>"
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.host = "127.0.0.1:" + str(cls.server.server_port)
        cls.origin = "http://" + cls.host

    def test_real_chrome_public_pricing_and_login_gate(self):
        for path, names, gate, unauthorized, source in (
            ("/pricing/custom", ["custom-fixture"], False, True, "directory_table"),
            ("/pricing/example", [], True, True, "none"),
            ("/pricing/empty-denied", [], True, True, "directory_table"),
            ("/pricing/empty", [], False, False, "directory_table"),
            ("/pricing/instruction", [], True, False, "none"),
            ("/#/login", [], True, False, "none"),
            ("/pricing/success", ["custom-success"], False, False, "models_api"),
        ):
            with self.subTest(path=path), patch("site_inventory.probe_only", return_value=False):
                evidence = {}
                result = browser.capture_site(self.host, page_url=self.origin+path,
                                              login_url=self.origin+"/login", evidence=evidence, wait_ms=30)
                self.assertEqual(result, names)
                self.assertIs(evidence["login_gate"], gate)
                self.assertIs(evidence["catalog_unauthorized"], unauthorized)
                self.assertEqual(evidence["model_evidence"], source)
                if path == "/pricing/empty-denied":
                    self.assertFalse(evidence["complete"])
                    self.assertNotIn("endpoint_rows", evidence)
                if path == "/pricing/empty":
                    self.assertTrue(evidence["complete"])
                    self.assertEqual(evidence["endpoint_rows"], [])
                if path != "/#/login":
                    self.assertEqual(evidence["document_status"], 200)

    def test_denied_empty_table_after_account_checkin_is_not_publishable(self):
        with patch("site_inventory.probe_only", return_value=False):
            evidence = {}
            self.assertEqual(browser.capture_site(
                self.host, page_url=self.origin + "/pricing/empty-denied", evidence=evidence, wait_ms=30,
                checkin_login=lambda context, target: True), [])
            self.assertTrue(evidence["account_verified"])
            self.assertFalse(evidence["complete"])
            self.assertNotIn("endpoint_rows", evidence)
