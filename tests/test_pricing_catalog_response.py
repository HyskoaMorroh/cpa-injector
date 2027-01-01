import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from unittest import TestCase
from unittest.mock import patch

import browser_inventory as browser


class PricingCatalogResponse(TestCase):
    def test_live_card_grid_gets_all_rows_and_protocols(self):
        published = [{"model_name": f"catalog-entry-{i}", "supported_endpoint_types": ["openai", "anthropic"]}
                     for i in range(12)]
        class Server(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                if self.path == "/api/pricing":
                    body = json.dumps({"success": True, "data": published, "supported_endpoint": {}}).encode()
                    mime = "application/json"
                elif self.path == "/pricing":
                    body = b"<h1>Model Marketplace</h1><p>Example: gpt-page-decoy</p><script>fetch('/api/pricing')</script>"
                    mime = "text/html"
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        Thread(target=server.serve_forever, daemon=True).start()
        host = f"127.0.0.1:{server.server_port}"
        evidence = {}
        with patch("site_inventory.probe_only", return_value=False):
            names = browser.capture_site(host, page_url=f"http://{host}/pricing", evidence=evidence, wait_ms=100)
        self.assertEqual(names, [row["model_name"] for row in published])
        self.assertEqual(evidence["model_evidence"], "pricing_api")
        self.assertEqual(evidence["endpoint_rows"], [
            {"name": row["model_name"], "endpoint_types": row["supported_endpoint_types"], "available": None}
            for row in published])

    def test_partial_or_unrecognized_payload_does_not_establish_complete_catalog(self):
        pricing = {"supported_endpoint": {}, "data": [], "success": True}
        self.assertEqual(browser._pricing_rows(pricing), [])
        for malformed in (dict(pricing, page=1), dict(pricing, success=False), dict(pricing, data=[{"id": "gpt-example"}])):
            self.assertIsNone(browser._pricing_rows(malformed))

    def test_group_pricing_without_top_level_endpoint_map(self):
        payload = {"success": True, "group_ratio": {"default": 1}, "usable_group": {"default": "Default"},
                   "data": [{"model_name": "gemini-4-carbon", "supported_endpoint_types": ["gemini", "openai"]}]}
        self.assertEqual(browser._pricing_rows(payload), [
            {"name": "gemini-4-carbon", "endpoint_types": ["gemini", "openai"], "available": None}])
        self.assertIsNone(browser._pricing_rows(dict(payload, next=2)))
        self.assertIsNone(browser._pricing_rows(dict(payload, data=[{"model_name":"gemini-4-carbon"}])))
