import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import site_inventory
import sub2api_detection


SUB2API_SETTINGS = {"code": 0, "message": "success", "data": {
    "site_name": "Fixture", "backend_mode_enabled": False, "hide_ccs_import_button": True,
    "purchase_subscription_enabled": False, "registration_enabled": True,
    "purchase_subscription_url": "",
}}
DONEHUB_STATUS = {"success": True, "message": "", "data": {
    "version": "v1.0.0", "system_name": "Fixture", "github_oauth": True,
    "linuxDo_oauth": False, "turnstile_check": True,
}}
DONEHUB_CATALOG = {"success": True, "message": "", "data": {
    "gpt-6-astra": {"groups": ["default"], "owned_by": "openai", "price": None},
    "claude-4-sonnet": {"groups": ["default"], "owned_by": "anthropic", "price": {}},
}}


class SitePlatformDetectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.cache = Path(self.temporary_directory.name) / "cache"
        self.responses = {}
        self.requests = []
        outer = self

        class PublicAPI(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append(self.path)
                status, body = outer.responses.get(self.path, (404, b"{}"))
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), PublicAPI)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        self.origin = "http://127.0.0.1:%d" % self.server.server_port

    def classify(self, recipe=None, explicit_platform=""):
        return site_inventory.classify_site_platform(
            self.origin, recipe, explicit_platform=explicit_platform, enabled=True,
            allow_network=True, cache_dir=self.cache,
        )

    def test_sub2api_fingerprint_is_checked_before_other_platforms(self):
        self.responses["/api/v1/settings/public"] = (200, json.dumps(SUB2API_SETTINGS).encode())
        result = self.classify({"login_method": "passkey"})
        self.assertEqual((result["group"], result["platform"], result["status"]),
                         ("sub2api", "sub2api", "confirmed"))
        self.assertEqual(self.requests, ["/api/v1/settings/public"])

    def test_donehub_signature_is_recognized_from_public_status_contract(self):
        self.responses["/api/v1/settings/public"] = (404, b"{}")
        self.responses["/api/status"] = (200, json.dumps(DONEHUB_STATUS).encode())
        result = self.classify({"login_method": "passkey"})
        self.assertEqual((result["group"], result["platform"], result["status"]),
                         ("other", "donehub", "confirmed"))
        self.assertEqual(self.requests, ["/api/v1/settings/public", "/api/status"])

    def test_donehub_anonymous_catalog_is_read_as_a_complete_site_directory(self):
        self.responses["/api/available_model"] = (200, json.dumps(DONEHUB_CATALOG).encode())
        result = site_inventory.inspect_donehub_catalog(
            self.origin, enabled=True, allow_network=True,
        )
        self.assertEqual((result["status"], result["complete"], result["model_count"]),
                         ("complete", True, 2))
        self.assertEqual(result["models"], ["gpt-6-astra", "claude-4-sonnet"])
        self.assertEqual(result["source"], self.origin + "/api/available_model")
        self.assertEqual(self.requests, ["/api/available_model"])

    def test_donehub_catalog_fingerprint_recognizes_a_new_site_without_status_route(self):
        self.responses["/api/v1/settings/public"] = (404, b"{}")
        self.responses["/api/status"] = (404, b"{}")
        self.responses["/api/available_model"] = (200, json.dumps(DONEHUB_CATALOG).encode())
        result = self.classify()
        self.assertEqual((result["platform"], result["status"], result["reason"]),
                         ("donehub", "confirmed", "donehub_available_model_signature"))
        self.assertEqual(result["website_catalog"]["models"], ["gpt-6-astra", "claude-4-sonnet"])
        self.assertEqual(self.requests, ["/api/v1/settings/public", "/api/status", "/api/available_model"])

    def test_windows_system_proxy_can_confirm_a_blocked_direct_sub2api_probe(self):
        self.responses["/api/v1/settings/public"] = (403, b"{}")
        from unittest.mock import patch
        system_proxy_result = {"http_status": 200, "content_type": "application/json",
                               "payload": SUB2API_SETTINGS}
        with patch.object(site_inventory.sys, "platform", "win32"), \
                patch.object(site_inventory, "_windows_system_proxy_json",
                             return_value=system_proxy_result) as request:
            result = self.classify({"login_method": "passkey"})
        self.assertEqual((result["group"], result["platform"], result["status"], result["transport"]),
                         ("sub2api", "sub2api", "confirmed", "windows_system_proxy"))
        request.assert_called_once_with(self.origin, "/api/v1/settings/public", timeout=5.0)
        self.assertTrue(sub2api_detection.detect_sub2api(
            self.origin, enabled=True, allow_network=False, cache_dir=self.cache,
        ))

    @unittest.skipUnless(sys.platform == "win32", "Windows system-proxy helper")
    def test_windows_system_proxy_helper_returns_only_parsed_json(self):
        self.responses["/api/status"] = (200, json.dumps(DONEHUB_STATUS).encode())
        result = site_inventory._windows_system_proxy_json(self.origin, "/api/status", timeout=5)
        self.assertEqual(result["http_status"], 200)
        self.assertTrue(site_inventory._donehub_status_matches(result["payload"]))

    def test_linuxdo_recipe_is_separate_from_platform_fingerprints(self):
        self.responses["/api/v1/settings/public"] = (404, b"{}")
        self.responses["/api/status"] = (404, b"{}")
        result = self.classify({"login_method": "linuxdo"})
        self.assertEqual((result["group"], result["platform"], result["status"]),
                         ("linuxdo", "linuxdo", "configured"))

    def test_blocked_fingerprints_do_not_overrule_confirmed_donehub_configuration(self):
        self.responses["/api/v1/settings/public"] = (403, b"{}")
        self.responses["/api/status"] = (403, b"{}")
        result = self.classify(explicit_platform="donehub")
        self.assertEqual((result["group"], result["platform"], result["status"], result["http_status"]),
                         ("other", "donehub", "configured_unverified", 403))


if __name__ == "__main__":
    unittest.main()
