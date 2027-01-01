import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import browser_inventory as browser
import checkin_bridge


class RequestedWebsiteCatalogs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.inventory = Path(folder.name) / "inventory.json"
        self.sites = Path(browser.__file__).with_name("browser_sites.json")

    @staticmethod
    def login(host, **fields):
        return dict(ok=True, verified=True, origin=f"https://{host}",
                    account_fingerprint="a" * 12, site_user_fingerprint="b" * 12, **fields)

    def read_listing(self, host):
        return json.loads(self.inventory.read_text(encoding="utf8"))[host]["site"]["authenticated_listing"]

    def test_normal_omniai_collection_is_api_only_even_when_browser_login_is_allowed(self):
        with patch.object(checkin_bridge, "login_only_for_host", side_effect=AssertionError("browser login")):
            self.assertEqual(browser.collect_logged_in_site("sub.omniai.cc", self.sites, self.inventory,
                                                           current_only=False, allow_login=True), [])
            self.assertEqual(browser.main(["--site", "sub.omniai.cc", "--login", "--write", "--sites",
                                          str(self.sites), "--inventory", str(self.inventory)]), 0)
        self.assertFalse(self.inventory.exists())

    def test_explicit_omniai_uses_verified_companion_and_records_only_website_scope(self):
        host = "sub.omniai.cc"
        receipt = self.login(host, catalog_complete=True, catalog_models=["gpt-6-astra", "gpt-6-astra"],
                             catalog_url="https://sub.omniai.cc/api/v1/channels/available")
        with patch.object(checkin_bridge, "login_only_for_host", return_value=receipt) as call:
            self.assertEqual(browser.collect_website_catalog(host, self.sites, self.inventory), ["gpt-6-astra"])
        self.assertTrue(call.call_args.kwargs["allow_omniai"])
        listing = self.read_listing(host)
        self.assertEqual(listing["models"], ["gpt-6-astra"])
        self.assertNotIn("generation_scope", listing)
        self.assertEqual(listing["page_count"], 1)

    def test_explicit_website_catalog_does_not_return_models_after_failed_readback(self):
        host = "sub.omniai.cc"
        receipt = self.login(host, catalog_complete=True, catalog_models=["gpt-6-astra"],
                             catalog_url=f"https://{host}/api/v1/channels/available")
        with patch.object(checkin_bridge, "login_only_for_host", return_value=receipt):
            with patch.object(browser, "_verified_inventory_write", return_value=False):
                with self.assertRaisesRegex(browser.InventoryError, "落盘回读校验失败"):
                    browser.collect_website_catalog(host, self.sites, self.inventory)

    def test_omniai_denial_preserves_inventory_and_explains_the_result(self):
        self.inventory.write_text('{"prior": {"site": {"note": "keep"}}}', encoding="utf-8")
        before = self.inventory.read_bytes()
        for stage, expected in (("forbidden", "403"), ("rate_limited", "429"),
                                ("read_failed", "读取失败"), ("unknown_response", "完整性未核验")):
            with self.subTest(stage=stage):
                receipt = self.login("sub.omniai.cc", catalog_complete=False, catalog_models=[],
                                     catalog_stage=stage,
                                     catalog_url="https://sub.omniai.cc/api/v1/channels/available")
                with patch.object(checkin_bridge, "login_only_for_host", return_value=receipt):
                    with self.assertRaisesRegex(browser.InventoryError, expected):
                        browser.collect_website_catalog("sub.omniai.cc", self.sites, self.inventory)
                self.assertEqual(self.inventory.read_bytes(), before)

    def test_newapi_keeps_protocol_rows_and_ignores_blank_catalog_labels(self):
        host = "newapi.chiangma.com"
        receipt = self.login(host, catalog_url=f"https://{host}/api/pricing", catalog_pricing={
            "success": True, "supported_endpoint": {}, "data": [
                {"model_name": "", "supported_endpoint_types": ["openai"]},
                {"model_name": "gpt-6.2-sol", "supported_endpoint_types": ["openai", "Anthropic"]},
            ],
        })
        with patch.object(checkin_bridge, "login_native_passkey_for_host", return_value=receipt, create=True):
            self.assertEqual(browser.main(["--site", host, "--website-catalog", "--write", "--sites", str(self.sites),
                                          "--inventory", str(self.inventory)]), 0)
        listing = self.read_listing(host)
        self.assertEqual(listing["models"], ["gpt-6.2-sol"])
        self.assertEqual(listing["endpoint_rows"][0]["endpoint_types"], ["openai", "anthropic"])
        self.assertTrue(listing["login_verified"])
        self.assertEqual(listing["generation_scope"], "site")

    def test_newapi_rejects_unverified_origin_and_partial_pricing_without_overwriting(self):
        host = "newapi.chiangma.com"
        previous = b'{"preserved": {}}\n'
        self.inventory.write_bytes(previous)
        response = self.login(host, catalog_url=f"https://{host}/api/pricing", catalog_pricing={
            "success": True, "data": [], "pagination": {"next": 2}, "supported_endpoint": {},
        })
        for receipt in (dict(response, origin="https://other.invalid"), response):
            with self.subTest(origin=receipt["origin"]), patch.object(
                    checkin_bridge, "login_native_passkey_for_host", return_value=receipt, create=True):
                with self.assertRaises(browser.InventoryError):
                    browser.collect_website_catalog(host, self.sites, self.inventory)
                self.assertEqual(self.inventory.read_bytes(), previous)

    def test_newapi_login_preflight_failure_is_visible_and_preserves_inventory(self):
        previous = b'{"preserved": {}}\n'
        self.inventory.write_bytes(previous)
        with patch.object(checkin_bridge, "login_native_passkey_for_host",
                          side_effect=checkin_bridge.LoginBridgeError("浏览器尚未启动。")):
            with self.assertRaisesRegex(browser.InventoryError, "浏览器尚未启动"):
                browser.collect_website_catalog("newapi.chiangma.com", self.sites, self.inventory)
        self.assertEqual(self.inventory.read_bytes(), previous)

    def test_explicit_website_catalog_honors_the_probe_deny_policy(self):
        with patch.object(checkin_bridge, "login_only_for_host", side_effect=AssertionError("browser login")):
            with self.assertRaisesRegex(browser.InventoryError, "禁探"):
                browser.collect_website_catalog("sub.omniai.cc", self.sites, self.inventory,
                                                 deny_hosts={"sub.omniai.cc"})
        self.assertFalse(self.inventory.exists())
