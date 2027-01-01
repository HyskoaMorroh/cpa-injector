import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import browser_inventory
import cpa_account_injector as core
import probe
import site_inventory


class ProbeOnlySites(unittest.TestCase):
    def test_routes_skip_all_web_collection_and_leave_inventory_untouched(self):
        hosts = ("freegg.app", "ai.chatflowsai.com", "apikey.casa", "gogo.aiqingxiang.xyz",
                 "xingchiapi.com", "api.xingchiapi.com", "api666.zzzcoding.org", "free.hiyo.top",
                 "k40.shengqainbang.cn", "api.chiangma.com", "api.siffcity.ccwu.cc")
        with tempfile.TemporaryDirectory() as folder, patch.object(browser_inventory, "capture_site") as capture, \
                patch.object(browser_inventory, "_current_chrome_models") as chrome:
            dest = Path(folder, "inventory.json")
            for host in hosts:
                with self.subTest(host=host):
                    self.assertTrue(site_inventory.probe_only(host))
                    self.assertEqual(browser_inventory.collect_logged_in_site(host, browser_inventory.DEFAULT_SITES, dest), [])
            capture.assert_not_called()
            chrome.assert_not_called()
            self.assertFalse(dest.exists())
        self.assertFalse(site_inventory.probe_only("newapi.chiangma.com"))
        self.assertFalse(site_inventory.probe_only("freegg.app.example.invalid"))

    def test_api666_probe_only_status_does_not_deny_api_probe(self):
        host = "api666.zzzcoding.org"
        configured = browser_inventory._load_sites(browser_inventory.DEFAULT_SITES)[host]
        self.assertNotIn("availability_status", configured)
        self.assertEqual(configured.get("model_source"), "probe_only")
        self.assertTrue(site_inventory.declared_probe_only(host))
        self.assertTrue(probe.probe_allowed(host)[0])

    def test_probe_only_preference_does_not_block_website_login_but_dynamic_sub2api_does(self):
        origin = "https://freegg.app"
        sites = browser_inventory.DEFAULT_SITES
        options = {"current_only": False, "allow_login": True, "require_authenticated": True}
        def login_required(*_args, evidence=None, **_kwargs):
            evidence.update(source_kind="public", login_gate=True, complete=False, page_count=0)
            return []
        with tempfile.TemporaryDirectory() as folder, \
                patch("sub2api_detection.detect_sub2api", return_value=False) as detect, \
                patch("checkin_bridge.root", return_value=Path(folder)), \
                patch("checkin_bridge.reference_sites", return_value={}), \
                patch.object(browser_inventory, "capture_site", side_effect=login_required), \
                patch.object(browser_inventory, "_resolve_reference_login",
                             side_effect=browser_inventory.InventoryError("login route reached")) as login:
            destination = Path(folder, "inventory.json")
            self.assertTrue(site_inventory.probe_only(origin, sites, allow_network=True))
            self.assertFalse(site_inventory.probe_only(origin, sites, allow_network=True,
                                                        for_website_login=True))
            detect.reset_mock(return_value=False)
            with self.assertRaisesRegex(browser_inventory.InventoryError, "login route reached"):
                browser_inventory.collect_logged_in_site(origin, sites, destination, **options)
            detect.assert_called_once_with(origin, enabled=True, allow_network=True, deny_hosts=())
            login.assert_called_once()
            self.assertFalse(destination.exists())

            detect.reset_mock(return_value=False)
            detect.return_value = True
            self.assertTrue(site_inventory.probe_only(origin, sites, allow_network=True,
                                                      for_website_login=True))
            detect.reset_mock(return_value=True)
            self.assertEqual(browser_inventory.collect_logged_in_site(origin, sites, destination, **options), [])
            detect.assert_called_once_with(origin, enabled=True, allow_network=True, deny_hosts=())
            login.assert_called_once()

    def test_old_web_models_are_ignored_and_refresher_does_not_fetch(self):
        host = "api666.zzzcoding.org"
        data = {host: {"site": {"public_listing": {"models": ["gpt-99-astra"]}},
                       core.SECTION_CODEX: {"models": ["gpt-99-astra"], "complete": True,
                                            "refresh": {"url": "https://example.invalid/models"}}}}
        with patch.object(core, "SITE_MODEL_INVENTORY", data), \
                patch.object(core, "ACTIVE_CATALOG", {}), \
                patch.object(core, "PROBE_SUCCESS_BY_HOST", {host: {"codex": True}}), \
                patch.object(core, "PROBE_REACHABLE_BY_HOST", {host: {"codex": {"gpt-9-astra","gpt-8-astra","gpt-7-astra"}}}):
            self.assertIsNone(core._inventory_models(host, core.SECTION_CODEX))
            self.assertIsNone(core.inventory_checked_on(host, core.SECTION_CODEX))
            self.assertEqual(core.models_for({"codex": []}, core.SECTION_CODEX, host), ["gpt-9-astra", "gpt-8-astra"])
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder, "inventory.json")
            p.write_text(json.dumps(data), encoding="utf8")
            site_inventory.refresh(str(p), fetch=lambda *args: self.fail("unexpected webpage fetch"))
