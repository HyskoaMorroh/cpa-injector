"""Verify website restrictions independently of the probe and public-page paths."""
import io
import json
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import browser_inventory as browser
import checkin_bridge as bridge
import cpa_account_injector as core
import probe
import site_inventory as policy


class WebsiteHistoryPolicy(unittest.TestCase):
    owner = "api.facai.cloudns.org"
    web = "ai.facai.cloudns.org"

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.recipes = Path(core.__file__).with_name("browser_sites.json")
        self.data = self.root / "inventory.json"
        self.original = json.dumps({self.owner: {"site": {"authenticated_listing": {
            "models": ["fixture-model"], "complete": True, "login_verified": True,
            "fetched_at": "2026-01-01T00:00:00Z"}}}}).encode()
        self.data.write_bytes(self.original)
        for name in ("SITE_MODEL_SOURCE_RECIPES", "BROWSER_INVENTORY_FAILURES", "BROWSER_INVENTORY_STATUS",
                     "SITE_PLATFORM_CLASSIFICATIONS", "BROWSER_INVENTORY_REQUIRED_HOSTS",
                     "BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS"):
            stack.enter_context(patch.object(core, name, type(getattr(core, name))()))
        self.detection = stack.enter_context(patch.object(policy, "classify_site_platform", side_effect=AssertionError("network")))
        self.inspect = stack.enter_context(patch.object(policy, "probe_only", return_value=False))
        self.open = stack.enter_context(patch.object(browser, "capture_site", return_value=[]))
        self.login = stack.enter_context(patch.object(browser, "_read_oauth_catalog", side_effect=AssertionError("login")))
        self.stream = io.StringIO()
        stack.enter_context(redirect_stdout(self.stream))
        stack.enter_context(redirect_stderr(self.stream))

    def tearDown(self):
        self.assertEqual(self.data.read_bytes(), self.original)
        for mocked in (self.detection, self.inspect, self.open, self.login):
            mocked.assert_not_called()

    def test_batch_filters_both_aliases_before_login_or_inventory_refresh(self):
        recipes = browser._load_sites(self.recipes)
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(self.recipes), browser_login=True,
                               probe_all=True, site_inventory=str(self.data), refresh_site_inventory=True)
        with patch.object(browser, "_load_sites", return_value={h: recipes[h] for h in (self.owner, self.web)}), \
             patch.object(browser, "collect_logged_in_site", return_value=[]) as collect:
            for selected in (None, [self.web], [self.owner]):
                args.browser_site = selected
                core._refresh_browser_inventory(args)
                collect.assert_not_called()
                self.assertFalse(core.BROWSER_INVENTORY_REQUIRED_HOSTS)
                self.assertFalse(core.BROWSER_INVENTORY_FAILURES)
                result = core.BROWSER_INVENTORY_STATUS[(selected or [self.owner])[0]]
                self.assertEqual((result["status"], result["reason"]), ("skipped", "history_only"))
                self.assertFalse(result["login_verified"])

    def test_single_site_stops_before_platform_detection_or_browser(self):
        with patch.object(browser, "collect_logged_in_site", return_value=[]) as collect:
            for host in (self.web, self.owner):
                for mode in ("--login", "--current-chrome", "--website-catalog"):
                    code = browser.main(["--site", host, "--sites", str(self.recipes), "--inventory", str(self.data), mode])
                    self.assertNotEqual(code, 0)
                with self.assertRaisesRegex(core.InjectorError, "仅保留历史"):
                    core.main(["--read-site-models", host, "--browser-login"])
            collect.assert_not_called()

    def test_bridge_and_direct_api_reject_before_account_lookup(self):
        with patch.object(bridge, "_reference_account_choices", side_effect=AssertionError("account lookup")) as choose:
            for host in (self.owner, self.web, "https://sub.facai.cloudns.org.:443/pricing"):
                self.assertFalse(probe.probe_allowed(host)[0])
                with self.assertRaisesRegex(ValueError, "仅保留历史"):
                    bridge.login_only_for_host(host, self.root, catalog_only=True)
                with self.assertRaisesRegex(browser.InventoryError, "仅保留历史"):
                    browser.collect_logged_in_site(host, self.recipes, self.data, current_only=False,
                                                  allow_login=True, require_authenticated=True)
                self.assertFalse(browser._browser_probe_allowed(host, allow_login=True))
            choose.assert_not_called()
        self.assertTrue(browser._browser_probe_allowed("https://notfacai.cloudns.org", allow_login=True))
        self.assertFalse(browser._browser_probe_allowed("https://ordinary.test", ["ordinary.test"], allow_login=True))
