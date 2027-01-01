import hashlib
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import browser_inventory as browser
import checkin_bridge as bridge
import cpa_account_injector as core
import site_inventory as policy


class WebRepresentativeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        env = patch.dict(os.environ, {"LOCALAPPDATA": str(self.root / "settings")})
        env.start()
        self.addCleanup(env.stop)
        self.site = "example.invalid"
        self.origin = "https://" + self.site
        self.names = ["synthetic-alfa", "synthetic-bravo", "synthetic-charlie"]
        (self.root / "sites.json").write_text(json.dumps({"Sites": {"sample": {
            "BaseUrl": self.origin, "LoginUrl": "/login", "LoginMethod": "passkey", "AccountsFileName": "names.json"
        }}}))
        (self.root / "names.json").write_text(json.dumps(self.names))
        (self.root / "config.json").write_text('{"excludedAccounts": []}')

    def select(self, **options):
        return bridge.reference_account_for_host(self.site, self.root, **options)["account"]

    def test_packaged_catalog_falls_back_to_local_representatives_for_missing_roster(self):
        packaged = self.root / "packaged"
        packaged.mkdir()
        (packaged / "sites.json").write_text(json.dumps({"Sites": {"sample": {
            "BaseUrl": self.origin, "LoginUrl": "/login", "AccountsFileName": "names.json"
        }}}))
        (packaged / "config.json").write_text(json.dumps({"excludedAccounts": [self.names[2]]}))
        representatives = self.root / "settings" / "cpa-injector" / "representatives"
        representatives.mkdir(parents=True)
        (representatives / "names.json").write_text(json.dumps(self.names))

        with patch.object(bridge, "catalog_root", return_value=packaged):
            _, _, choices = bridge._reference_account_choices(self.site, packaged)

        self.assertEqual(choices, self.names[:2])

    def test_explicit_external_catalog_does_not_use_local_representatives(self):
        packaged = self.root / "packaged"
        external = self.root / "external"
        for directory in (packaged, external):
            directory.mkdir()
            (directory / "sites.json").write_text(json.dumps({"Sites": {"sample": {
                "BaseUrl": self.origin, "LoginUrl": "/login", "AccountsFileName": "names.json"
            }}}))
            (directory / "config.json").write_text(json.dumps({"excludedAccounts": []}))
        representatives = self.root / "settings" / "cpa-injector" / "representatives"
        representatives.mkdir(parents=True)
        (representatives / "names.json").write_text(json.dumps(self.names))

        with patch.object(bridge, "catalog_root", return_value=packaged):
            with self.assertRaises(FileNotFoundError):
                bridge._reference_account_choices(self.site, external)

    def test_selected_representative_survives_retry_and_is_replaced_only_when_ineligible(self):
        first, second, third = self.names
        fingerprint = hashlib.sha256(second.encode()).hexdigest()[:12]
        with patch.object(bridge.secrets, "choice", side_effect=AssertionError("existing choice ignored")):
            self.assertEqual(self.select(preferred_account_fingerprint=fingerprint), second)
            (self.root / "names.json").write_text(json.dumps([third, second, first]))
            self.assertEqual(self.select(), second)
            self.assertEqual(self.select(account=first), first)
            self.assertEqual(self.select(preferred_account_fingerprint=fingerprint), first)
        (self.root / "config.json").write_text(json.dumps({"excludedAccounts": [first]}))
        with patch.object(bridge.secrets, "choice", return_value=third) as pick:
            self.assertEqual(self.select(), third)
            self.assertEqual(self.select(), third)
            pick.assert_called_once()
        storage = next((self.root / "settings").rglob("representatives.sqlite3"))
        with closing(sqlite3.connect(storage)) as db:
            [(scope, value)] = db.execute("SELECT scope, fingerprint FROM representatives").fetchall()
            self.assertRegex(scope, "^[0-9a-f]{64}$")
            self.assertEqual(value, hashlib.sha256(third.encode()).hexdigest()[:12])
        for name in self.names:
            self.assertNotIn(name.encode(), storage.read_bytes())

    def test_concurrent_first_selection_uses_one_representative(self):
        with patch.object(bridge.secrets, "choice", side_effect=lambda values: values[-1]) as pick:
            with ThreadPoolExecutor(max_workers=4) as workers:
                selected = list(workers.map(lambda _: self.select(), range(8)))
        self.assertEqual(set(selected), {self.names[-1]})
        pick.assert_called_once()

    def test_generating_one_site_with_three_bindings_attempts_once_even_on_failure(self):
        site_file = self.root / "browser_sites.json"
        entries = [{"binding": ch * 64, "profile": "profile-" + ch} for ch in "abc"]
        site_file.write_text(json.dumps({self.site: {"page": self.origin + "/pricing", "account_sessions": entries,
                                                       "login_required": True}}))
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(site_file), browser_login=True,
                               site_inventory=str(self.root / "inventory.json"), browser_site=[self.site, self.origin])
        with patch.object(policy, "classify_site_platform", return_value={"group": "other", "platform": "other",
                                                                             "status": "configured"}), \
                patch.object(policy, "probe_only", return_value=False), \
                patch.object(core, "_browser_network_allowed", return_value=True), \
                patch.object(browser, "collect_logged_in_site", side_effect=browser.InventoryError("fixture")) as run:
            core._refresh_browser_inventory(args)
            self.assertEqual(core.BROWSER_INVENTORY_FAILURES, {self.site: "网页目录采集未完成"})
            run.assert_called_once()
            self.assertTrue(run.call_args.kwargs['allow_login'])
            self.assertTrue(run.call_args.kwargs['require_authenticated'])
            chosen = run.call_args.kwargs['account_binding']
            self.assertIn(chosen, {entry['binding'] for entry in entries})

            run.reset_mock()
            run.side_effect = None
            run.return_value = []
            core._refresh_browser_inventory(args)
            self.assertEqual(core.BROWSER_INVENTORY_FAILURES, {})
            run.assert_called_once()
            self.assertEqual(run.call_args.kwargs['account_binding'], chosen)

            run.reset_mock()
            run.return_value = ["gpt-demo"]
            args.browser_login = False
            core._refresh_browser_inventory(args)
            run.assert_called_once()
            self.assertFalse(run.call_args.kwargs['allow_login'])
            self.assertIsNone(run.call_args.kwargs['account_binding'])

    def test_platform_classification_includes_configured_sites_without_account_origins(self):
        site_file = self.root / "browser_sites.json"
        site_file.write_text(json.dumps({"newdonehub.invalid": {
            "platform_type": "donehub", "page": "https://newdonehub.invalid/",
        }}))
        inventory_path = self.root / "site_model_inventory.json"
        args = SimpleNamespace(browser_inventory=True, probe_all=False, probe_catalog_only=False,
                               offline=False, dry_run=False, browser_sites=str(site_file),
                               site_inventory=str(inventory_path), checkin_directory=None)

        def classify(origin, *_args, **_kwargs):
            host = policy.normalize_host(origin)
            platform = "donehub" if host == "newdonehub.invalid" else "other"
            result = {"group": "other", "platform": platform, "status": "confirmed",
                      "reason": "fixture", "origin": origin}
            if platform == "donehub":
                result["website_catalog"] = {
                    "status": "complete", "complete": True, "reason": "fixture",
                    "source": "https://newdonehub.invalid/api/available_model", "http_status": 200,
                    "transport": "direct", "model_count": 1, "models": ["gpt-fixture"],
                }
            return result

        with patch.object(bridge, "reference_sites", return_value={}), \
                patch.object(policy, "classify_site_platform", side_effect=classify), \
                patch.object(policy, "inspect_donehub_catalog",
                             side_effect=AssertionError("catalog result should be reused")):
            core._classify_site_platforms(args, {self.site: {self.origin}},
                                          json.loads(site_file.read_text(encoding="utf8")), policy)

        self.assertIn("newdonehub.invalid|https://newdonehub.invalid",
                      core.SITE_PLATFORM_CLASSIFICATIONS)
        self.assertIn(self.site + "|" + self.origin, core.SITE_PLATFORM_CLASSIFICATIONS)
        saved = json.loads(inventory_path.read_text(encoding="utf8"))
        self.assertEqual(saved["newdonehub.invalid"]["site"]["donehub_catalog"]["models"], ["gpt-fixture"])

    def test_saved_password_batch_failure_does_not_start_a_second_login(self):
        site_file = self.root / "browser_sites.json"
        site_file.write_text(json.dumps({"anyrouter.top": {"page": "https://anyrouter.top/pricing",
                                                             "login_url": "https://anyrouter.top/login",
                                                             "login_method": "saved_password",
                                                             "login_required": True}}))
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(site_file), browser_login=True,
                               site_inventory=str(self.root / "inventory.json"))
        with patch.object(policy, "classify_site_platform", return_value={"group": "other", "platform": "other",
                                                                             "status": "configured"}), \
                patch.object(policy, "probe_only", return_value=False), \
                patch.object(core, "_browser_network_allowed", return_value=True), \
                patch.object(browser, "collect_saved_password_site", side_effect=browser.InventoryError("fixture")) as login, \
                patch.object(browser, "collect_logged_in_site") as generic:
            core._refresh_browser_inventory(args)
        login.assert_called_once()
        self.assertEqual(core.BROWSER_INVENTORY_FAILURES, {"anyrouter.top": "网页目录采集未完成"})
        self.assertTrue(login.call_args.kwargs['require_authenticated'])
        generic.assert_not_called()

    def test_saved_password_collector_reports_failure_without_reopening(self):
        site = "anyrouter.top"
        site_file = self.root / "browser_sites.json"
        site_file.write_text(json.dumps({site: {"page": f"https://{site}/pricing", "login_url": f"https://{site}/login"}}))
        with patch.object(browser, "_read_saved_password_catalog", side_effect=browser.InventoryError("fixture")) as login, \
                patch.object(browser, "collect_logged_in_site") as generic:
            with self.assertRaisesRegex(browser.InventoryError, "fixture"):
                browser.collect_saved_password_site(site, site_file, None, reference_directory=self.root,
                                                    require_authenticated=True)
        login.assert_called_once()
        generic.assert_not_called()

    def test_challenge_ends_site_without_starting_a_fallback_login(self):
        site = "anyrouter.top"
        config = self.root / "browser_sites.json"
        config.write_text(json.dumps({site: {"page": f"https://{site}/pricing", "login_url": f"https://{site}/login"}}))
        with patch.object(browser, "_read_saved_password_catalog", side_effect=browser.InventoryHumanVerification("fixture")), patch.object(browser, "collect_logged_in_site") as other:
            with self.assertRaises(browser.InventoryHumanVerification):
                browser.collect_saved_password_site(site, config, None, reference_directory=self.root)
            other.assert_not_called()

    def test_explicit_profile_wins_and_credentials_are_not_changed(self):
        recipe = {"page": self.origin + "/models", "account_sessions": [
            {"binding": ch * 64, "profile": "profile-" + ch} for ch in "ab"]}
        args = SimpleNamespace(browser_account_binding="b" * 64, browser_profile="chosen-profile")
        sites = self.root / "browser_sites.json"
        chosen = core._browser_sessions(recipe, sites, args)
        self.assertEqual(chosen, [{"account_binding": "b" * 64, "profile": Path("chosen-profile")}])
        self.assertEqual(core._browser_sessions(recipe, sites)[0]["account_binding"], "b" * 64)
        original = {"a" * 64: {"models": ["old-api-only"]}}
        inventory = {self.site: {"site": {"credential_model_lists": original, "authenticated_listing": {
            "source": self.origin + "/pricing", "generation_scope": "site"}}}}
        browser.record_browser_listing(inventory, self.site, self.origin + "/models", ["gpt-demo"], website_session=True,
                                      complete=True, login_verified=True, page_count=1,
                                      account_fingerprint="a"*12, site_user_fingerprint="b"*12)
        self.assertNotIn("generation_scope", inventory[self.site]["site"]["authenticated_listing"])
        self.assertEqual(inventory[self.site]["site"]["credential_model_lists"], original)

    def test_site_directory_scope_requires_a_declared_catalog_on_the_configured_origin(self):
        config = browser._load_sites(Path(browser.__file__).with_name("browser_sites.json"))["anyrouter.top"]
        for source, expected in (("https://anyrouter.top/pricing", "site"),
                                 ("https://anyrouter.top/api/pricing", "site"),
                                 ("https://anyrouter.top/pricing?group=vip", None),
                                 ("https://anyrouter.top/pricing#/account", None),
                                 ("https://anyrouter.top/other", None),
                                 ("https://other.invalid/pricing", None),
                                 ("https://anyrouter.top:1000/pricing", None)):
            with self.subTest(source=source):
                evidence = {"source_kind": "website_session", "catalog_url": source}
                self.assertEqual(browser._declared_login_scope(config, evidence), expected)
                self.assertIsNone(browser._declared_login_scope(config, dict(evidence, source_kind="public")))
                self.assertIsNone(browser._declared_login_scope({"page": config["page"]}, evidence))

    def test_legacy_record_refresh_requires_current_evidence_for_scope_and_protocols(self):
        url = self.origin + "/pricing"
        old = {"source": url, "models": ["gpt-demo"], "endpoint_rows": [], "generation_scope": "site"}
        inventory = {self.site: {"site": {"authenticated_listing": old.copy()}}}
        proof = dict(website_session=True, complete=True, login_verified=True, page_count=1,
                     account_fingerprint="a" * 12, site_user_fingerprint="b" * 12)
        with self.assertRaises(browser.InventoryError):
            browser.record_browser_listing(inventory, self.site, url, [], **proof)
        self.assertEqual(inventory[self.site]["site"]["authenticated_listing"], old)
        browser.record_browser_listing(inventory, self.site, url, ["gpt-demo"], **proof)
        fresh = inventory[self.site]["site"]["authenticated_listing"]
        self.assertNotIn("endpoint_rows", fresh)
        self.assertNotIn("generation_scope", fresh)
        browser.record_browser_listing(inventory, self.site, url, ["gpt-demo"], generation_scope="site", **proof)
        browser.record_browser_listing(inventory, self.site, url, [], endpoint_rows=[], **proof)
        fresh = inventory[self.site]["site"]["authenticated_listing"]
        self.assertEqual((fresh["generation_scope"], fresh["models"], fresh["endpoint_rows"]), ("site", [], []))

    def test_standalone_duplicate_host_and_origin_keep_one_failed_attempt(self):
        sites = self.root / "browser_sites.json"
        sites.write_text(json.dumps({self.site: {"page": self.origin + "/pricing"}}))
        declaration = self.root / "sites.yaml"
        declaration.write_text("global: {}\n")
        with patch.object(policy, "probe_only", return_value=False), \
                patch.object(browser, "capture_site", side_effect=browser.InventoryError("fixture")) as capture:
            status = browser.main(["--site", self.site, "--site", self.origin, "--sites", str(sites),
                                   "--site-declarations", str(declaration), "--inventory", str(self.root / "saved.json"),
                                   "--login", "--checkin-directory", str(self.root), "--write"])
        self.assertEqual(status, 1)
        capture.assert_called_once()
