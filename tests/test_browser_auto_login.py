import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import browser_inventory
import checkin_bridge
import site_inventory


class BrowserAutoLoginTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.sites_path = self.root / "browser_sites.json"
        self.inventory_path = self.root / "site_model_inventory.json"
        self.reference_directory = self.root / "reference"
        self.reference_directory.mkdir()
        (self.reference_directory / "agentrouter-checkin.ps1").write_text(
            "# synthetic bridge fixture only\n", encoding="utf-8",
        )
        self.sites_path.write_text(json.dumps({
            "demo.invalid": {"page": "https://demo.invalid/models", "site_catalog_paths": ["/models"]},
        }), encoding="utf-8")
        (self.reference_directory / "sites.json").write_text(json.dumps({
            "Order": ["demo"],
            "Sites": {
                "demo": {
                    "BaseUrl": "https://demo.invalid/",
                    "LoginUrl": "/sign-in",
                    "LoginMethod": "passkey",
                    "AccountsFileName": "demo-accounts.json",
                },
            },
        }), encoding="utf-8")
        (self.reference_directory / "config.json").write_text(json.dumps({"excludedAccounts": []}), encoding="utf-8")
        (self.reference_directory / "demo-accounts.json").write_text(json.dumps(["fixture-account"]), encoding="utf-8")
        self.close_window = patch.object(checkin_bridge, "close_owned_catalog_window", return_value=True)
        self.close_window.start()
        self.addCleanup(self.close_window.stop)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def test_ccll_account_metadata_stays_origin_bound_and_never_requires_password_column(self):
        import sqlite3
        from contextlib import closing
        user_data = self.root / "browser"
        folder = user_data / "Profile 1"
        folder.mkdir(parents=True)
        (self.reference_directory / "config.json").write_text(json.dumps({"browserUserDataDir": str(user_data), "browserProfile": "Profile 1", "excludedAccounts": ["excluded"]}))
        with closing(sqlite3.connect(folder / "Login Data For Account")) as connection, connection:
            connection.execute("CREATE TABLE logins (signon_realm TEXT, username_value TEXT, blacklisted_by_user INTEGER)")
            connection.executemany("INSERT INTO logins VALUES (?, ?, ?)", [
                ("https://ccll.xyz/", "fixture", 0), ("https://ccll.xyz/", "excluded", 0),
                ("https://ccll.xyz.evil.test/", "wrong-origin", 0), ("https://ccll.xyz/", "blocked", 1)])
        selected = browser_inventory._ccll_saved_account(self.reference_directory)
        self.assertEqual(selected['account'], 'fixture')
        self.assertEqual(selected['profile_url'], 'https://ccll.xyz/console/personal')

    def test_native_oauth_requires_selected_account_and_same_site_catalog(self):
        host = "agentrouter.org"
        origin = "https://" + host
        representative = {"account": "fixture-account", "account_fingerprint": "a" * 12,
                          "origin": origin, "login_url": origin + "/login"}
        login_receipt = {"ok": True, "verified": True, "origin": origin,
                         "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12,
                         "window_handle": 1742, "browser_pid": 8164}
        def receive(page, site, login_url, session, evidence):
            self.assertEqual((page, site, login_url), (origin + "/pricing", host, origin + "/login"))
            self.assertEqual(session, login_receipt)
            evidence.update(complete=True, catalog_url=page, page_count=1, endpoint_rows=[])
            return ["gpt-fixture"]
        with patch.object(checkin_bridge, "reference_account_for_host", return_value=representative), \
                patch.object(checkin_bridge, "login_only_for_host", return_value=login_receipt) as login, \
                patch.object(browser_inventory, "_collect_verified_window_catalog", side_effect=receive), \
                patch.object(checkin_bridge, "close_owned_catalog_window", return_value=True) as close_window:
            evidence = {}
            self.assertEqual(browser_inventory._read_oauth_catalog(host, origin + "/pricing", self.reference_directory, evidence), ["gpt-fixture"])
            self.assertTrue(evidence["login_verified"])
            close_window.assert_called_once_with(login_receipt, origin + "/pricing", log=unittest.mock.ANY)
            login.assert_called_once_with(host, self.reference_directory, account=representative["account"],
                                          log=unittest.mock.ANY, catalog_only=True)
        with patch.object(checkin_bridge, "reference_account_for_host", return_value=representative), \
                patch.object(checkin_bridge, "login_only_for_host", return_value={"ok": False, "verified": False,
                                                                                   "stage": "login_identity_unverified"}), \
                patch.object(browser_inventory, "_collect_verified_window_catalog") as read_catalog:
            with self.assertRaises(browser_inventory.InventoryError):
                browser_inventory._read_oauth_catalog(host, origin + "/pricing", self.reference_directory, {})
            read_catalog.assert_not_called()

    @patch("probe.WEBSITE_HISTORY_ONLY", frozenset())  # Exercise the explicitly authorized web-only path.
    def test_login_alias_uses_the_reference_project_site_host(self):
        host = "api.facai.cloudns.org"
        login_host = "ai.facai.cloudns.org"
        origin = "https://" + login_host
        representative = {"account": "fixture-account", "account_fingerprint": "a" * 12,
                          "origin": origin, "login_url": origin + "/login"}
        login_receipt = {"ok": True, "verified": True, "origin": origin,
                         "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12,
                         "window_handle": 1742, "browser_pid": 8164}
        def read_catalog(page, site, login_url, session, evidence):
            self.assertEqual(login_url, origin + "/login")
            evidence.update(complete=True, catalog_url=page, page_count=1, endpoint_rows=[])
            return ["gpt-live"]
        self.sites_path.write_text(json.dumps({host: {
            "page": origin + "/pricing", "login_url": origin + "/login", "login_host": login_host,
            "login_method": "passkey", "login_required": True, "model_page_hosts": [login_host],
        }}), encoding="utf-8")
        def public_gate(*args, evidence=None, **kwargs):
            evidence.update(source_kind="public", login_gate=True, complete=False)
            return []

        with patch.object(site_inventory, "probe_only", return_value=False), \
                patch.object(browser_inventory, "capture_site", side_effect=public_gate), \
                patch.object(checkin_bridge, "reference_account_for_host", return_value=representative) as select_account, \
                patch.object(checkin_bridge, "login_only_for_host", return_value=login_receipt) as login, \
                patch.object(browser_inventory, "_collect_verified_window_catalog", side_effect=read_catalog):
            result = browser_inventory.collect_logged_in_site(
                host, self.sites_path, self.inventory_path, current_only=False, allow_login=True,
                require_authenticated=True, reference_directory=self.reference_directory,
                evidence={},
            )
        self.assertEqual(result, ["gpt-live"])
        select_account.assert_called_once_with(login_host, self.reference_directory,
                                              account=None, login_method="passkey")
        self.assertEqual(login.call_args.args[0], login_host)

    def test_catalog_close_failure_does_not_return_a_verified_listing(self):
        host = "agentrouter.org"
        origin = "https://" + host
        representative = {"account": "fixture-account", "account_fingerprint": "a" * 12,
                          "origin": origin, "login_url": origin + "/login"}
        receipt = {"ok": True, "verified": True, "origin": origin,
                   "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12,
                   "window_handle": 1742, "browser_pid": 8164}
        with patch.object(checkin_bridge, "reference_account_for_host", return_value=representative), \
                patch.object(checkin_bridge, "login_only_for_host", return_value=receipt), \
                patch.object(browser_inventory, "_collect_verified_window_catalog",
                             return_value=["gpt-fixture"]), \
                patch.object(checkin_bridge, "close_owned_catalog_window", return_value=False):
            with self.assertRaisesRegex(browser_inventory.InventoryError, "未能安全关闭"):
                browser_inventory._read_oauth_catalog(
                    host, origin + "/pricing", self.reference_directory, {})

    def test_public_page_is_read_before_any_login_attempt(self):
        def capture(*args, evidence=None, **kwargs):
            if evidence is None:
                raise AssertionError("collector must supply public/login-gate evidence")
            evidence.update(login_gate=False, complete=True, page_count=1, catalog_url="https://demo.invalid/models")
            return ["gpt-5.6"]

        with patch.object(browser_inventory, "capture_site", side_effect=capture) as capture_page, \
                patch.object(checkin_bridge, "run_site", side_effect=AssertionError("unexpected login")):
            models = browser_inventory.collect_logged_in_site(
                "demo.invalid", self.sites_path, self.inventory_path,
                current_only=False, login_url="https://demo.invalid/sign-in",
                reference_directory=self.reference_directory,
            )

        self.assertEqual(models, ["gpt-5.6"])
        self.assertFalse(capture_page.call_args.kwargs["login"])

    def test_complete_public_catalog_does_not_satisfy_a_representative_login_request(self):
        def capture(*args, evidence=None, **kwargs):
            evidence.update(source_kind="public", login_gate=False, complete=True, page_count=1,
                            catalog_url="https://demo.invalid/models",
                            endpoint_rows=[{"name": "gpt-public", "endpoint_types": ["openai"],
                                            "available": True}])
            return ["gpt-public"]

        def authenticated_capture(host, page_url, reference, evidence, **kwargs):
            evidence.update(source_kind="website_session", login_verified=True, complete=True, page_count=1,
                            catalog_url=page_url, endpoint_rows=[],
                            account_fingerprint="a" * 12, site_user_fingerprint="b" * 12)
            return ["gpt-authenticated"]

        self.sites_path.write_text(json.dumps({"demo.invalid": {
            "page": "https://demo.invalid/models", "login_url": "https://demo.invalid/sign-in",
            "login_method": "passkey", "login_required": False,
        }}), encoding="utf-8")
        with patch.object(browser_inventory, "capture_site", side_effect=capture) as public_read:
            with patch.object(browser_inventory, "_resolve_reference_login",
                              return_value=("passkey", "https://demo.invalid/sign-in", {"account": "fixture-account"})):
                with patch.object(browser_inventory, "_read_oauth_catalog", side_effect=authenticated_capture) as login:
                    models = browser_inventory.collect_logged_in_site(
                        "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                        allow_login=True, require_authenticated=True, reference_directory=self.reference_directory,
                    )

        self.assertEqual(models, ["gpt-authenticated"])
        public_read.assert_called_once()
        login.assert_called_once()
        saved = json.loads(self.inventory_path.read_text(encoding="utf-8"))
        listing = saved["demo.invalid"]["site"]["public_listing"]
        self.assertTrue(listing["complete"])
        self.assertNotIn("login_verified", listing)

    def test_explicitly_login_required_site_logs_in_after_capturing_public_catalog(self):
        previous = {"ok": True, "verified": True, "origin": "https://demo.invalid",
                    "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12,
                    "window_handle": 1742, "browser_pid": 8164}

        def public_capture(*args, evidence=None, **kwargs):
            evidence.update(source_kind="public", login_gate=False, complete=True, page_count=1,
                            catalog_url="https://demo.invalid/models",
                            endpoint_rows=[{"name": "gpt-public", "endpoint_types": ["openai"],
                                            "available": True}])
            return ["gpt-public"]

        def login_capture(page_url, host, login_url, session, evidence):
            self.assertEqual(host, "demo.invalid")
            evidence.update(source_kind="website_session", login_verified=True, complete=True,
                            page_count=1, catalog_url=page_url, endpoint_rows=[],
                            site_user_fingerprint="b" * 12)
            return []

        self.sites_path.write_text(json.dumps({"demo.invalid": {
            "page": "https://demo.invalid/models", "login_url": "https://demo.invalid/sign-in",
            "login_method": "passkey", "login_required": True,
        }}), encoding="utf-8")
        representative = {"account": "fixture-account", "account_fingerprint": "a" * 12,
                          "origin": "https://demo.invalid", "login_url": "https://demo.invalid/sign-in"}

        with patch.object(browser_inventory, "capture_site", side_effect=public_capture), \
                patch.object(checkin_bridge, "reference_account_for_host", return_value=representative), \
                patch.object(checkin_bridge, "login_only_for_host", return_value=previous) as login, \
                patch.object(browser_inventory, "_collect_verified_window_catalog", side_effect=login_capture):
            result = browser_inventory.collect_logged_in_site(
                "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                allow_login=True, require_authenticated=True, reference_directory=self.reference_directory,
            )

        self.assertEqual(result, [])
        login.assert_called_once()
        saved = json.loads(self.inventory_path.read_text(encoding="utf-8"))
        self.assertIn("public_listing", saved["demo.invalid"]["site"])
        self.assertTrue(saved["demo.invalid"]["site"]["authenticated_listing"]["login_verified"])

    def test_private_result_stays_with_its_selected_account(self):
        def capture(*args, evidence=None, **kwargs):
            if evidence is None:
                raise AssertionError("collector must supply public/login-gate evidence")
            self.assertEqual(kwargs["login_method"], "passkey")
            self.assertEqual(kwargs["account_binding"], "a" * 64)
            evidence.update(login_gate=True, source_kind="browser_session", complete=True, page_count=1,
                            catalog_url="https://demo.invalid/models")
            return models

        models = ["claude-sonnet-4.5", "gpt-5.6"]
        with patch.object(browser_inventory, "capture_site", side_effect=capture), \
                patch.object(checkin_bridge, "run_site", return_value=0) as run_login, \
                patch.object(browser_inventory, "_current_chrome_models", return_value=models) as read_chrome:
            result = browser_inventory.collect_logged_in_site(
                "demo.invalid", self.sites_path, self.inventory_path,
                current_only=False, login_url="https://demo.invalid/sign-in",
                reference_directory=self.reference_directory, profile=self.root / "profiles",
                account_binding="a" * 64,
            )

        self.assertEqual(result, models)
        run_login.assert_not_called()
        read_chrome.assert_not_called()
        stored = json.loads(self.inventory_path.read_text(encoding="utf-8"))
        self.assertNotIn("public_listing", stored["demo.invalid"]["site"])
        self.assertEqual(stored["demo.invalid"]["site"]["browser_model_lists"]["a" * 64]["models"], models)

    def test_verified_login_only_session_reads_the_owned_incognito_window_and_records_identity(self):
        login_session = {
            "ok": True,
            "verified": True,
            "origin": "https://demo.invalid",
            "account_fingerprint": "a" * 12,
            "site_user_fingerprint": "b" * 12,
        }
        models = ["gpt-6.2-sol"]

        def read_catalog(page_url, host, *, incognito_only, expected_site_user_fingerprint, evidence):
            self.assertEqual(page_url, "https://demo.invalid/models")
            self.assertEqual(host, "demo.invalid")
            self.assertTrue(incognito_only)
            self.assertEqual(expected_site_user_fingerprint, "b" * 12)
            evidence.update(complete=True, page_count=2, catalog_url=page_url,
                            site_user_fingerprint=expected_site_user_fingerprint)
            return models

        with patch.object(browser_inventory, "capture_site", side_effect=AssertionError("reuse the login window")), \
                patch.object(browser_inventory, "_current_chrome_models", side_effect=read_catalog), \
                patch.object(checkin_bridge, "login_only_for_host", side_effect=AssertionError("GUI owns login")):
            evidence = {}
            result = browser_inventory.collect_logged_in_site(
                "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                reference_directory=self.reference_directory, login_session=login_session, evidence=evidence,
            )
            stored, issues = site_inventory.load(str(self.inventory_path))
            self.assertEqual(issues, [])
            self.assertIsNotNone(site_inventory.generation_website_listing(stored, "demo.invalid"))
            self.sites_path.write_text(json.dumps({"demo.invalid": {"page": "https://demo.invalid/models"}}))
            browser_inventory.collect_logged_in_site(
                "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                reference_directory=self.reference_directory, login_session=login_session, evidence={},
            )
            refreshed, issues = site_inventory.load(str(self.inventory_path))
            self.assertEqual(issues, [])
            self.assertEqual(refreshed["demo.invalid"]["site"]["authenticated_listing"]["models"], models)
            self.assertNotIn("generation_scope", refreshed["demo.invalid"]["site"]["authenticated_listing"])
            self.assertIsNone(site_inventory.generation_website_listing(refreshed, "demo.invalid"))

        self.assertEqual(result, models)
        self.assertTrue(evidence["complete"])
        self.assertTrue(evidence["login_verified"])
        listing = stored["demo.invalid"]["site"]["authenticated_listing"]
        self.assertEqual(listing["models"], models)
        self.assertEqual(listing["account_fingerprint"], "a" * 12)
        self.assertEqual(listing["site_user_fingerprint"], "b" * 12)
        self.assertEqual(listing["page_count"], 2)
        self.assertTrue(listing["login_verified"])
        self.assertEqual(listing["generation_scope"], "site")

    def test_authenticated_catalog_is_not_returned_when_persisted_readback_fails(self):
        login_session = {
            "ok": True,
            "verified": True,
            "origin": "https://demo.invalid",
            "account_fingerprint": "a" * 12,
            "site_user_fingerprint": "b" * 12,
        }

        def read_catalog(page, host, login_url, session, evidence):
            self.assertEqual(page, "https://demo.invalid/models")
            self.assertEqual(host, "demo.invalid")
            self.assertIs(session, login_session)
            evidence.update(complete=True, catalog_url=page, page_count=1, endpoint_rows=[])
            return ["gpt-6.2-sol"]

        with patch.object(site_inventory, "probe_only", return_value=False):
            with patch.object(browser_inventory, "_collect_verified_window_catalog", side_effect=read_catalog):
                with patch.object(browser_inventory, "_verified_inventory_write", return_value=False):
                    with self.assertRaisesRegex(browser_inventory.InventoryError, "落盘回读校验失败"):
                        browser_inventory.collect_logged_in_site(
                            "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                            allow_login=True, require_authenticated=True, login_session=login_session,
                        )

    def test_authenticated_current_only_catalog_is_read_without_persisting(self):
        login_session = {
            "ok": True,
            "verified": True,
            "origin": "https://demo.invalid",
            "account_fingerprint": "a" * 12,
            "site_user_fingerprint": "b" * 12,
        }
        original = {"untouched.invalid": {"site": {"note": "preserve"}}}
        self.inventory_path.write_text(json.dumps(original), encoding="utf-8")
        original_bytes = self.inventory_path.read_bytes()

        def read_catalog(page, host, login_url, session, evidence):
            self.assertEqual(page, "https://demo.invalid/models")
            self.assertEqual(host, "demo.invalid")
            self.assertIs(session, login_session)
            evidence.update(complete=True, catalog_url=page, page_count=1, endpoint_rows=[])
            return ["gpt-6.2-sol"]

        with patch.object(site_inventory, "probe_only", return_value=False):
            with patch.object(browser_inventory, "_collect_verified_window_catalog", side_effect=read_catalog):
                evidence = {}
                models = browser_inventory.collect_logged_in_site(
                    "demo.invalid", self.sites_path, self.inventory_path, current_only=True,
                    require_authenticated=True, login_session=login_session, evidence=evidence,
                )

        self.assertEqual(models, ["gpt-6.2-sol"])
        self.assertTrue(evidence["login_verified"])
        self.assertNotIn("inventory_committed", evidence)
        self.assertEqual(self.inventory_path.read_bytes(), original_bytes)

    def test_catalog_from_different_window_cannot_replace_inventory(self):
        previous = {"demo.invalid": {"site": {"public_listing": {"models": ["old-model"]}}}}
        self.inventory_path.write_text(json.dumps(previous), encoding="utf-8")
        login = {"ok": True, "verified": True, "origin": "https://demo.invalid",
                 "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12, "window_handle": 1742}
        reply = {"ok": True, "stage": "extracted", "complete": True, "page_count": 1,
                 "catalog_url": "https://demo.invalid/models", "models": ["new-model"],
                 "site_user_fingerprint": login["site_user_fingerprint"], "window_handle": 2714}
        completed = browser_inventory.subprocess.CompletedProcess([], 0, stdout=json.dumps(reply))

        with patch.object(browser_inventory.subprocess, "run", return_value=completed) as read_chrome:
            with self.assertRaisesRegex(browser_inventory.InventoryError, "模型清单窗口与本次登录窗口不一致"):
                browser_inventory.collect_logged_in_site(
                    "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                    reference_directory=self.reference_directory, login_session=login, require_authenticated=True,
                )

        read_chrome.assert_called_once()
        command = read_chrome.call_args.args[0]
        self.assertEqual(command[command.index("-ExpectedWindowHandle") + 1], str(login["window_handle"]))
        self.assertEqual(command[command.index("-ExpectedSiteUserFingerprint") + 1], login["site_user_fingerprint"])
        self.assertIn("-IncognitoOnly", command)
        self.assertNotIn("-OpenIncognito", command)
        self.assertNotIn("-Login", command)
        self.assertEqual(json.loads(self.inventory_path.read_text(encoding="utf-8")), previous)

    def test_incomplete_login_only_capture_preserves_previous_listing(self):
        previous = {"demo.invalid": {"site": {"authenticated_listing": {
            "source": "https://demo.invalid/models", "source_kind": "website_session",
            "fetched_at": "2026-12-03T12:00:00+08:00", "complete": True, "models": ["old-model"],
        }}}}
        self.inventory_path.write_text(json.dumps(previous), encoding="utf-8")
        login_session = {"ok": True, "verified": True, "origin": "https://demo.invalid",
                         "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12}

        with patch.object(browser_inventory, "_current_chrome_models", return_value=["partial-model"]), \
                patch.object(browser_inventory, "capture_site", side_effect=AssertionError("unexpected public capture")):
            with self.assertRaises(browser_inventory.InventoryError):
                browser_inventory.collect_logged_in_site(
                    "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                    login_session=login_session,
                )

        self.assertEqual(json.loads(self.inventory_path.read_text(encoding="utf-8")), previous)

    def test_verified_empty_catalog_is_recorded_only_with_complete_table_evidence(self):
        login_session = {"ok": True, "verified": True, "origin": "https://demo.invalid",
                         "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12}

        def read_empty(page_url, host, *, incognito_only, expected_site_user_fingerprint, evidence):
            evidence.update(complete=True, page_count=1, endpoint_rows=[], catalog_url=page_url,
                            site_user_fingerprint=expected_site_user_fingerprint)
            return []

        with patch.object(browser_inventory, "_current_chrome_models", side_effect=read_empty):
            evidence = {}
            result = browser_inventory.collect_logged_in_site(
                "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                login_session=login_session, evidence=evidence,
            )

        self.assertEqual(result, [])
        self.assertTrue(evidence["complete"])
        stored = json.loads(self.inventory_path.read_text(encoding="utf-8"))
        listing = stored["demo.invalid"]["site"]["authenticated_listing"]
        self.assertEqual(listing["models"], [])
        self.assertEqual(listing["endpoint_rows"], [])

    def test_unverified_or_cross_origin_login_session_is_rejected_before_catalog_read(self):
        login_sessions = [
            {"ok": False, "verified": False, "origin": "https://demo.invalid",
             "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12},
            {"ok": True, "verified": True, "origin": "https://other.invalid",
             "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12},
        ]
        for login_session in login_sessions:
            with patch.object(browser_inventory, "_current_chrome_models") as read_catalog:
                with self.assertRaises(browser_inventory.InventoryError):
                    browser_inventory.collect_logged_in_site(
                        "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                        login_session=login_session,
                    )
            read_catalog.assert_not_called()

    def test_historical_login_receipt_cannot_satisfy_authenticated_collection(self):
        previous = {"demo.invalid": {"site": {"public_listing": {"models": ["old-model"]}}}}
        self.inventory_path.write_text(json.dumps(previous), encoding="utf-8")
        login = {"ok": True, "verified": True, "reused": True, "origin": "https://demo.invalid",
                 "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12, "window_handle": 1742}

        representative = {"account": "fixture-account", "account_fingerprint": "a" * 12,
                          "origin": "https://demo.invalid", "login_url": "https://demo.invalid/sign-in"}

        def public_gate(*args, evidence=None, **kwargs):
            evidence.update(source_kind="public", login_gate=True, complete=False)
            return []

        with patch.object(browser_inventory, "capture_site", side_effect=public_gate), \
                patch.object(checkin_bridge, "reference_account_for_host", return_value=representative), \
                patch.object(checkin_bridge, "login_only_for_host", return_value=login) as run_login, \
                patch.object(browser_inventory, "_current_chrome_models") as read_chrome:
            for supplied, options in ((True, {"login_session": login}), (False, {"allow_login": True})):
                with self.subTest(supplied=supplied), self.assertRaisesRegex(browser_inventory.InventoryError, "未核验"):
                    browser_inventory.collect_logged_in_site(
                        "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                        reference_directory=self.reference_directory, require_authenticated=True, **options,
                    )

        run_login.assert_called_once()
        read_chrome.assert_not_called()
        self.assertEqual(json.loads(self.inventory_path.read_text(encoding="utf-8")), previous)

    def test_failed_reference_login_does_not_read_or_replace_inventory(self):
        previous = {"demo.invalid": {"site": {"public_listing": {"models": ["gpt-5.5"]}}}}
        self.inventory_path.write_text(json.dumps(previous), encoding="utf-8")

        def capture(*args, evidence=None, **kwargs):
            if evidence is None:
                raise AssertionError("collector must supply public/login-gate evidence")
            evidence.update(login_gate=True)
            return []

        representative = {"account": "fixture-account", "account_fingerprint": "a" * 12,
                          "origin": "https://demo.invalid", "login_url": "https://demo.invalid/sign-in"}

        with patch.object(browser_inventory, "capture_site", side_effect=capture), \
                patch.object(checkin_bridge, "reference_account_for_host", return_value=representative), \
                patch.object(checkin_bridge, "login_only_for_host", return_value={"ok": False, "verified": False,
                                                                                  "stage": "login_identity_unverified"}) as run_login, \
                patch.object(browser_inventory, "_current_chrome_models") as read_chrome:
            with self.assertRaises(browser_inventory.InventoryError):
                browser_inventory.collect_logged_in_site(
                    "demo.invalid", self.sites_path, self.inventory_path,
                    current_only=False, login_url="https://demo.invalid/sign-in",
                    reference_directory=self.reference_directory, allow_login=True,
                )

        run_login.assert_called_once()
        read_chrome.assert_not_called()
        self.assertEqual(json.loads(self.inventory_path.read_text(encoding="utf-8")), previous)

    def test_login_gate_uses_verified_reference_login_then_reads_same_incognito_catalog(self):
        previous = {"demo.invalid": {"site": {"public_listing": {
            "source": "https://demo.invalid/models", "fetched_at": "2026-12-03T12:00:00+08:00",
            "complete": True, "models": ["old-model"],
        }}}}
        self.inventory_path.write_text(json.dumps(previous), encoding="utf-8")
        login = {"ok": True, "verified": True, "origin": "https://demo.invalid",
                 "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12, "window_handle": 1742}

        def public_capture(*args, evidence=None, **kwargs):
            evidence.update(login_gate=True, complete=False, source_kind="public")
            return []

        def read_catalog(page_url, host, *, incognito_only, expected_site_user_fingerprint, expected_window_handle,
                         evidence):
            self.assertEqual((page_url, host, incognito_only),
                             ("https://demo.invalid/models", "demo.invalid", True))
            self.assertEqual(expected_site_user_fingerprint, "b" * 12)
            self.assertEqual(expected_window_handle, login["window_handle"])
            evidence.update(complete=True, page_count=2, catalog_url=page_url,
                            site_user_fingerprint=expected_site_user_fingerprint,
                             window_handle=expected_window_handle,
                            endpoint_rows=[{"name": "gpt-live", "endpoint_types": ["openai"], "available": True}])
            return ["gpt-live"]

        representative = {"account": "fixture-account", "account_fingerprint": "a" * 12,
                          "origin": "https://demo.invalid", "login_url": "https://demo.invalid/sign-in"}

        with patch.object(browser_inventory, "capture_site", side_effect=public_capture), \
                patch.object(checkin_bridge, "reference_account_for_host", return_value=representative), \
                patch.object(checkin_bridge, "login_only_for_host", return_value=login) as login_only, \
                patch.object(browser_inventory, "_current_chrome_models", side_effect=read_catalog):
            evidence = {}
            result = browser_inventory.collect_logged_in_site(
                "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                reference_directory=self.reference_directory, login_url="https://demo.invalid/sign-in",
                allow_login=True, evidence=evidence,
            )

        self.assertEqual(result, ["gpt-live"])
        login_only.assert_called_once_with("demo.invalid", self.reference_directory, account="fixture-account",
                                           log=unittest.mock.ANY, catalog_only=True)
        self.assertEqual(evidence["window_handle"], login["window_handle"])
        stored = json.loads(self.inventory_path.read_text(encoding="utf-8"))
        listing = stored["demo.invalid"]["site"]["authenticated_listing"]
        self.assertEqual(listing["models"], ["gpt-live"])
        self.assertEqual(listing["page_count"], 2)
        self.assertEqual(listing["account_fingerprint"], "a" * 12)

    def test_saved_password_login_uses_native_autofill_and_requires_account_identity(self):
        manifest = {"Order": ["demo"], "Sites": {"demo": {
            "BaseUrl": "https://demo.invalid/", "LoginUrl": "/login",
            "LoginMethod": "saved_password", "AccountsFileName": "demo-accounts.json",
        }}}
        (self.reference_directory / "sites.json").write_text(json.dumps(manifest), encoding="utf-8")
        (self.reference_directory / "config.json").write_text(json.dumps({"excludedAccounts": []}), encoding="utf-8")
        (self.reference_directory / "demo-accounts.json").write_text(json.dumps(["person@example.invalid"]), encoding="utf-8")
        self.sites_path.write_text(json.dumps({"demo.invalid": {
            "page": "https://demo.invalid/models", "login_url": "https://demo.invalid/login",
            "login_method": "saved_password",
        }}), encoding="utf-8")

        def public_capture(*args, evidence=None, **kwargs):
            evidence.update(login_gate=True, complete=False, source_kind="public")
            return []

        account = {"account": "person@example.invalid", "account_fingerprint": "a" * 12,
                   "site_id": "demo", "origin": "https://demo.invalid",
                   "login_url": "https://demo.invalid/login", "login_method": "saved_password"}

        def read_password_catalog(page_url, host, *, native_login_url, login_method, site_account, evidence, **kwargs):
            self.assertEqual((page_url, host, native_login_url, login_method, site_account),
                             ("https://demo.invalid/models", "demo.invalid", "https://demo.invalid/login",
                              "saved_password", account["account"]))
            evidence.update(complete=True, page_count=1, catalog_url=page_url, account_identity_verified=True,
                            endpoint_rows=[{"name": "gpt-password-fixture", "endpoint_types": ["openai"], "available": True}])
            return ["gpt-password-fixture"]

        with patch.object(browser_inventory, "capture_site", side_effect=public_capture), \
                patch.object(checkin_bridge, "reference_account_for_host", return_value=account) as select_account, \
                patch.object(checkin_bridge, "login_only_for_host", side_effect=AssertionError("saved-password handler must not check in")), \
                patch.object(browser_inventory, "_current_chrome_models", side_effect=read_password_catalog):
            evidence = {}
            models = browser_inventory.collect_logged_in_site(
                "demo.invalid", self.sites_path, self.inventory_path, current_only=False,
                allow_login=True, reference_directory=self.reference_directory, evidence=evidence,
            )

        select_account.assert_called_once()
        self.assertEqual(models, ["gpt-password-fixture"])
        stored = json.loads(self.inventory_path.read_text(encoding="utf-8"))
        listing = stored["demo.invalid"]["site"]["authenticated_listing"]
        self.assertEqual(listing["account_fingerprint"], "a" * 12)
        self.assertEqual(listing["site_user_fingerprint"], "a" * 12)
        self.assertTrue(listing["login_verified"])

    def test_login_gate_without_reference_project_fails_without_manual_browser_prompt(self):
        def capture(*args, evidence=None, **kwargs):
            if evidence is None:
                raise AssertionError("collector must supply public/login-gate evidence")
            evidence.update(login_gate=True)
            return []

        with patch.object(browser_inventory, "capture_site", side_effect=capture), \
                patch.object(checkin_bridge, "run_site") as run_login:
            with self.assertRaises(browser_inventory.InventoryError):
                browser_inventory.collect_logged_in_site(
                    "demo.invalid", self.sites_path, self.inventory_path,
                    current_only=False, login_url="https://demo.invalid/sign-in",
                )

        run_login.assert_not_called()


if __name__ == "__main__":
    unittest.main()
