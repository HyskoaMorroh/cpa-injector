"""Offline account selection and CLI routing for a synthetic dual-login site."""
import hashlib
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import browser_inventory
import checkin_bridge


class SavedPasswordRoutingTests(unittest.TestCase):
    host = "dual.invalid"
    origin = "https://dual.invalid"
    page = origin + "/models"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.reference = self.folder / "reference"
        self.reference.mkdir()
        self.roster = self.reference / "saved-password-accounts-anyrouter.json"
        self.roster.write_text(json.dumps(["SAVED", "excluded", "only-in-password-roster"]))
        (self.reference / "accounts.json").write_text(json.dumps(["github", "saved", "excluded"]))
        (self.reference / "config.json").write_text(json.dumps({"excludedAccounts": ["EXCLUDED"]}))
        self.recipe = {"BaseUrl": self.origin, "LoginUrl": "/github", "LoginMethod": "passkey",
                       "AccountsFileName": "accounts.json",
                       "Pages": {"InteractiveLogin": "/sign-in", "InteractiveProfile": "/profile"}}
        (self.reference / "sites.json").write_text(json.dumps({"Sites": {"anyrouter": self.recipe}}))
        self.sites = self.folder / "browser_sites.json"
        self.sites.write_text(json.dumps({self.host: {"page": self.page, "login_method": "saved_password",
                                                     "site_catalog_paths": ["/models", "/api/pricing"]}}))
        self.inventory = self.folder / "inventory.json"
        self.original = b'{ "previous.invalid": {"site": {"public_listing": {"models":["older"]}}} }\n'
        self.inventory.write_bytes(self.original)
        self.declarations = self.folder / "sites.yaml"
        self.declarations.write_text("global: {}\n")

    def select(self, **options):
        return checkin_bridge.reference_account_for_host(self.host, self.reference, **options)

    def test_selection_uses_both_rosters_and_exclusions(self):
        with patch.object(checkin_bridge.secrets, "choice", side_effect=lambda names: names[0]) as pick:
            selected = self.select(login_method="saved_password")
        pick.assert_called_once_with(["saved"])
        self.assertEqual(selected["account"], "saved")
        self.assertEqual(selected["login_url"], self.origin + "/sign-in")
        self.assertEqual(selected["profile_url"], self.origin + "/profile")
        for name in ("excluded", "only-in-password-roster", "github"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.select(login_method="saved_password", account=name)
        self.assertEqual(self.select(login_method="passkey", account="github")["login_url"], self.origin + "/github")

    def test_missing_empty_disjoint_or_invalid_saved_roster_fails_closed(self):
        self.roster.unlink()
        for contents in (None, "[]", '["absent"]', '["excluded"]', "{}", '[""]', '["saved", 3]', "{"):
            with self.subTest(contents=contents), self.assertRaises(ValueError):
                if contents is not None:
                    self.roster.write_text(contents)
                self.select(login_method="saved_password")

    def test_auto_selects_login_method_for_the_same_reference_account(self):
        saved = self.select(login_method="auto", account="saved")
        github = self.select(login_method="auto", account="github")
        self.assertEqual((saved["login_method"], saved["login_url"], saved["account"]),
                         ("saved_password", self.origin + "/sign-in", "saved"))
        self.assertEqual((github["login_method"], github["login_url"], github["account"]),
                         ("passkey", self.origin + "/github", "github"))
        self.roster.unlink()
        self.assertEqual(self.select(login_method="auto", account="github")["login_method"], "passkey")
        self.roster.write_text("{}")
        with self.assertRaises(ValueError):
            self.select(login_method="auto", account="github")

    def test_default_login_uses_bundled_scripts_despite_saved_reference(self):
        (self.reference / "agentrouter-checkin.ps1").touch()
        with patch.dict(checkin_bridge.os.environ, {"CPA_CHECKIN_ROOT": "", "CPA_BRIDGE_ROOT": ""}), \
                patch.object(checkin_bridge, "saved_directory", return_value=self.reference):
            self.assertEqual(checkin_bridge.root(), checkin_bridge.catalog_root())
            self.assertEqual(checkin_bridge.root(self.reference), self.reference)

    def test_auto_login_gate_dispatches_one_selected_account_in_gui_and_cli(self):
        recipes = json.loads(self.sites.read_bytes())
        recipes[self.host]["login_method"] = "auto"
        self.sites.write_text(json.dumps(recipes))

        def complete_catalog(page_url, host, *, evidence, **options):
            evidence.update(complete=True, page_count=1, catalog_url=page_url)
            return ["gpt-fixture"]

        def saved_catalog(host, page_url, login_url, directory, evidence, *, account):
            self.assertEqual((host, login_url, directory, account),
                             (self.host, self.origin + "/sign-in", self.reference, "saved"))
            evidence.update(source_kind="website_session", login_verified=True,
                            account_fingerprint="a" * 12, site_user_fingerprint="b" * 12)
            return complete_catalog(page_url, host, evidence=evidence)

        for account in ("saved", "github"):
            for caller in ("gui", "cli"):
                login = {"ok": True, "verified": True, "origin": self.origin,
                         "account_fingerprint": hashlib.sha256(account.encode()).hexdigest()[:12],
                         "site_user_fingerprint": "d" * 12,
                         "window_handle": 1742, "browser_pid": 8164}
                with self.subTest(account=account, caller=caller), \
                        patch.object(checkin_bridge, "select_web_representative", return_value=account), \
                        patch.object(browser_inventory, "capture_site", side_effect=self.login_gate), \
                        patch.object(browser_inventory, "_read_saved_password_catalog", side_effect=saved_catalog) as saved, \
                        patch.object(checkin_bridge, "login_only_for_host", return_value=login) as github, \
                        patch.object(browser_inventory, "_current_chrome_models", side_effect=complete_catalog), \
                        patch.object(checkin_bridge, "close_owned_catalog_window", return_value=True) as close_window:
                    if caller == "cli":
                        self.assertEqual(self.cli(), 0)
                    else:
                        self.assertEqual(browser_inventory.collect_logged_in_site(
                            self.host, self.sites, self.inventory, current_only=False,
                            allow_login=True, reference_directory=self.reference), ["gpt-fixture"])
                    if account == "saved":
                        saved.assert_called_once()
                        github.assert_not_called()
                    else:
                        saved.assert_not_called()
                        github.assert_called_once()
                        self.assertEqual(github.call_args.kwargs["account"], "github")

    def test_other_saved_password_site_uses_its_configured_roster(self):
        self.roster.unlink()
        (self.reference / "sites.json").write_text(json.dumps({"Sites": {"other": self.recipe}}))
        selected = self.select(account="github", login_method="saved_password")
        self.assertEqual(selected["site_id"], "other")
        self.assertEqual(selected["account"], "github")
        self.assertNotIn("profile_url", selected)

    def test_binding_conflicts_and_explicit_github_alias(self):
        selected = self.select(login_method="saved_password")
        fingerprint = hashlib.sha256(b"342").hexdigest()[:12]
        state = self.reference / "state"
        state.mkdir()
        path = state / selected["profile_ledger"]
        for ledger, ok in (
            ({"saved": {"profileId": "342"}}, True),
            ({"saved": {"profileId": "331"}}, False),
            ({"github": {"profileId": "342", "user": "saved"}}, True),
            ({"github": {"profileId": "342", "user": "unrelated"}}, False),
            ({"excluded": {"profileId": "342", "user": "saved"}}, False),
            ({"github": {"profileId": "342", "user": "saved"}, "second": {"profileId": "342"}}, False),
        ):
            with self.subTest(ledger=ledger):
                original = json.dumps(ledger).encode()
                path.write_bytes(original)
                if ok:
                    checkin_bridge.verify_anyrouter_profile_binding(self.reference, selected, fingerprint)
                else:
                    with self.assertRaises(ValueError):
                        checkin_bridge.verify_anyrouter_profile_binding(self.reference, selected, fingerprint)
                self.assertEqual(path.read_bytes(), original)

    def test_only_configured_same_origin_profile_is_accepted(self):
        self.recipe["Pages"]["InteractiveProfile"] = "https://foreign.invalid/profile"
        (self.reference / "sites.json").write_text(json.dumps({"Sites": {"anyrouter": self.recipe}}))
        with self.assertRaisesRegex(ValueError, "个人资料页"):
            self.select(login_method="saved_password")

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell is required for the native profile parser")
    def test_anyrouter_saved_password_catalog_uses_verified_login_bridge(self):
        host = "anyrouter.top"
        origin = "https://anyrouter.top"
        selected = {"account": "saved", "account_fingerprint": hashlib.sha256(b"saved").hexdigest()[:12],
                    "origin": origin, "login_url": origin + "/sign-in", "login_method": "saved_password",
                    "site_id": "anyrouter", "profile_ledger": "ledger-anyrouter.json"}
        receipt = {"ok": True, "verified": True, "origin": origin,
                   "account_fingerprint": selected["account_fingerprint"],
                   "site_user_fingerprint": hashlib.sha256(b"site-user").hexdigest()[:12],
                   "window_handle": 123, "browser_pid": 456}
        evidence = {}
        with patch.object(checkin_bridge, "reference_account_for_host", return_value=selected) as choose, \
                patch.object(checkin_bridge, "anyrouter_account_for_profile", return_value=None), \
                patch.object(checkin_bridge, "login_only_for_host", return_value=receipt) as login, \
                patch.object(checkin_bridge, "verify_anyrouter_profile_binding") as verify, \
                patch.object(browser_inventory, "_collect_verified_window_catalog", return_value=["gpt-fixture"]) as collect:
            names = browser_inventory._read_saved_password_catalog(
                host, origin + "/pricing", origin + "/sign-in", self.reference, evidence, account="saved")

        self.assertEqual(names, ["gpt-fixture"])
        choose.assert_called_once_with(host, self.reference, account="saved", login_method="saved_password")
        login.assert_called_once_with(host, self.reference, account="saved", login_method_override="saved_password",
                                      log=unittest.mock.ANY, catalog_only=True)
        collect.assert_called_once()
        verify.assert_called_once_with(self.reference, selected, receipt["site_user_fingerprint"])
        self.assertEqual(collect.call_args.args, (origin + "/pricing", host, origin + "/sign-in", receipt, evidence))
        self.assertTrue(evidence["login_verified"])
        self.assertEqual(evidence["account_fingerprint"], selected["account_fingerprint"])
        self.assertEqual(evidence["site_user_fingerprint"], receipt["site_user_fingerprint"])

    def test_native_profile_parser_accepts_only_unique_labeled_positive_id(self):
        script = r"""
        $ErrorActionPreference = 'Stop'
        $tree = [Management.Automation.Language.Parser]::ParseFile($args[0], [ref]$null, [ref]$null)
        $func = $tree.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Get-AnyRouterProfileFingerprint'}, $true)
        . ([scriptblock]::Create($func.Extent.Text))
        $results = foreach ($labels in @(
            @('User ID: 342'), @('用户 ID', '342'), @('User ID: 342','用户ID：342'),
            @('User ID: 342', '用户 ID: 331'), @('model 342'), @('User ID: 0'), @('User ID: 00342')
        )) { Get-AnyRouterProfileFingerprint $labels }
        ConvertTo-Json -InputObject @($results) -Compress
        """
        source = Path(browser_inventory.__file__).with_name("chrome_current_inventory.ps1")
        runner = self.folder / "test-parser.ps1"
        runner.write_text(script, encoding="utf-8-sig")
        result = subprocess.run(["pwsh", "-NoProfile", "-File", str(runner), str(source)],
                                capture_output=True, text=True, check=True, timeout=12)
        digest = hashlib.sha256(b"342").hexdigest()[:12]
        self.assertEqual(json.loads(result.stdout), [digest, digest, digest, "", "", "", ""])

    def cli(self, *, login=True):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                patch("site_inventory.probe_only", return_value=False):
            return browser_inventory.main([
                "--site", self.host, *(["--login"] if login else []), "--write", "--checkin-directory", str(self.reference),
                "--sites", str(self.sites), "--inventory", str(self.inventory),
                "--site-declarations", str(self.declarations),
            ])

    def login_gate(self, *args, evidence, **options):
        self.assertFalse(options["login"])
        evidence.update(login_gate=True, complete=False)
        return []

    def test_cli_login_gate_uses_saved_password_and_writes_verified_receipt(self):
        account_fingerprint = hashlib.sha256(b"saved").hexdigest()[:12]
        site_user_fingerprint = hashlib.sha256(b"342").hexdigest()[:12]
        login_receipt = {"ok": True, "verified": True, "origin": self.origin,
                         "account_fingerprint": account_fingerprint,
                         "site_user_fingerprint": site_user_fingerprint,
                         "window_handle": 1742, "browser_pid": 8164}

        def catalog(page, host, login_url, receipt, evidence):
            self.assertEqual((page, host, login_url, receipt),
                             (self.page, self.host, self.origin + "/sign-in", login_receipt))
            evidence.update(complete=True, page_count=2, catalog_url=self.origin + "/api/pricing",
                            endpoint_rows=[{"name": "gpt-fixture"}])
            return ["gpt-fixture"]

        with patch.object(browser_inventory, "capture_site", side_effect=self.login_gate) as public, \
                patch.object(checkin_bridge, "login_only_for_host", return_value=login_receipt) as login, \
                patch.object(browser_inventory, "_collect_verified_window_catalog", side_effect=catalog) as collect, \
                patch.object(checkin_bridge, "verify_anyrouter_profile_binding") as verify, \
                patch.object(checkin_bridge, "close_owned_catalog_window", return_value=True) as close_window:
            self.assertEqual(self.cli(), 0)
            public.assert_called_once()
            login.assert_called_once_with(self.host, self.reference, account="saved",
                                          login_method_override="saved_password", log=unittest.mock.ANY,
                                          catalog_only=True)
            collect.assert_called_once()
            close_window.assert_called_once()

            verify.assert_called_once_with(self.reference, unittest.mock.ANY, site_user_fingerprint)
            stored = json.loads(self.inventory.read_bytes())
            recipes = json.loads(self.sites.read_bytes())
            recipes[self.host]["site_catalog_paths"].remove("/api/pricing")
            self.sites.write_text(json.dumps(recipes))
            self.assertEqual(self.cli(), 0)
            second = json.loads(self.inventory.read_bytes())[self.host]["site"]["authenticated_listing"]
            self.assertTrue(second["login_verified"])
            self.assertEqual(second["models"], ["gpt-fixture"])
            self.assertNotIn("generation_scope", second)
        self.assertEqual(stored["previous.invalid"], json.loads(self.original)["previous.invalid"])
        receipt = stored[self.host]["site"]["authenticated_listing"]
        self.assertTrue(receipt["login_verified"])
        self.assertEqual(receipt["account_fingerprint"], hashlib.sha256(b"saved").hexdigest()[:12])
        self.assertEqual(receipt["site_user_fingerprint"], hashlib.sha256(b"342").hexdigest()[:12])
        self.assertEqual(receipt["models"], ["gpt-fixture"])
        self.assertEqual(receipt["model_count"], 1)
        self.assertEqual(receipt["models_sha256"], hashlib.sha256(b'["gpt-fixture"]').hexdigest())
        self.assertEqual(receipt["page_count"], 2)
        self.assertEqual((receipt["source"], receipt["generation_scope"]), (self.origin + "/api/pricing", "site"))

    def test_cli_gate_failure_returns_error_and_retains_original_bytes(self):
        prior = {self.host: {"site": {"authenticated_listing": {
            "models": ["previously-verified"], "complete": True, "login_verified": True,
            "source": self.page, "source_kind": "website_session", "page_count": 1,
            "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12,
        }}}}
        original = (json.dumps(prior, indent=2) + "\n").encode("utf-8")
        self.inventory.write_bytes(original)
        for problem in ("missing_roster", "identity_unverified", "incomplete", "missing_id",
                        "wrong_account", "cross_origin", "bound_to_other"):
            with self.subTest(problem=problem):
                if problem == "missing_roster":
                    self.roster.unlink()
                else:
                    self.roster.write_text('["saved"]')
                if problem == "bound_to_other":
                    (self.reference / "state").mkdir()
                    (self.reference / "state" / "ledger-anyrouter.json").write_text('{"other":{"profileId":"342"}}')

                account_fingerprint = hashlib.sha256(b"saved").hexdigest()[:12]
                site_user_fingerprint = "" if problem == "missing_id" else hashlib.sha256(b"342").hexdigest()[:12]
                receipt = {"ok": problem != "identity_unverified", "verified": problem != "identity_unverified",
                           "origin": "https://elsewhere.invalid" if problem == "cross_origin" else self.origin,
                           "account_fingerprint": "f" * 12 if problem == "wrong_account" else account_fingerprint,
                           "site_user_fingerprint": site_user_fingerprint}

                def catalog(*args, evidence, **kwargs):
                    if problem == "incomplete":
                        evidence.update(complete=False)
                        raise browser_inventory.InventoryError("分页不完整")
                    evidence.update(complete=True, page_count=1, catalog_url=self.page,
                                    endpoint_rows=[{"name": "gpt-unverified"}])
                    return ["gpt-unverified"]

                with patch.object(browser_inventory, "capture_site", side_effect=self.login_gate), \
                        patch.object(checkin_bridge, "login_only_for_host", return_value=receipt) as login, \
                        patch.object(browser_inventory, "_collect_verified_window_catalog", side_effect=catalog) as collect:
                    self.assertNotEqual(self.cli(), 0)
                self.assertEqual(login.call_count, 0 if problem == "missing_roster" else 1)
                if problem == "missing_roster":
                    collect.assert_not_called()
                self.assertEqual(self.inventory.read_bytes(), original)

    def test_explicit_login_cannot_use_a_public_table_as_an_authenticated_receipt(self):
        for names in (["gpt-public"], []):
            def public(*args, evidence, **kwargs):
                evidence.update(source_kind="public", complete=True, page_count=1, catalog_url=self.page,
                                endpoint_rows=[{"name": name} for name in names])
                return names
            with self.subTest(names=names), patch.object(browser_inventory, "capture_site", side_effect=public), \
                    patch.object(browser_inventory, "_read_saved_password_catalog",
                                 side_effect=browser_inventory.InventoryError("login_unverified")) as saved:
                self.assertEqual(self.cli(), 1)
                saved.assert_called_once()
                self.assertNotIn("authenticated_listing", json.loads(self.inventory.read_bytes())[self.host]["site"])

    def test_complete_public_models_and_empty_table_skip_login(self):
        for names in (["gpt-public"], []):
            with self.subTest(names=names):
                def public(*args, evidence, **kwargs):
                    rows = [{"name": name, "endpoint_types": ["openai"], "available": True} for name in names]
                    evidence.update(complete=True, page_count=1, catalog_url=self.page, endpoint_rows=rows,
                                    login_gate=not names)
                    return names

                with patch.object(browser_inventory, "capture_site", side_effect=public), \
                        patch.object(browser_inventory, "_read_saved_password_catalog") as saved, \
                        patch.object(checkin_bridge, "login_only_for_host") as oauth:
                    self.assertEqual(self.cli(login=False), 0)
                saved.assert_not_called()
                oauth.assert_not_called()
                site = json.loads(self.inventory.read_bytes())[self.host]["site"]
                self.assertTrue(site["public_listing"]["complete"])
                self.assertEqual(site["public_listing"]["models"], names)
                self.assertNotIn("authenticated_listing", site)
