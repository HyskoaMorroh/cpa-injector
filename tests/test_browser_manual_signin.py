"""Synthetic checks for public inventory and operator-controlled sign-in."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import browser_inventory as browser
import cpa_account_injector as core


class ManualSignInTests(unittest.TestCase):
    def test_batch_refresh_preserves_curated_evidence_and_records_complete_empty_sections(self):
        host = "example.invalid"
        url = "https://example.invalid/pricing"
        curated = {"complete": True, "models": ["gpt-curated"], "refresh": {"url": url}}
        records = {"binding": {"models": ["gpt-private"]}}
        data = {host: {"codex-api-key": curated, "site": {"credential_model_lists": records}}}
        sections = ["codex-api-key", "gemini-api-key"]
        evidence = {"complete": True, "page_count": 1}
        browser.record_browser_listing(data, host, url, ["gpt-public", "gemini-first"], sections, **evidence)
        self.assertEqual(data[host]["gemini-api-key"]["models"], ["gemini-first"])
        browser.record_browser_listing(data, host, url, ["gpt-public", "gemini-next"], sections, **evidence)
        self.assertEqual(data[host]["gemini-api-key"]["models"], ["gemini-next"])
        browser.record_browser_listing(data, host, url, [], sections, **evidence)
        self.assertEqual(data[host]["gemini-api-key"]["models"], [])
        self.assertTrue(data[host]["gemini-api-key"]["complete"])
        browser.record_browser_listing(data, host, url, ["gpt-public"], sections, **evidence)
        self.assertEqual(data[host]["gemini-api-key"]["models"], [])
        self.assertEqual(data[host]["codex-api-key"], curated)
        self.assertEqual(data[host]["site"]["credential_model_lists"], records)
        self.assertEqual(data[host]["site"]["public_listing"]["models"], ["gpt-public"])

    def test_visible_session_can_be_viewed_without_publishing_candidates(self):
        with tempfile.TemporaryDirectory() as folder:
            sites, inventory = (Path(folder) / name for name in ("sites.json", "inventory.json"))
            host = "fixture.invalid"
            sites.write_text(json.dumps({host: {"page": f"https://{host}/models"}}), encoding="utf8")
            original = {"site": {"credential_model_lists": {"existing": "record"}},
                        "codex-api-key": {"complete": True, "models": ["gpt-existing"]}}
            inventory.write_text(json.dumps({host: original}), encoding="utf8")
            with patch.object(browser, "_current_chrome_models", return_value=["gpt-example","gpt-example","qwen-demo"]):
                self.assertEqual(browser.collect_logged_in_site(host, sites, inventory), ["gpt-example","qwen-demo"])
            stored = json.loads(inventory.read_bytes())[host]
            self.assertEqual(stored, original)
            before = inventory.read_bytes()
            with patch.object(browser, "_current_chrome_models", return_value=[]), patch.object(browser, "capture_site") as capture:
                self.assertEqual(browser.collect_logged_in_site(host, sites, inventory), [])
                capture.assert_not_called()
            self.assertEqual(inventory.read_bytes(), before)

    def test_explicit_model_list_keeps_custom_ids_without_reading_arbitrary_strings(self):
        payload = {"data":[{"id":"example/vendor-large","owner":"ignored"},{"id":"name with spaces"}]}
        self.assertEqual(list(browser._model_list_ids(payload)), ["example/vendor-large"])
        self.assertEqual(list(browser._model_list_ids({"session":{"id":"other-id"}})), [])
        self.assertEqual(browser._models_from_text("Models: o3, qwen-3, codex-mini"), ["o3","qwen-3","codex-mini"])

    def test_legacy_pin_is_optional_and_never_forwarded(self):
        with patch.dict("os.environ", {"CPA_BROWSER_PIN": "synthetic-unused"}):
            self.assertIsNone(core.build_parser().parse_args([]).browser_pin)
        parser = core.build_parser()
        self.assertEqual(parser.parse_args(["--browser-pin", "legacy-option"]).browser_pin, "legacy-option")
        with patch.object(browser.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = '{"ok":true,"complete":true,"page_count":1,"catalog_url":"https://fixture.invalid/models","models":["gpt-fixture"]}'
            result = browser._current_chrome_models("https://fixture.invalid/models", "fixture.invalid",
                                                    login=True, pin="legacy-option")
        self.assertEqual(result, ["gpt-fixture"])
        args = run.call_args.args[0]
        for omitted in ("legacy-option", "-Login", "-Pin"):
            self.assertNotIn(omitted, args)

    def test_saved_password_capture_binds_autofill_and_identity_to_selected_account(self):
        account = "saved-account@example.invalid"

        def run(command, **kwargs):
            kwargs["stdout"].write(b'{"ok":true,"complete":true,"page_count":2,'
                                   b'"catalog_url":"https://fixture.invalid/models",'
                                   b'"account_identity_verified":true,"models":["gpt-fixture"]}')
            return browser.subprocess.CompletedProcess(command, 0)

        evidence = {}
        with patch.object(browser, "_chrome", return_value="chrome.exe"), \
                patch.object(browser.subprocess, "run", side_effect=run) as invoke:
            models = browser._current_chrome_models(
                "https://fixture.invalid/models", "fixture.invalid", native_login_url="https://fixture.invalid/login",
                reference_directory="reference", login_method="saved_password", site_account=account,
                timeout_sec=120, evidence=evidence,
            )

        self.assertEqual(models, ["gpt-fixture"])
        command = invoke.call_args.args[0]
        self.assertIn("-UseSitePassword", command)
        self.assertEqual(command[command.index("-SiteAccount") + 1], account)
        self.assertTrue(evidence["account_identity_verified"])
        self.assertTrue(evidence["complete"])

    def test_login_and_model_page_scope(self):
        target = "https://fixture.invalid/models"
        login = "https://fixture.invalid/account/access"
        self.assertTrue(browser._is_inventory_page(target, target, login))
        for url in (login, "https://fixture.invalid/login", "https://other.invalid/models"):
            self.assertFalse(browser._is_inventory_page(url, target, login))

    def test_manual_wait_resumes_model_collection(self):
        host = "fixture.invalid"
        target = "https://fixture.invalid/models"
        login = "https://fixture.invalid/login"
        page = MagicMock()
        observer = {}
        urls = []
        target_visits = []
        secret_response = MagicMock()
        secret_response.url = "https://fixture.invalid/api/list"
        secret_response.headers = {"content-type": "application/json"}
        def go(url, **kwargs):
            urls.append(url)
            if url == target:
                target_visits.append(url)
                page.url = login if len(target_visits) == 1 else target
            else:
                page.url = url
                observer["response"](secret_response)
        page.goto.side_effect = go
        response = MagicMock()
        response.status = 200
        def navigate(url, **kwargs):
            go(url, **kwargs)
            return response
        page.goto.side_effect = navigate
        page.on.side_effect = lambda event, callback: observer.update({event: callback})
        page.locator.return_value.inner_text.return_value = "gemini-fixture"
        page.locator.return_value.count.return_value = 0
        page.get_by_text.return_value.first.is_visible.return_value = False
        driver = MagicMock()
        pw = driver.return_value.__enter__.return_value.chromium
        anon = pw.launch.return_value.new_context.return_value
        anon.new_page.return_value = page
        ctx = driver.return_value.__enter__.return_value.chromium.launch_persistent_context.return_value
        ctx.pages = [page]
        with patch("playwright.sync_api.sync_playwright", driver), patch.object(browser, "_chrome", return_value="chrome"), \
                patch.object(browser.sys, "stdin", None), contextlib.redirect_stdout(io.StringIO()):
            rows = browser.capture_site(host, page_url=target, login_url=login, login=True,
                                        auto_login=True, pin="unused", profile=Path("fixture-profile"),
                                        account_binding="a" * 64)
        self.assertEqual(rows, ["gemini-fixture"])
        self.assertEqual(urls, [target, target])
        pw.launch.assert_called_once()
        pw.launch_persistent_context.assert_called_once()
        secret_response.json.assert_not_called()
        ctx.close.assert_called_once()

    def test_public_page_and_empty_public_directory_do_not_start_login(self):
        for text, expected in (("gpt-published", ["gpt-published"]), ("No models published", [])):
            with self.subTest(text=text):
                driver = MagicMock()
                pw = driver.return_value.__enter__.return_value.chromium
                page = pw.launch.return_value.new_context.return_value.new_page.return_value
                page.url = "https://fixture.invalid/pricing"
                page.goto.return_value.status = 200
                page.locator.return_value.inner_text.return_value = text
                page.locator.return_value.count.return_value = 0
                page.get_by_text.return_value.first.is_visible.return_value = False
                with patch("playwright.sync_api.sync_playwright", driver), patch.object(browser, "_chrome", return_value="chrome"):
                    names = browser.capture_site("fixture.invalid", page_url=page.url,
                                                 login_url="https://fixture.invalid/login", login=True)
                self.assertEqual(names, expected)
                pw.launch_persistent_context.assert_not_called()

    def test_packaging_excludes_retired_signin_helper(self):
        root = Path(browser.__file__).resolve().parent
        self.assertNotIn("windows_passkey_login.ps1", (root / "build.ps1").read_text(encoding="utf-8-sig"))
        helper = (root / "windows_passkey_login.ps1").read_text(encoding="utf-8-sig")
        self.assertNotIn("Add-Type", helper)
        self.assertNotIn("Start-Process", helper)


if __name__ == "__main__":
    unittest.main()
