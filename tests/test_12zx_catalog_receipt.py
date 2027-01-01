"""Contract checks for 12ZX identity, stop conditions and read-only catalog evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import browser_inventory
import checkin_bridge


MAIN = "https://www.12zx.net"
API = "https://api.12zx.net"
ACCOUNT = "fixture-account"
ACCOUNT_HASH = hashlib.sha256(ACCOUNT.encode()).hexdigest()[:12]
USER_HASH = hashlib.sha256(b"fixture-user").hexdigest()[:12]


class TwelveZXBridgeReceiptTests(unittest.TestCase):
    def run_receipts(self, overrides=None, *, exit_code=0, stop=None):
        with tempfile.TemporaryDirectory() as private:
            root = Path(private)
            receipt = dict(account=ACCOUNT, ok=True, verified=True, siteUser="fixture-user",
                           stage="login_only", url=f"{API}/console", windowHandle=1234,
                           browserPid=5678, identitySource="12zx_sso", mainVerified=True,
                           apiVerified=True)
            receipt.update(overrides or {})

            def component(command, **kwargs):
                self.assertIn("-Cpa12zxCatalog", command)
                self.assertIn("-PreserveExistingBrowser", command)
                self.assertNotIn("-CleanupLeftovers", command)
                logs = root / "logs"
                logs.mkdir()
                rows = [dict(event="run_start", data=dict(site="12zx", accounts=[ACCOUNT])),
                        dict(event="login_only_done", data=receipt)]
                if stop:
                    rows.append(dict(event="login_only_account_result", ts="2026-12-31T01:00:00Z",
                                     data=dict(account=ACCOUNT, ok=False, verified=False, stage=stop)))
                with (logs / "run-fixture.jsonl").open("a", encoding="utf-8") as stream:
                    for row in rows:
                        print(json.dumps(row), file=stream)
                return subprocess.CompletedProcess(command, exit_code)

            with patch.object(checkin_bridge.shutil, "which", return_value="powershell"), \
                 patch.object(checkin_bridge, "_matches_login_release", return_value=True), \
                 patch.object(checkin_bridge, "_verified_12zx_catalog_component"), \
                 patch.object(checkin_bridge, "close_owned_catalog_window", return_value=True) as close, \
                 patch.object(checkin_bridge.subprocess, "run", side_effect=component):
                result = checkin_bridge._run_verified_login(
                    "www.12zx.net", root, root / "entry.ps1", {"id": "12zx", "base_url": MAIN},
                    ACCOUNT, "passkey", log=lambda _: None, timeout=30, keep_windows=True,
                    cleanup_leftovers=False, _newapi_passkey=False, _cpa_12zx=True)
            return result, close.call_count

    def test_current_dual_identity_and_owned_window_are_passed_to_reading(self):
        result, closes = self.run_receipts()
        self.assertEqual(closes, 0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["origin"], API)
        self.assertEqual(result["account_fingerprint"], ACCOUNT_HASH)
        self.assertEqual(result["site_user_fingerprint"], USER_HASH)
        self.assertEqual(result["identity_source"], "12zx_sso")
        self.assertEqual((result["window_handle"], result["browser_pid"]), (1234, 5678))

    def test_unverified_origin_identity_or_window_never_counts_as_success(self):
        for update, stage, want_close in [
            ({"mainVerified": None}, "login_identity_unverified", 1),
            ({"apiVerified": False}, "login_identity_unverified", 1),
            ({"identitySource": "something_else"}, "login_identity_unverified", 1),
            ({"url": MAIN + "/console"}, "login_origin_mismatch", 1),
            ({"windowHandle": None}, "login_identity_unverified", 0),
            ({"browserPid": True}, "login_identity_unverified", 0),
        ]:
            with self.subTest(update=update):
                result, closes = self.run_receipts(update)
                self.assertFalse(result["ok"])
                self.assertEqual(result["stage"], stage)
                self.assertEqual(closes, want_close)

    def test_nonzero_process_cannot_promote_stale_success(self):
        result, closes = self.run_receipts(exit_code=2)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "login_identity_unverified")
        self.assertEqual(closes, 1)

    def test_new_oauth_consent_and_challenge_override_success(self):
        for stop, stage in [("oauth_consent_required", "oauth_consent_required"),
                            ("turnstile", "human_verification_required")]:
            with self.subTest(stop=stop):
                result, closes = self.run_receipts(stop=stop)
                self.assertFalse(result["ok"])
                self.assertEqual(result["stage"], stage)
                self.assertEqual(closes, 1)


class TwelveZXCatalogEvidenceTests(unittest.TestCase):
    def test_read_keeps_pricing_names_without_assigning_protocols(self):
        session = dict(ok=True, verified=True, origin=API, identity_source="12zx_sso",
                       account_fingerprint=ACCOUNT_HASH, site_user_fingerprint=USER_HASH,
                       window_handle=1234, browser_pid=5678)
        evidence = {}
        with patch.object(checkin_bridge, "login_12zx_catalog", return_value=session), \
             patch.object(browser_inventory, "_collect_verified_and_close_window",
                          return_value=["gpt-fixture"]) as read:
            models = browser_inventory._read_12zx_sso_catalog(
                "api.12zx.net", API + "/pricing", API + "/login", Path("unused"),
                evidence, required_account=ACCOUNT_HASH)
        self.assertEqual(models, ["gpt-fixture"])
        read.assert_called_once()
        self.assertEqual(evidence["source_kind"], "website_session")
        self.assertTrue(evidence["login_verified"])
        self.assertEqual(evidence["endpoint_rows"],
                         [{"name": "gpt-fixture", "endpoint_types": [], "available": None}])

    def test_account_mismatch_never_reads_catalog(self):
        session = dict(ok=True, verified=True, origin=API, identity_source="12zx_sso",
                       account_fingerprint=ACCOUNT_HASH, site_user_fingerprint=USER_HASH,
                       window_handle=1234, browser_pid=5678)
        evidence = {}
        with patch.object(checkin_bridge, "login_12zx_catalog", return_value=session), \
             patch.object(browser_inventory, "_collect_verified_and_close_window") as read:
            with self.assertRaises(browser_inventory.InventoryError):
                browser_inventory._read_12zx_sso_catalog(
                    "api.12zx.net", API + "/pricing", API + "/login", Path("unused"),
                    evidence, required_account="0" * 12)
        read.assert_not_called()
        self.assertFalse(evidence["complete"])
        self.assertNotIn("login_verified", evidence)
