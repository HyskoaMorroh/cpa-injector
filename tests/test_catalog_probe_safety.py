import concurrent.futures
from contextlib import closing
import json
import sqlite3
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import cpa_account_injector as core
import probe
import site_inventory


class CatalogRequestSafetyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "probe.sqlite3"
        switch = patch.object(probe, "_catalog_probe_db", return_value=self.db)
        switch.start()
        self.addCleanup(switch.stop)
        clock = patch.object(probe.time, "time", return_value=100_000)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        deny = patch.multiple(core, PROBE_DENY_EXTRA=set(), PROBE_DENY_PROBLEM="")
        deny.start()
        self.addCleanup(deny.stop)

    host = "catalog.fixture.invalid"
    base = "https://" + host + "/private/v1"
    key = "not-a-real-key"

    def read(self, headers=()):
        return probe.probe_catalog_once(self.host, core.SECTION_CODEX, self.base, self.key,
                                        headers=headers, enabled=True)

    def test_get_once_with_no_endpoint_fallback_and_at_least_a_day(self):
        with patch.object(probe, "_request", return_value=(401, b"{}", {}, "unauthorized", 1)) as send:
            result = self.read((("Host", "wrong.fixture.invalid"), ("User-Agent", "foreign client")))
            self.assertEqual(result.http_status, 401)
            args = send.call_args.args
            self.assertEqual(args[0], self.base + "/models")
            self.assertNotIn("host", args[1])
            self.assertEqual(args[1]["user-agent"], "foreign client")
            self.assertIsNone(args[2])
            self.assertFalse(self.read().attempted)
            self.clock.return_value += 86399
            self.assertFalse(self.read().attempted)
            send.assert_called_once()
        with closing(sqlite3.connect(self.db)) as db:
            rows = db.execute("SELECT * FROM probe_guard").fetchall()
        self.assertNotIn(self.key, repr(rows))

    def test_quota_403_is_scoped_and_does_not_block_another_type(self):
        with patch.object(probe, "_request", return_value=(
                403, b'{"error":{"code":"insufficient_quota"}}', {}, "", 1)) as send:
            first = self.read()
            self.assertEqual(first.directory_403_reason, "quota")
            second = probe.probe_catalog_once(self.host, core.SECTION_CLAUDE, self.base,
                                             "another-fixture-key", enabled=True)
            self.assertTrue(second.attempted)
            self.assertEqual(send.call_count, 2)

    def test_explicit_account_restriction_stops_future_catalog_reads(self):
        cases = (
            (200, {"error": {"code": "account_on_hold"}}),
            (200, {"code": "account_suspended", "data": [{"id": "gpt-stale"}]}),
            (423, {"error": "account_deactivated"}),
        )
        for status, payload in cases:
            with self.subTest(status=status, payload=payload), tempfile.TemporaryDirectory() as temp:
                with patch.object(probe, "_catalog_probe_db", return_value=Path(temp) / "guard.sqlite3"), \
                        patch.object(probe, "_request", return_value=(
                            status, json.dumps(payload).encode(), {}, "", 1)) as send:
                    self.clock.return_value = 100_000
                    first = self.read()
                    self.assertEqual(first.blocked_status, status)
                    self.assertFalse(first.models_source)
                    self.clock.return_value += 2 * probe.CATALOG_MIN_INTERVAL
                    self.assertFalse(self.read().attempted)
                    send.assert_called_once()

    def test_lost_terminal_acknowledgement_retains_pending_beyond_cooldown(self):
        with patch.object(probe, "_request", return_value=(401, b"{}", {}, "", 1)) as send:
            with patch.object(probe, "_finish_catalog_probe", side_effect=sqlite3.OperationalError):
                self.assertEqual(self.read().http_status, 401)
            self.clock.return_value += 10 * probe.CATALOG_MIN_INTERVAL
            skipped = self.read()
            self.assertFalse(skipped.attempted)
            self.assertIn("未保存完成状态", skipped.skipped_reason)
            send.assert_called_once()

    def test_preclaim_without_completion_remains_closed_after_expiry(self):
        self.assertIsNone(probe._claim_catalog_probe(self.host))
        self.clock.return_value += 10 * probe.CATALOG_MIN_INTERVAL
        with patch.object(probe, "_request") as send:
            self.assertFalse(self.read().attempted)
            send.assert_not_called()

    def test_completed_nonterminal_attempt_allows_explicit_check_after_a_day(self):
        with patch.object(probe, "_request", return_value=(200, b'{"data":[]}', {}, "", 1)) as send:
            self.assertTrue(self.read().attempted)
            self.clock.return_value += probe.CATALOG_MIN_INTERVAL
            self.assertTrue(self.read().attempted)
            self.assertEqual(send.call_count, 2)

    def test_retry_after_is_not_artificially_capped_to_one_hour(self):
        with patch.object(probe, "_request", return_value=(429, b"", {"retry-after": "200000"}, "", 1)) as send:
            self.assertEqual(self.read().http_status, 429)
            self.clock.return_value += 100000
            self.assertFalse(self.read().attempted)
            send.assert_called_once()

    def test_catalog_503_respects_service_retry_after(self):
        with patch.object(probe, "_request", return_value=(503, b"", {"retry-after": "200000"}, "", 1)) as send:
            self.assertEqual(self.read().http_status, 503)
            self.clock.return_value += 199_999
            self.assertFalse(self.read().attempted)
            send.assert_called_once()

    def test_only_one_concurrent_claim(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            claims = list(pool.map(probe._claim_catalog_probe, [self.host] * 6))
        self.assertEqual(claims.count(None), 1)

    def test_mismatched_explicit_auth_and_broken_guard_are_fail_closed(self):
        with patch.object(probe, "_request") as send:
            self.assertFalse(self.read((("authorization", "Bearer other-key"),)).attempted)
            with patch.object(probe, "_catalog_probe_db", side_effect=PermissionError):
                self.assertFalse(self.read().attempted)
            send.assert_not_called()

    def test_only_expected_complete_directory_response_can_be_saved(self):
        replies = [
            {"error": {"code": "quota_exceeded"}, "data": []},
            {"data": [{"id": "gpt-fixture"}], "has_more": True},
            {"success": False, "data": []},
            {"data": [{"id": "gpt-fixture"}, {"unrecognized": "missing-id"}]},
            {"models": [{"name": "gpt-fixture"}], "nextPageToken": "more"},
            {"data": [{"id": "gpt-fixture"}], "meta": {"pagination": {"has_more": True}}},
            {"data": [{"id": "gpt-fixture"}], "metadata": {"nextPageToken": "more"}},
            {"data": [{"id": "gpt-fixture"}], "page_info": {"page": 2, "total_pages": 2}},
            {"data": [{"id": "gpt-fixture"}], "meta": {"total_count": 20}},
        ]
        for body in replies:
            with self.subTest(body=body), \
                    patch.object(probe, "_claim_catalog_probe", return_value=None), \
                    patch.object(probe, "_finish_catalog_probe"), \
                    patch.object(probe, "_request", return_value=(200,json.dumps(body).encode(),{},"",1)):
                self.assertFalse(self.read().models_source)

    def test_one_page_directory_with_consistent_nested_counts_is_complete(self):
        body = {"data": [{"id": "gpt-fixture"}],
                "meta": {"pagination": {"page": 1, "total_pages": 1, "total_count": 1}}}
        with patch.object(probe, "_claim_catalog_probe", return_value=None), \
                patch.object(probe, "_finish_catalog_probe"), \
                patch.object(probe, "_request", return_value=(200,json.dumps(body).encode(),{},"",1)):
            result = self.read()
        self.assertEqual(result.models, ["gpt-fixture"])
        self.assertTrue(result.models_source)

    def test_fallback_directory_status_reflects_the_successful_response(self):
        replies = [(404, b"{}", {}, "not found", 1),
                   (200, b'{"data":[{"id":"gpt-fixture"}]}', {}, "", 2)]
        with patch.object(probe, "_request", side_effect=replies):
            result = probe.probe_catalog_once(self.host, core.SECTION_GEMINI,
                "https://" + self.host + "/v1beta", self.key, enabled=True)
        self.assertEqual(result.http_status, 200)
        self.assertEqual(result.models, ["gpt-fixture"])
        self.assertTrue(result.models_source.endswith("/v1/models"))

    def test_fallback_requires_same_business_and_completeness_checks(self):
        for extra in ({"success": False}, {"success": "false"}, {"code": "account_suspended"},
                      {"error": {"type": "account_disabled"}}, {"has_more": True},
                      {"pagination": {"next": "more"}}, {"metadata": {"total": 3}}):
            payload = dict(extra, data=[{"id": "stale"}])
            with self.subTest(extra=extra), patch.object(probe, "_claim_catalog_probe", return_value=None), \
                    patch.object(probe, "_finish_catalog_probe"), patch.object(probe, "_request", side_effect=[
                        (404, b"{}", {}, "", 1), (200, json.dumps(payload).encode(), {}, "", 2)]):
                result = probe.probe_catalog_once(self.host, core.SECTION_GEMINI,
                    "https://" + self.host + "/v1beta", self.key, enabled=True)
                self.assertFalse(result.models_source)
                self.assertFalse(result.models)
                self.assertFalse(result.reachable)

    def test_fallback_restriction_and_quota_keep_their_actual_status_and_hold(self):
        for code, body in [(200, b'{"code":"account_locked","data":[]}'), (429, b'{}'),
                           (403, b'{"error":{"code":"account_restricted"}}')]:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as temp, \
                    patch.object(probe, "_catalog_probe_db", return_value=Path(temp) / "guard.sqlite3"), \
                    patch.object(probe, "_request", side_effect=[(404, b"{}", {}, "", 2),
                                 (code, body, {}, "", 4)]) as send:
                result = probe.probe_catalog_once(self.host, core.SECTION_GEMINI,
                    "https://" + self.host + "/v1beta", self.key, enabled=True)
                self.assertEqual(result.http_status, code)
                self.assertEqual(result.latency_ms, 4)
                self.assertFalse(result.models_source)
                self.assertEqual(result.blocked_status, code)
                self.clock.return_value += 2 * probe.CATALOG_MIN_INTERVAL
                self.assertFalse(self.read().attempted)
                self.assertEqual(send.call_count, 2)

    def test_challenge_on_primary_stops_before_fallback(self):
        with patch.object(probe, "_request", return_value=(403, b"", {"cf-mitigated": "challenge"}, "", 1)) as send:
            result = probe.probe_catalog_once(self.host, core.SECTION_GEMINI,
                "https://" + self.host + "/v1beta", self.key, enabled=True)
        self.assertEqual(result.blocked_status, 403)
        self.assertFalse(result.models_source)
        send.assert_called_once()

    def test_standalone_command_scopes_active_credential_and_touches_neither_yaml(self):
        config = self.root / "input.yaml"
        output = self.root / "output.yaml"
        receipts = self.root / "evidence.json"
        sites = self.root / "sites.yaml"
        config.write_text(
            f"codex-api-key:\n  - base-url: {self.base}\n    api-key: {self.key}\n"
            f"  - base-url: {self.base}\n    api-key: disabled-fixture\n    weight: 0\n"
            f"  - base-url: {self.base}\n    api-key: second-active-fixture\n",
            encoding="utf-8",
        )
        sites.write_text("version: 1\nsites: []\n", encoding="utf-8")
        output.write_text("prior official config", encoding="utf-8")
        receipts.write_text(json.dumps({"old.fixture.invalid":{"site":{"note":"preserve"}}}), encoding="utf-8")
        original = config.read_bytes(), output.read_bytes()
        flags = ["--probe-catalog-only", "--probe-site", self.host, "--config", str(config),
                 "--accounts", str(self.root / "accounts.txt"), "--out", str(output),
                 "--site-inventory", str(receipts), "--sites", str(sites)]
        (self.root / "accounts.txt").write_text(
            f"{self.base},disabled-fixture,codex\n", encoding="utf-8"
        )
        affirmative = site_inventory.credential_model_binding(self.base, self.key, core.SECTION_CODEX)
        denied = site_inventory.credential_model_binding(self.base, "disabled-fixture", core.SECTION_CODEX)
        with patch.object(probe, "_request", return_value=(
                200,b'{"data":[{"id":"gpt-fixture"}]}',{},"",1)) as send:
            self.assertEqual(core.main(flags), 1)
            self.assertEqual(core.main(flags + ["--probe-binding", denied]), 1)
            self.assertEqual(core.main(flags + ["--probe-binding", affirmative, "--probe-identity"]), 2)
            send.assert_not_called()
            self.assertEqual(core.main(flags + ["--probe-binding", affirmative]), 0)
            send.assert_called_once()
        self.assertEqual((config.read_bytes(), output.read_bytes()), original)
        rows = json.loads(receipts.read_bytes())
        saved = rows[self.host]["site"]["credential_model_lists"][affirmative]
        self.assertEqual(saved["models"], ["gpt-fixture"])
        self.assertTrue(saved["complete"])
        self.assertEqual(rows["old.fixture.invalid"]["site"]["note"], "preserve")
        self.assertNotIn(self.key, receipts.read_text(encoding="utf-8"))
