"""Probe safety regression tests. All transports are mocked; no upstream is used."""
from __future__ import annotations

import importlib.util
import io
import json
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


probe = load("probe_safety_test", "probe.py")
core = load("core_probe_safety_test", "cpa_account_injector.py")


class ProbeSafetyTests(unittest.TestCase):
    def setUp(self):
        probe.set_deny_hosts([])
        probe._HOST_LAST_FINISHED.clear()
        probe._HOST_COOLDOWN_UNTIL.clear()
        deny_network = patch.object(probe.socket, "create_connection", side_effect=AssertionError("Network forbidden in tests"))
        deny_network.start()
        self.addCleanup(deny_network.stop)

    def test_permanent_deny_includes_url_variants_and_subdomains(self):
        for host in probe.PROBE_DENY:
            for value in (host, host.upper(), host + ".", "sub." + host,
                          "https://user:pass@" + host + ":443/path?q=1",
                          "https://" + host.replace(".", "%2e") + "/"):
                with self.subTest(value=value):
                    self.assertFalse(probe.probe_allowed(value)[0])
        self.assertTrue(probe.probe_allowed("notjianzhile.vip")[0])

    def test_origin_mismatch_and_denied_destination_never_request(self):
        for origin in ("https://jianzhile.vip", "https://other.example"):
            with patch.object(probe, "_request") as request:
                result = probe.probe_site("safe.example", "codex-api-key", origin,
                                          "synthetic-key", enabled=True)
                self.assertFalse(result.attempted)
                request.assert_not_called()

    def test_disabled_site_never_uses_transport(self):
        with patch.object(probe, "_request") as request:
            result = probe.probe_site("safe.example", "codex-api-key",
                                      "https://safe.example", "synthetic-key")
            self.assertFalse(result.attempted)
            request.assert_not_called()

    def test_low_level_entry_points_require_explicit_enable(self):
        with patch.object(probe, "_opener") as opener, \
                patch.object(probe.socket, "create_connection") as connection:
            probe._request("https://safe.example/v1/models", {})
            probe.probe_models("https://safe.example", "synthetic-key")
            probe.probe_client_identity("https://safe.example", "synthetic-key",
                                         "claude-synthetic", ())
            probe.tls_fingerprint_hint("safe.example")
            probe._handshake("safe.example", 443, False)
            opener.assert_not_called()
            connection.assert_not_called()

    def test_redirects_are_disabled_before_second_destination(self):
        opener = probe._opener()
        handlers = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertEqual(len(handlers), 1)
        req = urllib.request.Request("https://safe.example/v1/models",
                                     headers={"Authorization": "Bearer synthetic-key"})
        for destination in ("https://jianzhile.vip/", "https://other.example/", "/models"):
            self.assertIsNone(handlers[0].redirect_request(req, None, 302, "Found", {}, destination))

    def test_default_does_not_attempt_tls_fingerprint(self):
        with patch.object(probe, "probe_models", return_value=([], None, "", "synthetic failure")), \
                patch.object(probe, "tls_fingerprint_hint") as tls:
            probe.probe_site("safe.example", "codex-api-key", "https://safe.example",
                             "synthetic-key", enabled=True)
            tls.assert_not_called()

    def test_models_endpoint_keeps_prefix_without_duplicate_version(self):
        with patch.object(probe, "_request", return_value=(200, b'{"data":[{"id":"gpt-synthetic"}]}', {}, "", 1)) as request:
            models, _, source, _ = probe.probe_models("https://safe.example:8443/gateway/v1",
                                                    "synthetic-key", enabled=True)
        self.assertEqual(models, ["gpt-synthetic"])
        self.assertEqual(source, "https://safe.example:8443/gateway/v1/models")
        self.assertEqual(request.call_count, 1)

    def test_429_does_not_trigger_fallback_request(self):
        with patch.object(probe, "_request", return_value=(429, b"", {"retry-after": "120"}, "HTTP 429", 1)) as request:
            probe.probe_models("https://safe.example", "synthetic-key", enabled=True)
        self.assertEqual(request.call_count, 1)

    def test_batch_reads_each_protocol_and_cools_each_protocol_independently(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / 'guard.sqlite3'
            targets = [{'host': 'rotation.example', 'origin': 'https://rotation.example',
                        'api_key': 'test-credential', 'enabled': True, 'catalog_only': True,
                        'section': section} for section in ('codex-api-key', 'gemini-api-key')]
            returned_models = json.dumps({'data':[{'id':'gpt-test'}]}).encode()
            with patch.object(probe, '_catalog_probe_db', return_value=database), \
                    patch.object(probe, '_request', return_value=(200, returned_models, {}, None, 0)) as request, \
                    patch.object(probe.time, 'sleep'), patch.object(probe.time, 'time', return_value=1760000000) as clock:
                first = probe.probe_many(targets, concurrency=2)
                self.assertEqual([result.section for result in first if result.attempted],
                                 ['codex-api-key', 'gemini-api-key'])
                throttled = probe.probe_many(targets, concurrency=2)
                self.assertFalse(any(result.attempted for result in throttled))
                clock.return_value += probe.CATALOG_MIN_INTERVAL + 1
                second = probe.probe_many(targets, concurrency=2)
                self.assertEqual([result.section for result in second if result.attempted],
                                 ['codex-api-key', 'gemini-api-key'])
                self.assertEqual([result.section for result in second], [target['section'] for target in targets])
                self.assertEqual(request.call_count, 4)

    def test_transient_catalog_failure_retries_after_short_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / 'guard.sqlite3'
            target = {'host': 'api666.zzzcoding.org', 'origin': 'https://api666.zzzcoding.org/v1',
                      'api_key': 'synthetic-key', 'enabled': True, 'catalog_only': True,
                      'section': 'codex-api-key'}
            returned_models = json.dumps({'data': [{'id': 'gpt-recovered'}]}).encode()
            with patch.object(probe, '_catalog_probe_db', return_value=database), \
                    patch.object(probe, '_request', side_effect=[
                        (None, b'', {}, 'connect failed', 0),
                        (200, returned_models, {}, '', 0),
                    ]) as request, \
                    patch.object(probe.time, 'sleep'), \
                    patch.object(probe.time, 'time', return_value=1760000000) as clock:
                failed = probe.probe_many([target], concurrency=1)
                self.assertTrue(failed[0].attempted)
                self.assertIsNone(failed[0].http_status)
                throttled = probe.probe_many([target], concurrency=1)
                self.assertFalse(throttled[0].attempted)
                clock.return_value += probe.CATALOG_TRANSIENT_RETRY_INTERVAL + 1
                recovered = probe.probe_many([target], concurrency=1)

        self.assertTrue(recovered[0].attempted)
        self.assertEqual(recovered[0].models, ['gpt-recovered'])
        self.assertEqual(request.call_count, 2)

    def test_503_without_retry_after_does_not_skip_another_protocol(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / 'guard.sqlite3'
            targets = [{'host': 'service.example', 'origin': 'https://service.example',
                        'api_key': 'synthetic-key', 'enabled': True, 'catalog_only': True,
                        'section': section} for section in ('codex-api-key', 'gemini-api-key')]
            returned_models = json.dumps({'data': [{'id': 'gpt-available'}]}).encode()
            with patch.object(probe, '_catalog_probe_db', return_value=database), \
                    patch.object(probe, '_request', side_effect=[
                        (503, b'', {}, 'HTTP 503', 0),
                        (200, returned_models, {}, '', 0),
                    ]) as request, \
                    patch.object(probe.time, 'sleep'), \
                    patch.object(probe.time, 'time', return_value=1760000000):
                results = probe.probe_many(targets, concurrency=1)

        self.assertEqual([result.http_status for result in results], [503, 200])
        self.assertEqual([result.attempted for result in results], [True, True])
        self.assertEqual(request.call_count, 2)

    def test_legacy_host_cooldown_migrates_to_per_protocol_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / 'legacy.sqlite3'
            now = 1760000000
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute(
                    'CREATE TABLE probe_guard (host TEXT PRIMARY KEY, available_after REAL NOT NULL, '
                    'operator_hold INTEGER NOT NULL)'
                )
                connection.execute(
                    'CREATE TABLE probe_catalog_attempts (host TEXT NOT NULL, section TEXT NOT NULL, '
                    'attempted_at REAL NOT NULL, PRIMARY KEY (host, section))'
                )
                connection.execute(
                    'INSERT INTO probe_guard VALUES (?, ?, 0)',
                    ('legacy.example', now + probe.CATALOG_MIN_INTERVAL),
                )
                connection.execute(
                    'INSERT INTO probe_catalog_attempts VALUES (?, ?, ?)',
                    ('legacy.example', 'codex-api-key', now),
                )
            targets = [{'host': 'legacy.example', 'origin': 'https://legacy.example',
                        'api_key': 'synthetic-key', 'enabled': True, 'catalog_only': True,
                        'section': section} for section in ('codex-api-key', 'gemini-api-key')]
            returned_models = json.dumps({'data': [{'id': 'gpt-migrated'}]}).encode()
            with patch.object(probe, '_catalog_probe_db', return_value=database), \
                    patch.object(probe, '_request', return_value=(200, returned_models, {}, '', 0)) as request, \
                    patch.object(probe.time, 'sleep'), \
                    patch.object(probe.time, 'time', return_value=now):
                results = probe.probe_many(targets, concurrency=1)

            with closing(sqlite3.connect(database)) as connection, connection:
                site_cooldown = connection.execute(
                    'SELECT available_after, operator_hold FROM probe_guard WHERE host = ?',
                    ('legacy.example',),
                ).fetchone()
                columns = {row[1] for row in connection.execute(
                    'PRAGMA table_info(probe_catalog_attempts)'
                )}

        self.assertEqual([result.attempted for result in results], [False, True])
        self.assertLessEqual(site_cooldown[0], now)
        self.assertEqual(site_cooldown[1], 0)
        self.assertIn('available_after', columns)
        self.assertEqual(request.call_count, 1)

    def test_retry_after_cooldown_blocks_other_requests_to_same_host(self):
        with patch.object(probe, "_request_once", return_value=(429, b"", {"retry-after": "120"}, "HTTP 429", 1)) as once:
            first = probe._request("https://safe.example/v1/models", {}, enabled=True)
            second = probe._request("https://safe.example/v1/messages", {}, b"{}", enabled=True)
        self.assertEqual(first[0], 429)
        self.assertEqual(second[0], 429)
        self.assertEqual(once.call_count, 1)

    def test_all_transport_entries_block_permanent_deny_when_enabled(self):
        with patch.object(probe, "_opener") as opener, patch.object(probe.socket, "create_connection") as connection:
            for host in probe.PROBE_DENY:
                probe._request("https://sub." + host + "/v1/models", {}, enabled=True)
                probe.probe_models("https://" + host + ".", "synthetic-key", enabled=True)
                probe.probe_client_identity("https://" + host, "synthetic-key", "claude-synthetic", (), enabled=True)
                probe.tls_fingerprint_hint(host, enabled=True)
                probe._handshake(host, 443, False, enabled=True)
            opener.assert_not_called()
            connection.assert_not_called()

    def test_identity_429_does_not_send_second_generation_request(self):
        with patch.object(probe, "_request", return_value=(429, b"", {}, "HTTP 429", 1)) as request:
            need, _, _ = probe.probe_client_identity("https://safe.example", "synthetic-key",
                                                    "claude-synthetic", (), enabled=True)
        self.assertIsNone(need)
        self.assertEqual(request.call_count, 1)

    def test_string_enable_is_not_consent(self):
        with patch.object(probe, "_opener") as opener, patch.object(probe, "probe_models") as models:
            result = probe.probe_site("safe.example", "codex-api-key", "https://safe.example",
                                      "synthetic-key", enabled="false")
            probe._request("https://safe.example/v1/models", {}, enabled="true")
        self.assertFalse(result.attempted)
        opener.assert_not_called()
        models.assert_not_called()

    def test_denied_proxy_and_malformed_destination_do_not_open(self):
        with patch.object(probe, "_opener") as opener:
            for url in ("file:///tmp/no", "https://user:password@safe.example/", "https://safe.example:999999/"):
                probe._request(url, {}, enabled=True)
            probe._request("https://safe.example/", {}, proxy_url="http://motomoto.lol:8080", enabled=True)
        opener.assert_not_called()

    def test_path_fallback_respects_interval(self):
        replies = [(404, b"", {}, "HTTP 404", 1), (200, b'{"data":[{"id":"gpt-synthetic"}]}', {}, "", 1)]
        with patch.object(probe, "_request", side_effect=replies), patch.object(probe.time, "sleep") as sleep:
            probe.probe_models("https://safe.example", "synthetic-key", enabled=True)
        sleep.assert_called_with(probe.PACE_INTERVAL)

    def test_response_errors_redact_active_credentials(self):
        token = "synthetic-secret-marker"
        error = urllib.error.HTTPError("https://safe.example/v1/models", 401, "Denied", {},
                                       io.BytesIO(('{"error":{"message":"bad ' + token + '"}}').encode()))
        opener = SimpleNamespace(open=lambda *args, **kwargs: (_ for _ in ()).throw(error))
        with patch.object(probe, "_opener", return_value=opener):
            result = probe._request("https://safe.example/v1/models",
                                    {"Authorization": "Bearer " + token}, enabled=True)
        self.assertNotIn(token, result[3])
        self.assertIn("REDACTED", result[3])

    def test_duplicate_host_targets_are_serialized(self):
        lock, active, maximum = threading.Lock(), 0, 0
        def fake_site(**kwargs):
            nonlocal active, maximum
            with lock:
                active += 1
                maximum = max(maximum, active)
            time.sleep(.02)
            with lock:
                active -= 1
            return probe.ProbeResult(kwargs["host"], kwargs["section"])
        target = {"host": "safe.example", "section": "codex-api-key", "enabled": True}
        with patch.object(probe, "probe_site", side_effect=fake_site), patch.object(probe, "PACE_INTERVAL", 0):
            probe.probe_many([target, dict(target, section="claude-api-key")], concurrency=4)
        self.assertEqual(maximum, 1)


class CoreProbeSafetyTests(unittest.TestCase):
    def args(self, **changes):
        values = dict(offline=False, dry_run=False, probe=False, probe_all=False,
                      probe_site=None, probe_identity=False, probe_concurrency=None)
        values.update(changes)
        return SimpleNamespace(**values)

    def test_offline_and_preview_override_all_probe_switches(self):
        for flag in ("offline", "dry_run"):
            with self.subTest(flag=flag), patch.object(core, "PROBE_ALL", True), \
                    patch.object(core, "_load_probe_module") as load_probe:
                self.assertEqual(core._run_probes(self.args(probe=True, probe_all=True,
                                                           **{flag: True}), [], []), (None, None))
                load_probe.assert_not_called()

    def test_saved_global_toggle_does_not_authorize_network(self):
        with patch.object(core, "PROBE_ALL", True), patch.object(core, "_load_probe_module") as load_probe:
            self.assertEqual(core._run_probes(self.args(), [], []), (None, None))
            load_probe.assert_not_called()

    def test_single_site_flag_does_not_expand_to_saved_site_flags(self):
        accounts = [core.Account(1, "https://one.example/v1", "synthetic-key", ("codex",)),
                    core.Account(2, "https://two.example/v1", "synthetic-key-2", ("codex",))]
        with patch.object(core, "PROBE_ENABLED_HOSTS", {"two.example"}), \
                patch.object(core, "PROBE_ALL", False), patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many", return_value=[]) as many:
            core._run_probes(self.args(probe_site=["one.example"]), accounts, [])
        self.assertEqual([t["host"] for t in many.call_args.args[0]], ["one.example"])

    def test_openai_only_route_preserves_url_proxy_and_headers(self):
        lines = ["openai-compatibility:", "  - name: synthetic", "    base-url: https://safe.example:8443/gateway/v1",
                 "    proxy-url: http://127.0.0.1:8080", "    headers:", "      X-Test: synthetic",
                 "    api-key-entries:", "      - api-key: synthetic-key", "    models:", "      - name: gpt-synthetic"]
        with patch.object(core, "PROBE_ALL", False), patch.object(core, "PROBE_ENABLED_HOSTS", set()), \
                patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many", return_value=[]) as many:
            core._run_probes(self.args(probe_site=["safe.example"]), [], lines)
        target = many.call_args.args[0][0]
        self.assertEqual(target["origin"], "https://safe.example:8443/gateway/v1")
        self.assertEqual(target["proxy_url"], "http://127.0.0.1:8080")
        self.assertIn(("x-test", "synthetic"), target["headers"])
        self.assertEqual(target["api_key"], "synthetic-key")

    def test_batch_probe_includes_a_disabled_flat_credential(self):
        lines = [
            "codex-api-key:",
            "  - api-key: synthetic-key",
            "    base-url: https://safe.example/v1",
            "    weight: 0",
            "    excluded-models: ['*']",
        ]
        with patch.object(core, "PROBE_ALL", False), \
                patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many", return_value=[]) as many:
            core._run_probes(self.args(probe_all=True), [], lines)
        self.assertTrue(many.called, "disabled upstream credential was not included in the probe batch")
        targets = many.call_args.args[0]
        self.assertEqual([(target["host"], target["api_key"])
                          for target in targets], [("safe.example", "synthetic-key")])

    def test_human_verification_pauses_the_site_before_directory_probe(self):
        host = "runanytime.hxi.me"
        lines = [
            "codex-api-key:",
            "  - api-key: synthetic-key",
            f"    base-url: https://{host}/v1",
        ]
        paused = {host: {"status": "failed", "human_verification_paused": True}}
        with patch.object(core, "PROBE_ALL", False), \
                patch.object(core, "BROWSER_INVENTORY_STATUS", paused), \
                patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many") as many:
            core._run_probes(self.args(probe_all=True), [], lines)
        many.assert_not_called()

    def test_api666_probe_only_site_stays_in_explicit_probe_routes(self):
        host = "api666.zzzcoding.org"
        inventory = core._site_inventory_module()
        self.assertTrue(inventory.declared_probe_only(host))
        lines = [
            "codex-api-key:",
            "  - api-key: synthetic-api666-key",
            f"    base-url: https://{host}/v1",
        ]

        for args in (self.args(probe_all=True), self.args(probe_site=[host])):
            with self.subTest(probe_all=args.probe_all), \
                    patch.object(core, "PROBE_DENY_PROBLEM", ""), \
                    patch.object(core, "PROBE_DENY_EXTRA", set()), \
                    patch.object(core, "PROBE_ENABLED_HOSTS", set()), \
                    patch.object(core, "_load_probe_module", return_value=probe), \
                    patch.object(probe, "probe_many", return_value=[]) as many:
                core._run_probes(args, [], lines)

            targets = many.call_args.args[0]
            self.assertEqual(len(targets), 1)
            self.assertEqual(targets[0]["host"], host)
            self.assertEqual(targets[0]["origin"], f"https://{host}/v1")
            self.assertTrue(targets[0]["catalog_only"])

    def test_batch_probe_never_includes_disabled_permanent_deny_credentials(self):
        denied = next(iter(probe.PROBE_DENY))
        lines = [
            "codex-api-key:",
            f"  - api-key: synthetic-key",
            f"    base-url: https://{denied}/v1",
            "    weight: 0",
            "    excluded-models: ['*']",
        ]
        with patch.object(core, "PROBE_ALL", False), \
                patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many", return_value=[]) as many:
            core._run_probes(self.args(probe_all=True), [], lines)
        many.assert_not_called()

    def test_batch_probe_selection_does_not_clear_the_persistent_cooldown(self):
        lines = [
            "codex-api-key:",
            "  - api-key: synthetic-key",
            "    base-url: https://safe.example/v1",
        ]
        for refresh_site_inventory in (False, True):
            with self.subTest(refresh_site_inventory=refresh_site_inventory), \
                    patch.object(core, "PROBE_ALL", False), \
                    patch.object(core, "_load_probe_module", return_value=probe), \
                    patch.object(probe, "probe_many", return_value=[]) as many:
                args = self.args(probe_all=True)
                args.refresh_site_inventory = refresh_site_inventory
                core._run_probes(args, [], lines)
                self.assertTrue(many.called)
                self.assertFalse(many.call_args.args[0][0]["force"])

    def test_explicit_probe_all_refreshes_routine_catalogue_interval_but_keeps_operator_hold(self):
        lines = [
            "codex-api-key:",
            "  - api-key: synthetic-key",
            "    base-url: https://safe.example/v1",
        ]
        with patch.object(core, "PROBE_ALL", False), \
                patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many", return_value=[]) as many:
            core._run_probes(self.args(probe_all=True), [], lines)
            self.assertTrue(many.call_args.args[0][0].get("skip_interval"))
        # Default/bare probe does not silently bypass a saved routine cooldown.
        with patch.object(core, "PROBE_ALL", False), \
                patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many", return_value=[]) as many:
            core._run_probes(self.args(probe_site=["safe.example"]), [], lines)
            self.assertFalse(many.call_args.args[0][0].get("skip_interval"))

    def test_probe_all_never_bypasses_operator_hold_or_pending_reservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / 'guard.sqlite3'
            target = {'host': 'held.example', 'origin': 'https://held.example',
                      'api_key': 'synthetic-key', 'enabled': True, 'catalog_only': True,
                      'section': 'codex-api-key', 'skip_interval': True}
            with patch.object(probe, '_catalog_probe_db', return_value=database), \
                    patch.object(probe, '_request') as request, \
                    patch.object(probe.time, 'time', return_value=1760000000):
                with closing(sqlite3.connect(database)) as connection, connection:
                    connection.execute('CREATE TABLE probe_guard (host TEXT PRIMARY KEY, available_after REAL NOT NULL, operator_hold INTEGER NOT NULL)')
                    connection.execute('CREATE TABLE probe_catalog_attempts (host TEXT NOT NULL, section TEXT NOT NULL, attempted_at REAL NOT NULL, available_after REAL NOT NULL DEFAULT 0, PRIMARY KEY (host, section))')
                    connection.execute('INSERT INTO probe_guard VALUES (?, ?, ?)', ('held.example', 0, 1))
                held = probe.probe_many([target], concurrency=1)[0]
                self.assertFalse(held.attempted)
                request.assert_not_called()

    def test_batch_probe_prefers_an_enabled_credential_within_the_site_budget(self):
        lines = [
            "codex-api-key:",
            "  - api-key: enabled-key",
            "    base-url: https://same.example/v1",
            "  - api-key: disabled-key",
            "    base-url: https://same.example/v1",
            "    weight: 0",
            "    excluded-models: ['*']",
        ]
        with patch.object(core, "PROBE_ALL", False), \
                patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many", return_value=[]) as many:
            core._run_probes(self.args(probe_all=True), [], lines)
        targets = many.call_args.args[0]
        self.assertEqual([target["api_key"] for target in targets], ["enabled-key"])

    def test_retired_identity_check_dispatches_no_route(self):
        lines = ["codex-api-key:", "  - api-key: synthetic-codex", "    base-url: https://safe.example/codex/v1",
                 "claude-api-key:", "  - api-key: synthetic-claude", "    base-url: https://safe.example/claude",
                 "    models:", "      - name: claude-synthetic"]
        with patch.object(core, "PROBE_ALL", False), patch.object(core, "PROBE_ENABLED_HOSTS", set()), \
                patch.object(core, "_load_probe_module", return_value=probe), \
                patch.object(probe, "probe_many", return_value=[]) as many:
            core._run_probes(self.args(probe_all=True, probe_identity=True), [], lines)
        many.assert_not_called()


if __name__ == "__main__":
    unittest.main()
