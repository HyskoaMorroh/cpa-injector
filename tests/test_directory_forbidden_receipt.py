import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import probe
import site_inventory
import cpa_account_injector as core


class ForbiddenDirectoryTests(unittest.TestCase):
    def test_generation_probe_persists_one_loopback_directory_response(self):
        calls = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append(self.path)
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'{"error":{"code":"insufficient_quota"}}')

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as temp:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/v1"
                path = Path(temp) / "inventory.json"
                args = SimpleNamespace(probe_site=["127.0.0.1"], site_inventory=str(path))
                lines = ["codex-api-key:", "  - api-key: loopback-credential", f"    base-url: {url}", "    proxy-url: direct"]
                with patch.object(core, "PROBE_DENY_PROBLEM", ""), patch.object(core, "PROBE_DENY_EXTRA", set()), \
                        patch.object(probe, "_catalog_probe_db", return_value=Path(temp) / "catalog-probe.sqlite3"), \
                        patch.object(probe, "_HOST_COOLDOWN_UNTIL", {}):
                    core._run_probes(args, [], lines)
                base = core.normalize_base_url(url, "codex-api-key")
                binding = site_inventory.credential_model_binding(base, "loopback-credential", "codex-api-key")
                row = json.loads(path.read_bytes())[core.host_of(base)]["site"]["credential_failures"][binding]
                self.assertEqual(calls, ["/v1/models"])
                self.assertEqual((row["http_status"], row["reason"], row["operator_confirmed"]), (403, "quota", False))
            finally:
                server.shutdown()
                worker.join()

    def test_classification_reports_only_explicit_api_reasons(self):
        cases = [
            ({"error": {"code": "insufficient_quota", "message": "credits exhausted"}}, "quota"),
            ({"error": {"type": "permission_denied"}}, "permission"),
            ({"message": "余额不足"}, "quota"),
            ({"message": "insufficient quota or permission denied"}, "unknown"),
            ({"error": "access denied"}, "unknown"),
            ({"message": "访问时间受限"}, "unknown"),
        ]
        for payload, reason in cases:
            with self.subTest(reason=reason, payload=payload):
                evidence = []
                with patch.object(probe, "_request", return_value=(403, json.dumps(payload).encode(), {}, "HTTP 403", 0)):
                    _, code, _, _ = probe.probe_models("https://example.invalid", "test-credential",
                                                       enabled=True, forbidden_evidence=evidence)
                self.assertEqual((code, evidence), (403, [reason]))
        self.assertEqual(probe._directory_403_reason(b"<html>Permission denied</html>"), "unknown")

    def test_probe_route_marks_only_directory_failures(self):
        with patch.object(probe, "_request", return_value=(403, b'{"code":"insufficient_quota"}', {}, "HTTP 403", 0)):
            result = probe.probe_site("example.invalid", "codex-api-key", "https://example.invalid",
                                      "temporary-secret", enabled=True)
        self.assertEqual(result.as_dict()["directory_403_reason"], "quota")
        self.assertNotIn("temporary-secret", str(result.as_dict()))

    def test_persistence_retains_confirmation_and_other_inventory_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "receipts.json"
            host, section = "example.invalid", "codex-api-key"
            binding = site_inventory.credential_model_binding("https://example.invalid", "temporary-secret", section)
            path.write_text(json.dumps({host: {"site": {"note": "keep"}}}), encoding="utf-8")
            first = (host, binding, section, "2026-12-04T11:00:00+00:00", "quota")
            site_inventory.record_directory_failures(path, [first])
            inventory = json.loads(path.read_bytes())
            row = inventory[host]["site"]["credential_failures"][binding]
            self.assertEqual(row["reason"], "quota")
            self.assertFalse(row["operator_confirmed"])
            row["operator_confirmed"] = True
            path.write_text(json.dumps(inventory), encoding="utf-8")
            second = (host, binding, section, "2026-12-04T12:00:00+00:00", "permission")
            site_inventory.record_directory_failures(path, [second, first])
            meta = json.loads(path.read_bytes())[host]["site"]
            self.assertEqual(meta["note"], "keep")
            row = meta["credential_failures"][binding]
            self.assertTrue(row["operator_confirmed"])
            self.assertEqual(row["reason"], "quota")
            self.assertEqual(row["last_observed"]["reason"], "permission")
            self.assertFalse(row["last_observed"]["operator_confirmed"])
            self.assertNotIn("temporary-secret", path.read_text(encoding="utf-8"))
