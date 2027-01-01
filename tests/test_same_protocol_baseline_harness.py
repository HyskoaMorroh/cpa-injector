"""Test the strict harness itself with synthetic loopback fixtures, never CPA.

Passing these tests proves fixture/detector behavior, not runtime equivalence.
Actual CPA evidence is written separately by baseline.py --native --binary.
"""
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
# --- 依赖守卫：缺失即明确跳过，不当作失败也不当作通过 ---
_REQUIRED_AUDIT_FILES = ('audit/same-protocol-baselines/baseline.py',)
_MISSING_AUDIT_FILES = [n for n in _REQUIRED_AUDIT_FILES if not (ROOT / n).is_file()]
if _MISSING_AUDIT_FILES:
    raise unittest.SkipTest('audit 依赖脚本缺失（该证据目录已清理），本模块无法加载：' + ', '.join(_MISSING_AUDIT_FILES))
SPEC = importlib.util.spec_from_file_location("same_protocol_harness_under_test", ROOT / "audit" / "same-protocol-baselines" / "baseline.py")
harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(harness)


class SameProtocolHarnessTests(unittest.TestCase):
    def test_default_mode_preserves_the_original_thirteen_cases_and_flags(self):
        matrix = harness.case_matrix()
        self.assertEqual(len(matrix), 13)
        self.assertEqual([case["name"] for provider, case in matrix if provider == "openai"], [case["name"] for case in harness.openai_cases()])
        self.assertEqual([case["name"] for provider, case in matrix if provider == "gemini"], [case["name"] for case in harness.gemini_cases()])
        configuration = harness.configuration(12345, 12346, Path("synthetic-auth"))
        self.assertNotIn("codex-api-key", configuration)
        self.assertNotIn("claude-api-key", configuration)
        self.assertNotIn("native-openai-chat", configuration["openai-compatibility"][0])
        self.assertNotIn("native-gemini", configuration["gemini-api-key"][0])
        self.assertFalse(any(case.get("strict_request") for _, case in matrix))
        self.assertTrue(configuration["disable-cooling"])

    def test_native_inventory_retains_original_cases_and_covers_each_protocol(self):
        original = {(provider, case["name"]) for provider, case in harness.case_matrix()}
        matrix = harness.case_matrix(True)
        names = {(provider, case["name"]) for provider, case in matrix}
        self.assertTrue(original.issubset(names))
        self.assertEqual(len(names), len(matrix))
        self.assertEqual({provider for provider, _ in matrix}, set(harness.PROVIDER_FLAGS))
        for provider in harness.PROVIDER_FLAGS:
            cases = [case for name, case in matrix if name == provider]
            self.assertTrue(any(case.get("conversation") for case in cases))
            self.assertTrue(any("recovery_response" in case for case in cases))
            self.assertTrue(any(case.get("cancel") for case in cases))
            self.assertTrue(any(case.get("response_length_extra") for case in cases))
            self.assertTrue(any(case.get("request_headers", {}).get("Content-Encoding") == "gzip" for case in cases))
        gemini = [case for provider, case in matrix if provider == "gemini"]
        self.assertTrue(any(case.get("action") == "countTokens" for case in gemini))
        array = next(case for case in gemini if case.get("array_stream"))
        self.assertNotIn("alt=", harness.endpoint("gemini", array))
        self.assertTrue(any(case.get("endpoint") == "/v1/completions" for provider, case in matrix if provider == "openai"))

    def test_native_flags_are_provider_specific_and_explicit(self):
        configuration = harness.configuration(12345, 12346, Path("synthetic-auth"), native=True)
        for section, flag in (("openai-compatibility", "native-openai-chat"), ("gemini-api-key", "native-gemini"),
                              ("codex-api-key", "native-responses"), ("claude-api-key", "native-messages")):
            self.assertIs(configuration[section][0][flag], True)
            self.assertEqual(configuration[section][0]["native-header-defaults"]["User-Agent"], "must-not-replace-caller")
        self.assertFalse(configuration["codex-api-key"][0]["websockets"])
        self.assertEqual(configuration["auth-dir"], "synthetic-auth")
        self.assertFalse(configuration["disable-cooling"])
        self.assertEqual(harness.runtime_control_policy(True), {name: configuration[name] for name in harness.runtime_control_policy(True)})
        self.assertEqual(configuration["request-retry"], 0)
        self.assertEqual(configuration["max-retry-credentials"], 1)

    def test_cli_binary_alias_and_list_do_not_start_a_process(self):
        parsed = harness.make_parser().parse_args(["--binary", "synthetic.exe", "--output", "synthetic.json", "--native"])
        self.assertEqual(parsed.binary, Path("synthetic.exe"))
        self.assertTrue(parsed.native)
        self.assertEqual(harness.make_parser().parse_args(["--cpa-binary", "old.exe"]).binary, Path("old.exe"))
        with patch.object(harness.subprocess, "Popen", side_effect=AssertionError("inventory must not execute a binary")):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(harness.main(["--native", "--list-cases", "--provider", "gemini"]), 0)
            self.assertTrue(all(row["provider"] == "gemini" for row in json.loads(output.getvalue())))

    def test_evidence_files_are_never_overwritten(self):
        with tempfile.TemporaryDirectory(prefix="same_harness_output_test_") as temporary:
            output = Path(temporary) / "old-evidence.json"
            output.write_text("preserved-red-evidence", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "overwrite"):
                harness.run(Path(temporary) / "no-binary.exe", output, native=True)
            self.assertEqual(output.read_text(encoding="utf-8"), "preserved-red-evidence")

    def synthetic_pair(self, case=None):
        if case is None:
            case = harness.case_matrix(True, ["openai"], ["chat_constraints_history_tools_cache"])[0][1]
        scenario = harness.prepared_scenario("openai", case)
        expected = scenario["expected_request"]
        capture = {"path": expected["path"], "raw": expected["raw"], "body": case["body"],
                   "headers": {name.lower(): values for name, values in expected["headers"].items()},
                   "strict_accepted": True, "body_consumed": True, "cancel_observed": True, "cleanup_released": False}
        response = {"status": case.get("status", 200), "raw": case["response"], "read_error": None, "transport_error": None,
                    "headers": [("Content-Type", case.get("content_type", "application/json")), ("Content-Length", str(len(case["response"]))),
                                ("X-Parity-Response", "one"), ("X-Parity-Response", "two")]}
        return case, response, capture

    def test_detector_rejects_dropped_query_header_status_or_raw_bytes(self):
        case, direct, captured = self.synthetic_pair()
        self.assertTrue(harness.compare("openai", case, direct, copy.deepcopy(direct), [captured, copy.deepcopy(captured)])["pass"])
        for mutation in ("query", "header", "status", "body", "response-multi", "missing-capture"):
            with self.subTest(mutation=mutation):
                via, record = copy.deepcopy(direct), copy.deepcopy(captured)
                captures = [captured, record]
                if mutation == "query": record["path"] = record["path"].split("?", 1)[0]
                elif mutation == "header": record["headers"].pop("x-parity-business")
                elif mutation == "status": via["status"] = 201
                elif mutation == "body": record["raw"] += b" "
                elif mutation == "response-multi": via["headers"] = [(name, value) for name, value in via["headers"] if name != "X-Parity-Response"]
                else: captures = [captured]
                self.assertFalse(harness.compare("openai", case, direct, via, captures)["pass"])

    def test_gzip_comparison_does_not_accept_content_decoding(self):
        case = harness.case_matrix(True, ["openai"], ["openai_gzip_wire_roundtrip"])[0][1]
        case, direct, captured = self.synthetic_pair(case)
        via = copy.deepcopy(direct)
        via["raw"] = b"an alleged decoded equivalent is still different wire bytes"
        row = harness.compare("openai", case, direct, via, [captured, copy.deepcopy(captured)])
        self.assertFalse(row["checks"]["response_bytes_equal"])
        self.assertFalse(row["pass"])

    def test_actual_gzip_direct_fixture_is_valid_and_not_confused_with_missing_cpa_capture(self):
        provider, case = harness.case_matrix(True, ["openai"], ["openai_gzip_wire_roundtrip"])[0]
        mock = harness.MockServer()
        worker = threading.Thread(target=mock.serve_forever, daemon=True)
        worker.start()
        try:
            direct, captures = harness.one_exchange(mock, mock.server_port, provider, case, harness.UPSTREAM_KEY, direct=True)
            self.assertEqual(direct["status"], 200)
            self.assertEqual(len(captures), 1)
            self.assertTrue(captures[0]["strict_accepted"])
            self.assertEqual(captures[0]["body"], case["body"])
            self.assertEqual(captures[0]["raw"], case["wire_body"])
            unavailable = {"status": 400, "headers": [], "raw": b"rejected before upstream"}
            row = harness.compare(provider, case, direct, unavailable, captures)
            self.assertTrue(row["checks"]["direct_strict_upstream_contract_accepted"])
            self.assertFalse(row["checks"]["cpa_strict_upstream_contract_accepted"])
            self.assertFalse(row["pass"])
            invalid = copy.deepcopy(case)
            invalid["wire_body"] = b"not actually gzip"
            response, invalid_captures = harness.one_exchange(mock, mock.server_port, provider, invalid, harness.UPSTREAM_KEY, direct=True)
            self.assertEqual(response["status"], 400)
            self.assertFalse(invalid_captures[0]["strict_accepted"])
        finally:
            mock.release_cancellations()
            mock.shutdown()
            mock.server_close()
            worker.join(timeout=5)

    def test_204_fixture_has_no_body_or_forbidden_content_length(self):
        provider, case = harness.case_matrix(True, ["gemini"], ["generate_empty_success_204"])[0]
        mock = harness.MockServer()
        worker = threading.Thread(target=mock.serve_forever, daemon=True)
        worker.start()
        try:
            direct, captures = harness.one_exchange(mock, mock.server_port, provider, case, harness.UPSTREAM_KEY, direct=True)
            self.assertEqual(direct["status"], 204)
            self.assertEqual(direct["raw"], b"")
            self.assertEqual(harness.header_values(direct, "Content-Length"), [])
            self.assertEqual(len(captures), 1)
            self.assertTrue(captures[0]["strict_accepted"])
        finally:
            mock.release_cancellations()
            mock.shutdown()
            mock.server_close()
            worker.join(timeout=5)

    def test_cleanup_release_cannot_be_counted_as_cancellation(self):
        case = harness.case_matrix(True, ["openai"], ["openai_stream_cancel_after_body_consumed"])[0][1]
        case, direct, captured = self.synthetic_pair(case)
        direct["raw"] = case["response"][:1]
        right = copy.deepcopy(captured)
        right.update(cancel_observed=False, cleanup_released=True)
        row = harness.compare("openai", case, direct, copy.deepcopy(direct), [captured, right])
        self.assertFalse(row["checks"]["cpa_cancel_observed_before_cleanup"])
        self.assertFalse(row["pass"])

    def test_second_tool_turn_uses_the_actual_response_signature_and_ids(self):
        for provider, case in harness.case_matrix(True):
            if not case.get("conversation"):
                continue
            with self.subTest(provider=provider):
                followup = harness.tool_followup(provider, case["body"], case["response"])
                raw = harness.encoded(followup)
                self.assertIn(b"opaque-", raw)
                self.assertGreater(len(raw), len(harness.encoded(case["body"])))
        with self.assertRaises((ValueError, KeyError)):
            harness.tool_followup("gemini", {"contents": []}, b'{"candidates":[{"content":{"parts":[]}}]}')

    def test_environment_drops_account_and_proxy_inputs(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "must-not-load", "CPA_CONFIG": "must-not-load", "HTTPS_PROXY": "http://external.invalid"}):
            environment = harness.isolated_environment("synthetic-private-home")
        self.assertNotIn("OPENAI_API_KEY", environment)
        self.assertNotIn("CPA_CONFIG", environment)
        self.assertEqual(environment["HTTPS_PROXY"], "http://127.0.0.1:1")
        self.assertEqual(environment["USERPROFILE"], "synthetic-private-home")

    def test_all_native_fixtures_self_compare_on_loopback_without_any_binary(self):
        mock = harness.MockServer()
        worker = threading.Thread(target=mock.serve_forever, daemon=True)
        worker.start()
        try:
            with patch.object(harness.subprocess, "Popen", side_effect=AssertionError("fixture self-check must never execute CPA")):
                for provider, case in harness.case_matrix(True):
                    with self.subTest(provider=provider, case=case["name"]):
                        row = harness.run_case(mock, mock.server_port, provider, case,
                                               via_key=harness.UPSTREAM_KEY, via_is_direct=True)
                        self.assertEqual(set(row["checks"]), set(harness.expected_check_names(provider, case)))
                        self.assertTrue(row["pass"], [name for name, passed in row["checks"].items() if not passed])
        finally:
            mock.release_cancellations()
            mock.shutdown()
            mock.server_close()
            worker.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
