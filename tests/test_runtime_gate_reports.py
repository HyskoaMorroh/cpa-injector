"""Adversarial acceptance of public synthetic report fixtures; no runtime/network."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import runtime_gate_reports as gates

BINARY_SHA = "a" * 64


def missing_reviewed_sources():
    """基础清单登记、但当前目录里缺失的受审脚本（相对路径）。只读，不放宽任何校验。"""
    try:
        names = json.loads(gates.INVENTORY_PATH.read_text(encoding="utf-8-sig"))["source_sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return ["runtime_gate_inventory.json"]
    return sorted(name for name in names if not (gates.ROOT / name).is_file())


def requires_reviewed_sources(item):
    """受审脚本不齐时明确跳过。

    这些用例要读到 audit/ 下的真实脚本并核对其指纹才有意义；脚本被清理后既不能算通过，
    也不该报成代码缺陷，所以如实标成“跳过”并写明缺的是哪些文件。校验本身一行不动。
    """
    missing = missing_reviewed_sources()
    shown = ", ".join(missing[:3]) + (" 等 %d 个" % len(missing) if len(missing) > 3 else "")
    return unittest.skipIf(bool(missing), "受审运行时脚本缺失（audit 证据目录已清理），无法核对：" + shown)(item)


def synthetic_report(suite_id, digest=BINARY_SHA):
    spec = gates.get_suite_inventory(suite_id)
    report = {"pass": True, spec["binary_field"]: digest,
              "summary": copy.deepcopy(spec["expected_summary"]), "cases": []}
    for path, value in spec["required"].items():
        target = report
        parts = path.split(".")
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        target[parts[-1]] = copy.deepcopy(value)
    for case in spec["cases"]:
        if suite_id == "native-websockets":
            terminal = ("handshake_rejected" if case["ws_case"] == "handshake-403" else
                        "peer_eof" if case["ws_case"] == "upstream-eof" else "peer_close")
            exchange = {"upstream_connections": 1, "frontend_status":
                        403 if case["ws_case"] == "handshake-403" else 101,
                        "client_terminal": terminal, "upstream": [{"finished": True}]}
            report["cases"].append({"id": case["name"], "variant": case["variant"], "mode": case["mode"],
                "case": case["ws_case"], "strict_pass": True, "mock_handlers_finished_after_cleanup": True,
                "checks": dict.fromkeys(case["check_names"], True),
                "direct": copy.deepcopy(exchange), "cpa": copy.deepcopy(exchange)})
            continue
        row = {"name": case["name"], "pass": True}
        if spec["check_kind"] == "assertions":
            row.update(assertions=[{"path": name, "pass": True} for name in case["check_names"]], failure_count=0)
        else:
            row["checks"] = {name: True for name in case["check_names"]}
        if suite_id == "same-protocol":
            row.update(provider=case["provider"], request={"capture_count": 2 * case["turns"]})
            if case["turns"] == 2:
                row["turns"] = [{"turn": index, "pass": True,
                                 "checks": {name[len(f"turn_{index}."):]: True for name in case["check_names"] if name.startswith(f"turn_{index}.")}}
                                for index in (1, 2)]
        if suite_id == "native-policy":
            row.update(provider=case["provider"], kind=case["kind"], mode=case["mode"], comparison=case["comparison"],
                       upstream_attempts=1, upstream_paths=[case["upstream_path"]], downstream_status=200,
                       exception_type=None, failed_checks=[], request_sha256="c" * 64, captured_sha256="c" * 64)
        report["cases"].append(row)
    return report


class RuntimeGateReportTests(unittest.TestCase):
    def test_all_six_full_inventories_validate(self):
        summaries = [gates.validate_report(name, synthetic_report(name), BINARY_SHA) for name in gates.SUITE_IDS]
        self.assertEqual(sum(item["cases"] for item in summaries), 229)
        self.assertEqual(sum(item["assertions"] for item in summaries), 5886)

    def test_missing_one_check_cannot_be_hidden_by_adjusted_totals(self):
        for name in gates.SUITE_IDS:
            with self.subTest(suite=name):
                report = synthetic_report(name)
                row = report["cases"][0]
                if "assertions" in row:
                    row["assertions"].pop()
                else:
                    row["checks"].pop(next(iter(row["checks"])))
                if "assertions" in report["summary"]:
                    report["summary"]["assertions"] -= 1
                with self.assertRaises(gates.GateReportError):
                    gates.validate_report(name, report, BINARY_SHA)

    def test_duplicate_or_substituted_assertion_path_is_rejected(self):
        for name in ("codex-parity", "codex-sequence"):
            for duplicate in (False, True):
                report = synthetic_report(name)
                row = report["cases"][0]
                row["assertions"][1]["path"] = row["assertions"][0]["path"] if duplicate else "unreviewed-path"
                with self.assertRaises(gates.GateReportError):
                    gates.validate_report(name, report, BINARY_SHA)

    def test_missing_duplicate_substituted_case_and_wrong_hash_are_rejected(self):
        for name in gates.SUITE_IDS:
            mutations = (
                lambda report: report["cases"].pop(),
                lambda report: report["cases"].__setitem__(1, copy.deepcopy(report["cases"][0])),
                lambda report: report["cases"][0].__setitem__("name", "unreviewed-case"),
                lambda report: report.__setitem__(gates.get_suite_inventory(name)["binary_field"], "b" * 64),
            )
            for mutate in mutations:
                report = synthetic_report(name)
                mutate(report)
                with self.assertRaises(gates.GateReportError):
                    gates.validate_report(name, report, BINARY_SHA)

    def test_non_boolean_result_and_forged_counts_are_rejected(self):
        for name in gates.SUITE_IDS:
            for kind in ("root-pass", "case-pass", "check", "case-count", "passed-count"):
                report = synthetic_report(name)
                if kind == "root-pass":
                    report["pass"] = "true"
                elif kind == "case-pass":
                    report["cases"][0]["pass"] = 1
                elif kind == "check":
                    row = report["cases"][0]
                    if "assertions" in row:
                        row["assertions"][0]["pass"] = "true"
                    else:
                        row["checks"][next(iter(row["checks"]))] = 1
                else:
                    report["summary"]["cases" if kind == "case-count" else "passed"] = str(report["summary"]["cases"])
                with self.assertRaises(gates.GateReportError):
                    gates.validate_report(name, report, BINARY_SHA)

    def test_same_protocol_requires_real_turns_and_cooling_policy(self):
        for mutation in ("cooling", "turn", "nested-check", "capture-count", "provider"):
            report = synthetic_report("same-protocol")
            row = next(row for row in report["cases"] if "turns" in row)
            if mutation == "cooling":
                report["runtime_control_policy"]["disable-cooling"] = True
            elif mutation == "turn":
                row["turns"].pop()
            elif mutation == "nested-check":
                row["turns"][0]["checks"].pop(next(iter(row["turns"][0]["checks"])))
            elif mutation == "capture-count":
                row["request"]["capture_count"] = 2
            else:
                row["provider"] = {"untrusted": True}
            with self.assertRaises(gates.GateReportError):
                gates.validate_report("same-protocol", report, BINARY_SHA)

    @requires_reviewed_sources
    def test_native_policy_inventory_comes_from_independent_helpers(self):
        path = Path(__file__).resolve().parents[1] / "audit" / "native-policy-parity" / "baseline.py"
        specification = importlib.util.spec_from_file_location("_independent_policy_inventory", path)
        module = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(module)
        expected = module.public_inventory()
        spec = gates.get_suite_inventory("native-policy")
        self.assertEqual((expected["case_count"], expected["check_count"]), (46, 749))
        self.assertEqual(spec["cases"], expected["cases"])
        manifest = gates.suite_manifest()
        self.assertEqual((manifest["cases"], manifest["assertions"]), (229, 5886))
        self.assertEqual(manifest["suites"][-1]["id"], "native-policy")

    def test_native_policy_requires_exact_execution_attempt_cleanup_and_wire_evidence(self):
        mutations = {
            "provider": lambda report, row: row.__setitem__("provider", {"invalid": True}),
            "kind": lambda report, row: row.__setitem__("kind", "unreviewed"),
            "mode": lambda report, row: row.__setitem__("mode", "count"),
            "comparison": lambda report, row: row.__setitem__("comparison", "normalized"),
            "two-attempts": lambda report, row: row.__setitem__("upstream_attempts", 2),
            "bool-attempt": lambda report, row: row.__setitem__("upstream_attempts", True),
            "string-attempt": lambda report, row: row.__setitem__("upstream_attempts", "1"),
            "missing-proof": lambda report, row: row.pop("upstream_attempts"),
            "wrong-path": lambda report, row: row.__setitem__("upstream_paths", ["/v1/wrong"]),
            "failed-downstream": lambda report, row: row.__setitem__("downstream_status", 500),
            "exception": lambda report, row: row.__setitem__("exception_type", "OSError"),
            "failure-list": lambda report, row: row.__setitem__("failed_checks", ["one_upstream_attempt"]),
            "missing-temp-cleanup": lambda report, row: row["checks"].pop("private_temp_removed"),
            "runtime-alive": lambda report, row: row["checks"].__setitem__("runtime_stopped", False),
            "mock-alive": lambda report, row: row["checks"].__setitem__("mock_stopped", False),
            "bad-digest": lambda report, row: row.__setitem__("request_sha256", "invalid"),
            "raw-mismatch": lambda report, row: row.__setitem__("captured_sha256", "d" * 64),
            "binary-drift": lambda report, row: report.__setitem__("binary_unchanged", False),
            "not-single-key": lambda report, row: report.__setitem__("single_synthetic_credential_per_case", False),
            "cooling-disabled": lambda report, row: report["runtime_control_policy"].__setitem__("disable-cooling", True),
            "fake-check-count": lambda report, row: report["summary"].__setitem__("checks", "749"),
            "bool-failed-count": lambda report, row: report["summary"].__setitem__("failed_checks", False),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                report = synthetic_report("native-policy")
                mutate(report, report["cases"][0])
                with self.assertRaises(gates.GateReportError):
                    gates.validate_report("native-policy", report, BINARY_SHA)

    def test_native_policy_explicit_transformation_does_not_claim_raw_equality(self):
        report = synthetic_report("native-policy")
        row = next(row for row in report["cases"] if row["comparison"] == "independent_explicit_policy_invariants")
        row["captured_sha256"] = "d" * 64
        result = gates.validate_report("native-policy", report, BINARY_SHA)
        self.assertEqual((result["cases"], result["assertions"]), (46, 749))

    def test_duplicate_json_keys_nonfinite_and_modified_inventory_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            for raw in ('{"pass":true,"pass":true}', '{"value":NaN}', "not-json"):
                path.write_text(raw, encoding="utf-8")
                with self.assertRaises(gates.GateReportError):
                    gates._read_json(path)
            path.write_text('{"schema_version":1}', encoding="utf-8")
            with patch.object(gates, "INVENTORY_PATH", path):
                with self.assertRaises(gates.GateReportError):
                    gates.get_suite_inventory("codex-parity")

    def test_full_directory_requires_every_file_and_records_exact_hashes(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name in gates.SUITE_IDS:
                (directory / (name + ".json")).write_text(json.dumps(synthetic_report(name)), encoding="utf-8")
            with patch.object(gates, "_sources", return_value={}):
                result = gates.validate_suite_directory(directory, BINARY_SHA)
                self.assertEqual((result["cases"], result["assertions"]), (229, 5886))
                self.assertEqual(len(result["report_sha256"]), 6)
                (directory / "native-policy.json").unlink()
                with self.assertRaises(gates.GateReportError):
                    gates.validate_suite_directory(directory, BINARY_SHA)


if __name__ == "__main__":
    unittest.main()
