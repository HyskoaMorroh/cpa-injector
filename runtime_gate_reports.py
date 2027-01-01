"""Strict, read-only validation of the reviewed synthetic runtime gate suite.

This module never starts a runtime or network client. Public fixture identities
are pinned independently of any report's pass flags or claimed totals.
"""
from __future__ import annotations

import argparse
import builtins
import copy
import hashlib
import json
from pathlib import Path
import re
import types


ROOT = Path(__file__).resolve().parent
INVENTORY_PATH = ROOT / "runtime_gate_inventory.json"
INVENTORY_SHA256 = "841eec8bf51132a1f30641ea9cb43a7d25016b21f9e1656b110d1e58ab92ddf1"
SUITE_IDS = ("codex-parity", "codex-sequence", "claude-parity", "claude-sequence", "same-protocol", "native-policy")
ALL_SUITE_IDS = (*SUITE_IDS, "native-websockets")
HTTP_ROUTE_INVENTORY_PATH = ROOT / "runtime_gate_http_route_inventory.json"
HTTP_ROUTE_INVENTORY_SHA256 = "35d044b701759e1f9ac69760b88504a2db5471fff3edd7d9d55bc309438c8ab2"
MAX_REPORT_BYTES = 32 * 1024 * 1024


class GateReportError(ValueError):
    """A credential-safe runtime acceptance failure."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GateReportError("Runtime gate JSON contains duplicate keys")
        result[key] = value
    return result


def _bad_constant(_value):
    raise GateReportError("Runtime gate JSON contains a non-finite value")


def _read_json(path, *, limit=MAX_REPORT_BYTES):
    try:
        with Path(path).open("rb") as source:
            raw = source.read(limit + 1)
        if len(raw) > limit:
            raise GateReportError("Runtime gate JSON exceeds its size bound")
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs, parse_constant=_bad_constant)
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        if isinstance(error, GateReportError):
            raise
        raise GateReportError("Runtime gate JSON is missing or invalid") from None
    return data, hashlib.sha256(raw).hexdigest()


def _inventory():
    data, digest = _read_json(INVENTORY_PATH, limit=2 * 1024 * 1024)
    if digest != INVENTORY_SHA256 or not isinstance(data, dict) or data.get("schema_version") != 1:
        raise GateReportError("The reviewed runtime gate inventory is missing or changed")
    if tuple(suite["id"] for suite in data["suites"]) != ALL_SUITE_IDS:
        raise GateReportError("The reviewed runtime gate suite inventory is inconsistent")
    return data


def _sources(inventory):
    for relative, expected in inventory["source_sha256"].items():
        try:
            path = (ROOT / relative).resolve(strict=True)
            if not path.is_relative_to(ROOT.resolve()) or not path.is_file():
                raise ValueError
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except (OSError, ValueError):
            raise GateReportError("A reviewed runtime harness is missing or outside the project") from None
        if digest != expected:
            raise GateReportError("A reviewed runtime harness changed; review its full inventory before updating the pin")
    return copy.deepcopy(inventory["source_sha256"])


def _http_route_inventory():
    data, digest = _read_json(HTTP_ROUTE_INVENTORY_PATH, limit=2 * 1024 * 1024)
    if (digest != HTTP_ROUTE_INVENTORY_SHA256 or type(data) is not dict or
            data.get("schema_version") != 1 or data.get("base_inventory_sha256") != INVENTORY_SHA256 or
            data.get("capability") != "native-http-route" or
            [suite.get("id") for suite in data.get("suites", [])] != ["native-http-routes"]):
        raise GateReportError("The reviewed HTTP route extension inventory is missing or changed")
    return data


def _http_modules():
    inventory = _http_route_inventory()
    _sources(inventory)
    folder = ROOT / "audit/native-http-route"
    modules = []
    for name in ("report_validation", "component_evidence"):
        path = folder / (name + ".py")
        raw = path.read_bytes()
        expected = inventory["source_sha256"][path.relative_to(ROOT).as_posix()]
        if hashlib.sha256(raw).hexdigest() != expected:
            raise GateReportError("An HTTP route validator changed before loading")
        module = types.ModuleType("_cpa_http_" + name)
        module.__file__ = str(path)
        if modules:
            validator = modules[0]
            def reviewed_import(import_name, globals=None, locals=None, fromlist=(), level=0):
                if import_name == "report_validation" and level == 0:
                    return validator
                return builtins.__import__(import_name, globals, locals, fromlist, level)
            module.__dict__["__builtins__"] = dict(vars(builtins), __import__=reviewed_import)
        # Execute exactly the hashed bytes, without sys.modules or timestamp-
        # based bytecode cache admission. Bind the one local dependency directly.
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        modules.append(module)
    return modules


def _merge_sources(original, extra):
    result = dict(original)
    for path, digest in extra.items():
        if path in result and result[path] != digest:
            raise GateReportError("Runtime gate source inventories disagree")
        result[path] = digest
    return result


def get_suite_inventory(suite_id):
    """Return a public copy of fixed case and assertion names for tests/review."""
    inventory = _http_route_inventory() if suite_id == "native-http-routes" else _inventory()
    for suite in inventory["suites"]:
        if suite["id"] == suite_id:
            result = copy.deepcopy(suite)
            for case in result["cases"]:
                case["check_names"] = [inventory["check_names"][index] for index in case.pop("check_ids")]
            return result
    raise GateReportError("Unknown reviewed runtime gate suite")


def suite_manifest(*, native_websockets=False, native_http_route=False, build_receipt=None):
    """Return six legacy suites or the mandatory seven-suite WS runner plan."""
    inventory = _inventory()
    sources = _sources(inventory)
    suites = []
    for suite in inventory["suites"]:
        if suite["id"] == "native-websockets" and not native_websockets:
            continue
        suites.append({key: copy.deepcopy(suite[key]) for key in ("id", "report_filename", "runner", "arguments")})
        suites[-1].update(cases=len(suite["cases"]), assertions=sum(len(case["check_ids"]) for case in suite["cases"]))
    if native_http_route:
        extension = _http_route_inventory()
        sources = _merge_sources(sources, _sources(extension))
        suite = extension["suites"][0]
        suites.append({key: copy.deepcopy(suite[key]) for key in ("id", "report_filename", "runner", "arguments")})
        suites[-1].update(cases=len(suite["cases"]), assertions=sum(len(case["check_ids"]) for case in suite["cases"]))
        if build_receipt is not None:
            suites[-1]["arguments"] = [str(build_receipt) if item == "{build_receipt}" else item
                                       for item in suites[-1]["arguments"]]
    elif build_receipt is not None:
        raise GateReportError("A build receipt requires the HTTP route gate")
    result = {"schema_version": 1, "inventory_sha256": INVENTORY_SHA256,
            "source_sha256": sources, "suites": suites,
            "cases": sum(item["cases"] for item in suites),
            "assertions": sum(item["assertions"] for item in suites)}
    if native_http_route:
        result["capability_inventory_sha256"] = {"native-http-route": HTTP_ROUTE_INVENTORY_SHA256}
    return result


def _exact(actual, expected):
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return set(actual) == set(expected) and all(_exact(actual[key], child) for key, child in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(_exact(left, right) for left, right in zip(actual, expected))
    return actual == expected


def _required_values(data, expected, label):
    for path, value in expected.items():
        actual = data
        for part in path.split("."):
            if not isinstance(actual, dict) or part not in actual:
                raise GateReportError(label + " lacks required execution evidence")
            actual = actual[part]
        if not _exact(actual, value):
            raise GateReportError(label + " does not prove the required execution conditions")


def _true(value, label):
    if type(value) is not bool or value is not True:
        raise GateReportError(label + " contains a failed or non-boolean result")


def _check_mapping(checks, expected, label):
    if not isinstance(checks, dict) or set(checks) != set(expected):
        raise GateReportError(label + " omitted or substituted a required check")
    for value in checks.values():
        _true(value, label)


def _binary_digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise GateReportError("The expected runtime SHA-256 must be a full lowercase digest")
    return value


def validate_report(suite_id, report, binary_sha256, *, build_receipt=None):
    """Validate every fixed case/check identity and result for one exact binary."""
    expected_binary = _binary_digest(binary_sha256)
    if suite_id == "native-http-routes":
        if build_receipt is None:
            raise GateReportError("HTTP route validation requires its source-bound build receipt")
        _receipt, receipt_sha = _read_json(build_receipt, limit=16 * 1024 * 1024)
        validator, _components = _http_modules()
        sources = _sources(_http_route_inventory())
        wire_sources = {Path(path).name: digest for path, digest in sources.items()
                        if Path(path).name in validator.SOURCE_NAMES}
        try:
            _components._validate_build(_receipt, expected_binary)
            summary = validator.validate_report(report, expected_binary,
                expected_source_sha256=wire_sources, expected_build_receipt_sha256=receipt_sha)
        except (validator.ReportValidationError, _components.ComponentEvidenceError):
            raise GateReportError("HTTP route wire evidence failed independent validation") from None
        return {"id": suite_id, "report_filename": "native-http-routes.json", "cases": summary["cases"],
                "assertions": summary["assertions"], "failed": 0, "binary_sha256": expected_binary}
    spec = get_suite_inventory(suite_id)
    label = "Runtime gate " + spec["id"]
    if not isinstance(report, dict):
        raise GateReportError(label + " must be a JSON object")
    _true(report.get("pass"), label)
    if report.get(spec["binary_field"]) != expected_binary:
        raise GateReportError(label + " belongs to a different runtime binary")
    _required_values(report, spec["required"], label)
    if suite_id == "native-websockets":
        return _validate_native_websocket_report(spec, report, expected_binary, label)
    rows = report.get("cases")
    if not isinstance(rows, list) or len(rows) != len(spec["cases"]):
        raise GateReportError(label + " omitted or duplicated a required case")
    expected = {(case.get("provider"), case["name"]): case for case in spec["cases"]}
    seen, assertion_count = set(), 0
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise GateReportError(label + " has an invalid case identity")
        if suite_id in ("same-protocol", "native-policy") and not isinstance(row.get("provider"), str):
            raise GateReportError(label + " has an invalid provider identity")
        identity = (row.get("provider") if suite_id in ("same-protocol", "native-policy") else None, row["name"])
        if identity in seen or identity not in expected:
            raise GateReportError(label + " duplicated or substituted a required case")
        seen.add(identity)
        case = expected[identity]
        _true(row.get("pass"), label)
        checks = case["check_names"]
        if spec["check_kind"] == "assertions":
            assertions = row.get("assertions")
            if not isinstance(assertions, list) or len(assertions) != len(checks):
                raise GateReportError(label + " omitted a required assertion")
            paths = set()
            for assertion in assertions:
                if not isinstance(assertion, dict) or not isinstance(assertion.get("path"), str):
                    raise GateReportError(label + " has an invalid assertion identity")
                path = assertion["path"]
                if path in paths or path not in checks:
                    raise GateReportError(label + " duplicated or substituted a required assertion")
                paths.add(path)
                _true(assertion.get("pass"), label)
            if type(row.get("failure_count")) is not int or row["failure_count"] != 0:
                raise GateReportError(label + " has inconsistent case failure counts")
        else:
            _check_mapping(row.get("checks"), checks, label)
            if suite_id == "same-protocol":
                turns = case["turns"]
                request = row.get("request")
                if not isinstance(request, dict) or not _exact(request.get("capture_count"), 2 * turns):
                    raise GateReportError(label + " does not prove the exact upstream request count")
                if turns == 2:
                    nested = row.get("turns")
                    if not isinstance(nested, list) or len(nested) != 2:
                        raise GateReportError(label + " omitted a real continuation turn")
                    for index, turn in enumerate(nested, 1):
                        if not isinstance(turn, dict) or not _exact(turn.get("turn"), index):
                            raise GateReportError(label + " has an invalid continuation identity")
                        _true(turn.get("pass"), label)
                        prefix = f"turn_{index}."
                        _check_mapping(turn.get("checks"), [name[len(prefix):] for name in checks if name.startswith(prefix)], label)
            elif suite_id == "native-policy":
                _required_values(row, {"kind": case["kind"], "mode": case["mode"], "comparison": case["comparison"],
                                      "upstream_attempts": 1, "upstream_paths": [case["upstream_path"]],
                                      "downstream_status": 200, "exception_type": None, "failed_checks": []}, label)
                for field in ("request_sha256", "captured_sha256"):
                    value = row.get(field)
                    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                        raise GateReportError(label + " lacks a complete request wire digest")
                if case["comparison"] == "strict_raw_wire" and row["request_sha256"] != row["captured_sha256"]:
                    raise GateReportError(label + " does not preserve the caller-owned raw wire request")
        assertion_count += len(checks)
    summary = report.get("summary")
    if not isinstance(summary, dict):
        raise GateReportError(label + " lacks its execution summary")
    _required_values(summary, spec["expected_summary"], label)
    return {"id": suite_id, "report_filename": spec["report_filename"], "cases": len(rows),
            "assertions": assertion_count, "failed": 0, "binary_sha256": expected_binary}


def _validate_native_websocket_report(spec, report, expected_binary, label):
    """Enforce complete negotiated/wire/lifecycle proof for every fixed WS row."""
    rows = report.get("cases")
    expected = {case["name"]: case for case in spec["cases"]}
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise GateReportError(label + " omitted or duplicated a required case")
    seen, assertions = set(), 0
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise GateReportError(label + " has an invalid case identity")
        identity = row["id"]
        if identity not in expected or identity in seen:
            raise GateReportError(label + " duplicated or substituted a required case")
        seen.add(identity)
        case = expected[identity]
        _required_values(row, {"variant": case["variant"], "mode": case["mode"], "case": case["ws_case"],
                               "strict_pass": True, "mock_handlers_finished_after_cleanup": True}, label)
        _check_mapping(row.get("checks"), case["check_names"], label)
        for direction in ("direct", "cpa"):
            exchange = row.get(direction)
            if not isinstance(exchange, dict):
                raise GateReportError(label + " lacks an actual peer exchange")
            terminal = ("handshake_rejected" if case["ws_case"] == "handshake-403" else
                        "peer_eof" if case["ws_case"] == "upstream-eof" else "peer_close")
            _required_values(exchange, {"upstream_connections": 1, "frontend_status":
                                       403 if case["ws_case"] == "handshake-403" else 101,
                                       "client_terminal": terminal}, label)
            upstream = exchange.get("upstream")
            if not isinstance(upstream, list) or len(upstream) != 1 or not isinstance(upstream[0], dict):
                raise GateReportError(label + " lacks its single selected upstream capture")
            _required_values(upstream[0], {"finished": True}, label)
        assertions += len(case["check_names"])
    summary = report.get("summary")
    if not isinstance(summary, dict) or not _exact(summary, spec["expected_summary"]):
        raise GateReportError(label + " has an inconsistent complete execution summary")
    return {"id": spec["id"], "report_filename": spec["report_filename"], "cases": len(rows),
            "assertions": assertions, "failed": 0, "binary_sha256": expected_binary}


def _http_component_bundle(binary_sha256, build_receipt, component_evidence, component_test_log):
    if build_receipt is None or component_evidence is None:
        raise GateReportError("HTTP route publication requires build and SDK component evidence")
    receipt, receipt_sha = _read_json(build_receipt, limit=16 * 1024 * 1024)
    evidence, evidence_sha = _read_json(component_evidence, limit=16 * 1024 * 1024)
    log_path = Path(component_test_log) if component_test_log is not None else Path(build_receipt).with_name("go-affected-tests.log")
    _validator, components = _http_modules()
    try:
        extracted = components.extract_component_evidence(build_receipt, log_path, binary_sha256=binary_sha256)
        if not _exact(evidence, extracted):
            raise GateReportError("SDK component evidence does not match the actual Go test log")
        components.validate_component_evidence(evidence, binary_sha256=binary_sha256,
            expected_build_receipt_sha256=receipt_sha, expected_source_sha256=receipt["source_sha256"],
            expected_test_log_sha256=extracted["test_log_sha256"])
    except components.ComponentEvidenceError:
        raise GateReportError("HTTP route SDK component evidence failed source-bound validation") from None
    return {"component_receipt_sha256": evidence_sha, "build_receipt_sha256": receipt_sha,
            "test_log_sha256": extracted["test_log_sha256"], "components_complete": True}


def validate_suite_directory(directory, binary_sha256, *, native_websockets=False,
                             native_http_route=False, build_receipt=None,
                             component_evidence=None, component_test_log=None):
    """Require the exact six- or seven-suite set, bound to one runtime binary."""
    expected_binary = _binary_digest(binary_sha256)
    manifest = suite_manifest(native_websockets=native_websockets, native_http_route=native_http_route)
    if native_http_route:
        component_proof = _http_component_bundle(expected_binary, build_receipt, component_evidence, component_test_log)
    elif any(item is not None for item in (build_receipt, component_evidence, component_test_log)):
        raise GateReportError("HTTP route evidence requires the HTTP route gate")
    folder = Path(directory)
    suites, file_hashes = {}, {}
    for item in manifest["suites"]:
        report, digest = _read_json(folder / item["report_filename"])
        suites[item["id"]] = validate_report(item["id"], report, expected_binary,
            **({"build_receipt": build_receipt} if item["id"] == "native-http-routes" else {}))
        suites[item["id"]]["report_sha256"] = digest
        file_hashes[item["report_filename"]] = digest
    result = {"schema_version": 1, "binary_sha256": expected_binary,
            "inventory_sha256": INVENTORY_SHA256, "source_sha256": manifest["source_sha256"],
            "cases": sum(suite["cases"] for suite in suites.values()),
            "assertions": sum(suite["assertions"] for suite in suites.values()), "failed": 0,
            "suites": suites, "report_sha256": file_hashes}
    if native_http_route:
        result["capability_inventory_sha256"] = manifest["capability_inventory_sha256"]
        result["capability_evidence"] = {"native-http-route": dict(component_proof,
            wire_report_sha256=file_hashes["native-http-routes.json"])}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-json", action="store_true")
    parser.add_argument("--reports-dir", type=Path)
    parser.add_argument("--binary-sha256")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--native-websockets", action="store_true",
                        help="Require all seven suites before granting the independent WS capability")
    parser.add_argument("--native-http-route", action="store_true")
    parser.add_argument("--build-receipt", type=Path)
    parser.add_argument("--component-evidence", type=Path)
    parser.add_argument("--component-test-log", type=Path)
    args = parser.parse_args()
    try:
        if args.manifest_json:
            if args.reports_dir or args.binary_sha256 or args.output or args.component_evidence or args.component_test_log:
                parser.error("manifest mode cannot validate or write reports")
            try:
                from compression import zstd  # noqa: F401 -- mandatory wire fixture support
            except ImportError:
                raise GateReportError("The complete runtime suite requires Python with compression.zstd") from None
            result = suite_manifest(native_websockets=args.native_websockets,
                native_http_route=args.native_http_route, build_receipt=args.build_receipt)
        else:
            if args.reports_dir is None or args.binary_sha256 is None:
                parser.error("validation requires reports-dir and binary-sha256")
            result = validate_suite_directory(args.reports_dir, args.binary_sha256,
                native_websockets=args.native_websockets, native_http_route=args.native_http_route,
                build_receipt=args.build_receipt, component_evidence=args.component_evidence,
                component_test_log=args.component_test_log)
            if args.output is not None:
                with args.output.open("x", encoding="utf-8") as destination:
                    json.dump(result, destination, ensure_ascii=True, indent=2)
                    destination.write("\n")
        print(json.dumps(result, ensure_ascii=True))
    except GateReportError as error:
        print(str(error))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
