"""Optional HTTP extension integration; synthetic schema objects only."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import runtime_gate_reports as gates
from test_runtime_gate_reports import requires_reviewed_sources

HERE = Path(__file__).resolve().parents[1] / 'audit/native-http-route'


def helper(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HTTPRouteGateTests(unittest.TestCase):
    @requires_reviewed_sources
    def test_legacy_shapes_and_base_pin_stay_unchanged(self):
        for websocket, cases, checks, suites in ((False, 229, 5886, 6), (True, 424, 9162, 7)):
            result = gates.suite_manifest(native_websockets=websocket)
            self.assertEqual((result['cases'], result['assertions'], len(result['suites'])), (cases, checks, suites))
            self.assertNotIn('capability_inventory_sha256', result)
            self.assertEqual(result['inventory_sha256'], '841eec8bf51132a1f30641ea9cb43a7d25016b21f9e1656b110d1e58ab92ddf1')

    @requires_reviewed_sources
    def test_http_optin_keeps_websocket_independent(self):
        for websocket, count, cases, checks in ((False, 7, 263, 6422), (True, 8, 458, 9698)):
            result = gates.suite_manifest(native_websockets=websocket, native_http_route=True)
            self.assertEqual((len(result['suites']), result['cases'], result['assertions']), (count, cases, checks))
            self.assertEqual(result['suites'][-1]['id'], 'native-http-routes')
            self.assertEqual(result['capability_inventory_sha256'], {'native-http-route': gates.HTTP_ROUTE_INVENTORY_SHA256})
            self.assertIn('{build_receipt}', result['suites'][-1]['arguments'])
        manifest = gates.suite_manifest(native_http_route=True, build_receipt='synthetic-build.json')
        self.assertIn('synthetic-build.json', manifest['suites'][-1]['arguments'])

    def test_fixed_http_leaf_set_is_copied_and_never_learned_from_report(self):
        spec = gates.get_suite_inventory('native-http-routes')
        self.assertEqual((len(spec['cases']), sum(len(row['check_names']) for row in spec['cases'])), (34, 536))
        spec['cases'].pop()
        self.assertEqual(len(gates.get_suite_inventory('native-http-routes')['cases']), 34)

    @requires_reviewed_sources
    def test_missing_component_evidence_cannot_be_a_wire_only_capability(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(gates.GateReportError, 'requires build and SDK component'):
                gates.validate_suite_directory(folder, 'a' * 64, native_http_route=True)

    def test_http_evidence_in_legacy_mode_is_rejected(self):
        with self.assertRaises(gates.GateReportError):
            gates.suite_manifest(build_receipt='unused')
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(gates.GateReportError):
                gates.validate_suite_directory(folder, 'a' * 64, component_evidence='unused')

    def test_extension_or_helper_source_drift_is_rejected(self):
        with patch.object(gates, 'HTTP_ROUTE_INVENTORY_SHA256', '0' * 64):
            with self.assertRaises(gates.GateReportError):
                gates.suite_manifest(native_http_route=True)
        original = gates._sources
        def fail_extension(inventory):
            if inventory.get('capability') == 'native-http-route':
                raise gates.GateReportError('changed helper')
            return original(inventory)
        with patch.object(gates, '_sources', side_effect=fail_extension):
            with self.assertRaises(gates.GateReportError):
                gates.suite_manifest(native_http_route=True)

    def test_source_inventory_collision_is_rejected(self):
        with self.assertRaises(gates.GateReportError):
            gates._merge_sources({'fixture.py': 'a' * 64}, {'fixture.py': 'b' * 64})

    def test_cached_same_path_validator_objects_cannot_replace_pinned_source(self):
        fake = types.ModuleType('report_validation')
        fake.__file__ = str(HERE / 'report_validation.py')
        fake.SOURCE_NAMES = {'forged'}
        other = types.ModuleType('component_evidence')
        other.__file__ = str(HERE / 'component_evidence.py')
        with patch.dict(sys.modules, report_validation=fake, component_evidence=other):
            wire, component = gates._http_modules()
        self.assertIsNot(wire, fake)
        self.assertIsNot(component, other)
        self.assertEqual(wire.SOURCE_NAMES, {'runtime_gate.py', 'inventory.py', 'runtime_gate_inventory.json'})
        self.assertIs(component.ReportValidationError, wire.ReportValidationError)

    def test_wire_rejects_red_and_invalid_build_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'synthetic-invalid.json'
            path.write_text('{"pass":true}', encoding='utf-8')
            red = json.loads((HERE / 'candidate-v3-full-wire.json').read_text(encoding='utf-8'))
            with self.assertRaises(gates.GateReportError):
                gates.validate_report('native-http-routes', red, red['runtime_sha256'], build_receipt=path)

    def test_component_bundle_replays_actual_synthetic_log_and_rejects_mutation(self):
        # These files exist only inside a temporary unit fixture. Nothing is
        # emitted under audit or used as runtime/capability acceptance evidence.
        _wire, component = gates._http_modules()
        with patch.dict(sys.modules, component_evidence=component):
            fixtures = helper('test_component_evidence')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            log, receipt, evidence = (root / name for name in ('go-affected-tests.log', 'build.json', 'component.json'))
            raw_log = fixtures.encoded_events(fixtures.fixed_events())
            log.write_bytes(raw_log)
            receipt.write_text(json.dumps(fixtures.fixed_build(raw_log)), encoding='utf-8')
            extracted = component.extract_component_evidence(receipt, log, binary_sha256=fixtures.BINARY)
            evidence.write_text(json.dumps(extracted), encoding='utf-8')
            summary = gates._http_component_bundle(fixtures.BINARY, receipt, evidence, log)
            self.assertTrue(summary['components_complete'])
            self.assertEqual(summary['test_log_sha256'], hashlib.sha256(raw_log).hexdigest())
            changed = deepcopy(extracted)
            changed['global_log_summary']['events'] += 1
            evidence.write_text(json.dumps(changed), encoding='utf-8')
            with self.assertRaises(gates.GateReportError):
                gates._http_component_bundle(fixtures.BINARY, receipt, evidence, log)


if __name__ == '__main__':
    unittest.main()
