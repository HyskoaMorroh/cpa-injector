"""Seventh-suite validation is pure; receipts are synthetic test fixtures."""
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
from test_runtime_gate_reports import BINARY_SHA, requires_reviewed_sources, synthetic_report


class NativeWebsocketGateReportTests(unittest.TestCase):
    @requires_reviewed_sources
    def test_legacy_default_retains_six_and_new_mode_requires_seven(self):
        old = gates.suite_manifest()
        new = gates.suite_manifest(native_websockets=True)
        self.assertEqual((len(old['suites']), old['cases'], old['assertions']), (6, 229, 5886))
        self.assertEqual((len(new['suites']), new['cases'], new['assertions']), (7, 424, 9162))
        self.assertEqual(new['suites'][-1]['id'], 'native-websockets')

    @requires_reviewed_sources
    def test_inventory_comes_from_pure_matrix_not_runtime_reports(self):
        folder = Path(__file__).resolve().parents[1] / 'audit' / 'websocket-parity'
        sys.path.insert(0, str(folder))
        try:
            spec = importlib.util.spec_from_file_location('_public_ws_gate', folder / 'runtime_gate.py')
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            expected = module.inventory()
        finally:
            sys.path.remove(str(folder))
        actual = gates.get_suite_inventory('native-websockets')
        self.assertEqual({row['name']: set(row['check_names']) for row in actual['cases']}, expected)
        self.assertEqual(sum(len(row['check_names']) for row in actual['cases']), 3276)

    @requires_reviewed_sources
    def test_exact_ws_report_and_legacy_directory_compatibility(self):
        report = synthetic_report('native-websockets')
        result = gates.validate_report('native-websockets', report, BINARY_SHA)
        self.assertEqual((result['cases'], result['assertions']), (195, 3276))
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for name in gates.SUITE_IDS:
                (folder / (name + '.json')).write_text(json.dumps(synthetic_report(name)), encoding='utf-8')
            self.assertEqual(gates.validate_suite_directory(folder, BINARY_SHA)['cases'], 229)
            with self.assertRaises(gates.GateReportError):
                gates.validate_suite_directory(folder, BINARY_SHA, native_websockets=True)
            (folder / 'native-websockets.json').write_text(json.dumps(report), encoding='utf-8')
            result = gates.validate_suite_directory(folder, BINARY_SHA, native_websockets=True)
            self.assertEqual((result['cases'], result['assertions'], len(result['suites'])), (424, 9162, 7))

    def test_ws_corruption_cannot_be_hidden_by_pass_flags_or_totals(self):
        edits = (
            lambda r: r['cases'].pop(),
            lambda r: r['cases'].__setitem__(0, copy.deepcopy(r['cases'][1])),
            lambda r: r['cases'][0].update(id='unreviewed:auto:parameters'),
            lambda r: r['cases'][0]['checks'].pop('direct_fixture_valid'),
            lambda r: r['cases'][0]['checks'].update(direct_fixture_valid=1),
            lambda r: r['cases'][0].update(strict_pass=1),
            lambda r: r['cases'][0].update(mock_handlers_finished_after_cleanup=False),
            lambda r: r['cases'][0]['cpa'].update(upstream_connections=2),
            lambda r: r['cases'][0]['cpa'].update(upstream_connections=True),
            lambda r: r['cases'][0]['cpa'].update(frontend_status=200),
            lambda r: r['cases'][0]['cpa'].update(client_terminal='bounded_timeout'),
            lambda r: r['cases'][0]['cpa'].update(upstream=[]),
            lambda r: r['cases'][0]['cpa']['upstream'][0].update(finished=False),
            lambda r: r.update(binary_unchanged=False),
            lambda r: r.update(real_ai_upstream_requests=True),
            lambda r: r.update(private_temps_removed=False),
            lambda r: r['summary'].update(failed=False),
            lambda r: r['summary'].update(assertions=3275),
            lambda r: r['runner_source_sha256'].update({'ws_native.py': '0' * 64}),
        )
        for index, edit in enumerate(edits):
            with self.subTest(edit=index):
                report = synthetic_report('native-websockets')
                edit(report)
                with self.assertRaises(gates.GateReportError):
                    gates.validate_report('native-websockets', report, BINARY_SHA)

    def test_ws_source_drift_is_rejected_even_before_rebuild_starts(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'changed.py'
            path.write_text('changed', encoding='utf-8')
            with patch.object(gates, 'ROOT', Path(temp)):
                with self.assertRaises(gates.GateReportError):
                    gates.suite_manifest(native_websockets=True)


if __name__ == '__main__':
    unittest.main()
