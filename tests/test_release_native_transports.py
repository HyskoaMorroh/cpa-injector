"""Release scope must follow the delivered capabilities and measured TLS proof."""
import copy
import ast
import importlib.util
import inspect
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
# --- 依赖守卫：缺失即明确跳过，不当作失败也不当作通过 ---
_REQUIRED_AUDIT_FILES = ('audit/docx-followup/verify_release.py',)
_MISSING_AUDIT_FILES = [n for n in _REQUIRED_AUDIT_FILES if not (ROOT / n).is_file()]
if _MISSING_AUDIT_FILES:
    raise unittest.SkipTest('audit 依赖脚本缺失（该证据目录已清理），本模块无法加载：' + ', '.join(_MISSING_AUDIT_FILES))
SPEC = importlib.util.spec_from_file_location('native_transport_release', ROOT / 'audit/docx-followup/verify_release.py')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class NativeTransportReleaseTests(unittest.TestCase):
    def http7_fixture(self):
        import runtime_contracts
        from tests.test_runtime_contracts import synthetic_server_schema
        schema = synthetic_server_schema()
        schema['config_structs']['ClaudeKey'].update({
            'native-messages': 'bool', 'native-http-route': '*NativeHTTPRouteConfig'})
        schema['config_structs']['NativeHTTPRouteConfig'] = {'id': 'string', 'grants': '[]NativeHTTPGrant'}
        schema['config_structs']['NativeHTTPGrant'] = {'provider': 'string', 'principal-sha256': 'string'}
        schema['section_fields']['claude-api-key'] = sorted(schema['config_structs']['ClaudeKey'])
        schema['section_field_types']['claude-api-key'] = dict(schema['config_structs']['ClaudeKey'])
        contract = SimpleNamespace(capabilities={'native-responses', 'native-messages', 'native-gemini',
            'native-openai-chat', 'native-websockets', 'native-http-route'},
            artifacts=[SimpleNamespace(sha256='a' * 64)],
            server_schema_json=runtime_contracts.validate_server_schema(schema))
        return contract, schema

    def test_declared_ws_capability_requires_seventh_suite(self):
        capabilities = {'native-responses', 'native-messages', 'native-gemini', 'native-openai-chat'}
        for websocket in (False, True):
            contract = SimpleNamespace(capabilities=capabilities | ({'native-websockets'} if websocket else set()),
                                       artifacts=[SimpleNamespace(sha256='a' * 64)])
            with patch('runtime_gate_reports.validate_suite_directory', return_value={'cases': 424 if websocket else 229}) as validate:
                release.validate_delivered_runtime_reports(contract, ROOT / 'synthetic-reports')
                validate.assert_called_once_with(ROOT / 'synthetic-reports', 'a' * 64, native_websockets=websocket)

    def test_unknown_or_missing_release_capability_cannot_be_silently_accepted(self):
        for names in ({'native-responses'}, {'native-responses', 'future-transport'}):
            contract = SimpleNamespace(capabilities=names, artifacts=[SimpleNamespace(sha256='a' * 64)])
            with patch('runtime_gate_reports.validate_suite_directory') as validate:
                with self.assertRaises(AssertionError):
                    release.validate_delivered_runtime_reports(contract, ROOT)
                validate.assert_not_called()

    def test_http7_requires_eighth_suite_and_exact_build_component_log_inputs(self):
        contract, schema = self.http7_fixture()
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / 'server-schema.json').write_text(json.dumps(schema), encoding='utf-8')
            with patch('runtime_gate_reports.validate_suite_directory', return_value={'cases': 458}) as validate:
                self.assertEqual(release.validate_delivered_runtime_reports(contract, folder), {'cases': 458})
                build = folder / 'http7-build'
                validate.assert_called_once_with(folder, 'a' * 64, native_websockets=True, native_http_route=True,
                    build_receipt=build / 'build-receipt.json',
                    component_evidence=build / 'native-http-route-components.json',
                    component_test_log=build / 'go-affected-tests.log')

    def test_http7_missing_mismatched_or_duplicate_schema_is_rejected_before_reports(self):
        from runtime_gate_reports import GateReportError
        for mode in ('missing', 'mismatch', 'duplicate'):
            with self.subTest(schema=mode), tempfile.TemporaryDirectory() as temporary:
                contract, schema = self.http7_fixture()
                folder = Path(temporary)
                if mode == 'mismatch':
                    schema['proxy_schemes'] = ['http']
                    (folder / 'server-schema.json').write_text(json.dumps(schema), encoding='utf-8')
                elif mode == 'duplicate':
                    (folder / 'server-schema.json').write_text('{"schema":1,"schema":2}', encoding='utf-8')
                with patch('runtime_gate_reports.validate_suite_directory') as validate:
                    with self.assertRaises((AssertionError, GateReportError)):
                        release.validate_delivered_runtime_reports(contract, folder)
                    validate.assert_not_called()

    def test_http7_requires_ws_and_rejects_unknown_extra_capability(self):
        contract, _schema = self.http7_fixture()
        for names in (contract.capabilities - {'native-websockets'}, contract.capabilities | {'future-transport'}):
            contract.capabilities = names
            with patch('runtime_gate_reports.validate_suite_directory') as validate:
                with self.assertRaises(AssertionError):
                    release.validate_delivered_runtime_reports(contract, ROOT / 'synthetic-reports')
                validate.assert_not_called()

    def test_http7_rejected_build_component_or_log_does_not_fallback_to_legacy(self):
        from runtime_gate_reports import GateReportError
        contract, schema = self.http7_fixture()
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / 'server-schema.json').write_text(json.dumps(schema), encoding='utf-8')
            with patch('runtime_gate_reports.validate_suite_directory', side_effect=GateReportError('source-bound component/log mismatch')) as validate:
                with self.assertRaises(GateReportError):
                    release.validate_delivered_runtime_reports(contract, folder)
                self.assertEqual(validate.call_count, 1)
                self.assertIs(validate.call_args.kwargs['native_http_route'], True)

    def test_http7_release_inputs_freeze_generator_producer_extension_and_validated_sources(self):
        contract, _schema = self.http7_fixture()
        sources = {'audit/native-http-route/runtime_gate.py': '1' * 64,
                   'audit/native-http-route/component_evidence.py': '2' * 64,
                   'audit/native-http-route/report_validation.py': '3' * 64}
        inputs = release.release_runtime_inputs(contract, {'source_sha256': sources})
        self.assertEqual(inputs['patch_path'], ROOT / 'runtime/native-http-v7.patch')
        self.assertEqual(inputs['schema_snapshot_path'], ROOT / 'runtime/evidence/server-schema.json')
        self.assertTrue(set(sources) <= set(inputs['source_files']))
        self.assertTrue({'native_http_routes.py', 'runtime/build_evidence.py', 'runtime_gate_http_route_inventory.json',
                         'audit/docx-followup/verify_release.py'} <= set(inputs['source_files']))
        for names in (contract.capabilities - {'native-http-route'}, contract.capabilities - {'native-http-route', 'native-websockets'}):
            legacy = release.release_runtime_inputs(SimpleNamespace(capabilities=names), {})
            self.assertEqual(legacy, {'patch_path': ROOT / 'runtime/native-http.patch',
                                     'schema_snapshot_path': None, 'source_files': []})

    def test_only_whole_unittest_orchestration_timeout_is_extended(self):
        tree = ast.parse(inspect.getsource(release.main))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                 and node.func.value.id == 'subprocess' and node.func.attr == 'run']
        limits = [next(item.value.value for item in call.keywords if item.arg == 'timeout') for call in calls]
        self.assertEqual(limits, [1200, 60, 60])

    def tls_fixture(self):
        shape = {'legacy_version': 771, 'session_id_bytes': 0, 'cipher_suites': [4865],
                 'compression_methods': [0], 'extensions': [{'id': 43, 'values': [772]}]}
        return {'synthetic_only': True, 'real_ai_upstream_requests': 0, 'tls_sessions_completed': 0,
                'both_legs_started_with_actual_installed_cli': True, 'raw_packets_persisted': False,
                'valid_single_hello_comparison': True, 'normalized_client_hello_shapes_equal': True,
                'private_temp_removed': True,
                'source_sha256': {name: release.sha(ROOT / name) for name in
                                  ('audit/claude-parity/tls_profile_capture.py', 'audit/claude-parity/cli_capture.py')},
                'actual_cli': {'client_binary_sha256': 'b' * 64, 'hellos': [{'shape': copy.deepcopy(shape), 'handshake_bytes': 1477}]},
                'cpa': {'runtime_sha256': 'a' * 64, 'process_stopped': True,
                        'hellos': [{'shape': copy.deepcopy(shape), 'handshake_bytes': 1477}]}}

    def test_measured_tls_proof_binds_actual_cli_runtime_shapes_and_cleanup(self):
        release.validate_actual_cli_tls_pair(self.tls_fixture(), 'a' * 64, 'b' * 64)
        for edit in (lambda r: r['cpa'].update(runtime_sha256='c' * 64),
                     lambda r: r['actual_cli'].update(client_binary_sha256='c' * 64),
                     lambda r: r.update(normalized_client_hello_shapes_equal=1),
                     lambda r: r.update(real_ai_upstream_requests=False),
                     lambda r: r.update(private_temp_removed=False),
                     lambda r: r['cpa'].update(process_stopped=False),
                     lambda r: r['cpa']['hellos'][0].update(handshake_bytes=251),
                     lambda r: r['cpa']['hellos'][0]['shape'].update(cipher_suites=[4866]),
                     lambda r: r['actual_cli'].update(hellos=[]),
                     lambda r: r['source_sha256'].update({'audit/claude-parity/tls_profile_capture.py': 'c' * 64})):
            report = self.tls_fixture(); edit(report)
            with self.assertRaises(AssertionError):
                release.validate_actual_cli_tls_pair(report, 'a' * 64, 'b' * 64)


if __name__ == '__main__':
    unittest.main()
