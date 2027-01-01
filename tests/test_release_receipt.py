"""Release receipts must not accept a filtered or forged parity report."""
import importlib.util
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
# --- 依赖守卫：缺失即明确跳过，不当作失败也不当作通过 ---
_REQUIRED_AUDIT_FILES = ('audit/docx-followup/verify_release.py', 'audit/parity-repair/harness_parity.py')
_MISSING_AUDIT_FILES = [n for n in _REQUIRED_AUDIT_FILES if not (ROOT / n).is_file()]
if _MISSING_AUDIT_FILES:
    raise unittest.SkipTest('audit 依赖脚本缺失（该证据目录已清理），本模块无法加载：' + ', '.join(_MISSING_AUDIT_FILES))
spec = importlib.util.spec_from_file_location('release_receipt', ROOT / 'audit/docx-followup/verify_release.py')
receipt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipt)
sys.path.insert(0, str(ROOT / 'audit/parity-repair'))
try:
    import harness_parity
finally:
    sys.path.pop(0)


class NativeParityReceiptTests(unittest.TestCase):
    def fixture(self):
        names = [case['name'] for case in harness_parity.cases('all')]
        return {'pass': True, 'synthetic_only': True, 'external_upstream_requests': False,
                'tools_executed': False, 'provider': 'codex', 'features': {'stdlib_zstd_available': True},
                'cpa_binary_sha256': 'a' * 64,
                'cases': [{'name': name, 'pass': True, 'failure_count': 0,
                           'assertions': [{'pass': True}]} for name in names],
                'summary': {'cases': 46, 'passed': 46, 'failed': 0,
                            'assertions': 46, 'failed_assertions': 0}}

    def test_complete_report_is_accepted_for_exact_runtime(self):
        receipt.validate_native_parity(self.fixture(), 'a' * 64)

    def test_filtered_and_duplicate_case_reports_are_rejected(self):
        for duplicate in (False, True):
            report = self.fixture()
            if duplicate:
                report['cases'][-1]['name'] = report['cases'][0]['name']
            else:
                report['cases'].pop()
                report['summary'].update(cases=45, passed=45, assertions=45)
            with self.subTest(duplicate=duplicate), self.assertRaises(AssertionError):
                receipt.validate_native_parity(report, 'a' * 64)


    def test_missing_failed_or_falsely_counted_assertions_are_rejected(self):
        for mode in ('empty', 'failed', 'count'):
            report = self.fixture()
            if mode == 'empty':
                report['cases'][0]['assertions'] = []
                report['summary']['assertions'] = 45
            elif mode == 'failed':
                report['cases'][0]['assertions'][0]['pass'] = False
            else:
                report['summary']['assertions'] = 999
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                receipt.validate_native_parity(report, 'a' * 64)

    def test_runtime_and_scope_flags_are_enforced(self):
        for field, value in (('cpa_binary_sha256', 'b' * 64), ('pass', 'true'),
                             ('synthetic_only', False), ('external_upstream_requests', True),
                             ('tools_executed', True), ('provider', 'openai')):
            report = self.fixture()
            report[field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                receipt.validate_native_parity(report, 'a' * 64)


class ActualCLIPairReceiptTests(unittest.TestCase):
    def fixture(self):
        return {'synthetic_only': True, 'real_account_inputs_loaded': False, 'real_ai_upstream_requests': 0,
                'complete': True, 'direct_complete': True, 'private_temp_removed': True, 'client_process_stopped': True,
                'cli_inference_request_count': 1,
                'client': {'exit_code': 0, 'timed_out': False, 'expected_reply': True, 'num_turns': 1},
                'paired': {'runtime_sha256': 'a' * 64, 'pass': True, 'same_captured_cli_request_replayed': True,
                           'generated_identity_defaults': True, 'generated_identity_headers': False,
                           'cpa_process_stopped': True, 'checks': dict.fromkeys(receipt.CLI_PAIR_CHECKS, True),
                           'product_generation': {'source': 'actual_core_main_offline_synthetic_inputs',
                                                  'exit_code': 0, 'network_attempts': 0,
                                                  'requested_gpt_model_registered_in_claude': True,
                                                  'runtime_schema_version': 2,
                                                  'effective_claude_policy': {
                                                      'native_messages': True, 'cloak_mode': 'always',
                                                      'fingerprint_profile': 'claude-code-cli', 'rebuild': False}}}}

    def test_actual_cli_generated_pair_requires_exact_runtime_and_every_check(self):
        report = self.fixture()
        receipt.validate_generated_cli_pair(report, 'a' * 64)
        for mode in ('runtime', 'missing', 'failed', 'string', 'extra'):
            report = self.fixture()
            if mode == 'runtime': report['paired']['runtime_sha256'] = 'b' * 64
            elif mode == 'missing': report['paired']['checks'].pop(next(iter(receipt.CLI_PAIR_CHECKS)))
            elif mode == 'failed': report['paired']['checks'][next(iter(receipt.CLI_PAIR_CHECKS))] = False
            elif mode == 'string': report['paired']['checks'][next(iter(receipt.CLI_PAIR_CHECKS))] = 'true'
            else: report['paired']['checks']['substituted_check'] = True
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                receipt.validate_generated_cli_pair(report, 'a' * 64)

    def test_fake_generation_live_inputs_or_incomplete_cleanup_are_rejected(self):
        for mode in ('mock_generation', 'network', 'real_inputs', 'cleanup', 'cli_failed', 'direct_failed', 'repeated', 'conflicting_policy'):
            report = self.fixture()
            if mode == 'mock_generation': report['paired']['product_generation']['source'] = 'properties_only'
            elif mode == 'network': report['paired']['product_generation']['network_attempts'] = 1
            elif mode == 'real_inputs': report['real_account_inputs_loaded'] = True
            elif mode == 'cleanup': report['private_temp_removed'] = False
            elif mode == 'cli_failed': report['client']['exit_code'] = 1
            elif mode == 'direct_failed': report['direct_complete'] = False
            elif mode == 'repeated': report['cli_inference_request_count'] = 2
            else: report['paired']['product_generation']['effective_claude_policy']['cloak_mode'] = 'never'
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                receipt.validate_generated_cli_pair(report, 'a' * 64)


class CLIRequestBudgetReceiptTests(unittest.TestCase):
    def fixture(self, version='2.1.316', auth_mode='api-key'):
        import client_compatibility_transport as transport
        client_sha = next(digest for digest, value in transport.SUPPORTED_CLIENTS.items() if value == version)
        rows = []
        for status in (200, 307, 401, 429, 503, '200-sse'):
            success = status == '200-sse'
            rows.append({'synthetic_initial_status': status, 'variant': 'fixed',
                'server_honors_connection_close': False, 'reference_auth_mode': auth_mode,
                'observed_http_requests': 1, 'observed_inference_requests': 1,
                'request_budget_valid': True, 'request_shape_valid': True, 'tls_connections': 1,
                'requests': [{'method': 'POST', 'is_messages': True, 'redirect_target': False,
                    'model_matches': True, 'max_tokens': 256, 'stream': True,
                    'auth_mode_matches': True, 'connection_close_requested': False}],
                'proxy': {'allowed_tunnels': 1, 'upstream_connect_attempts': 1,
                    'rejected_requests': 1 if status == 307 else 0, 'active_handlers': 0,
                    'client_to_upstream_bytes': 100, 'upstream_to_client_bytes': 100,
                    'byte_budget_exceeded': False, 'tunnel_timeout': False, 'tls_decrypted': False,
                    'http_requests_inside_tls_observed': False, 'physical_tcp_connect_count_proven': False},
                'cli': {'exit_code': 0 if success else 1, 'timed_out': False,
                    'semantic_success': success, 'category': 'cli_task_success' if success else 'cli_task_failure',
                    'num_turns': 1, 'usage': {'output_tokens': 1 if success else 0},
                    'process_stopped': True, 'output_readers_stopped': True,
                    'max_turns_argument': 1, 'max_output_tokens_environment': 256,
                    'max_retries_environment': 0},
                'fixture_thread_stopped': True, 'fixture_active_handlers': 0,
                'fixture_errors': 0, 'forced_fixture_cleanup': 0})
        return {'synthetic_only': True, 'real_upstream_requests': 0, 'operator_inputs_loaded': False,
            'proxy_tls_decryption': False, 'certificate_verification_disabled': False,
            'ephemeral_process_local_ca_trust': True, 'client_sha256': client_sha,
            'transport_source_sha256': 'a' * 64, 'runner_sha256': 'b' * 64,
            'support_source_sha256': {'proxy_transport.py': 'd' * 64, 'reference_request_gate.py': 'e' * 64},
            'measured_client_version': version, 'reference_auth_mode': auth_mode,
            'fixed_only': True, 'include_success': True, 'cases': rows,
            'complete': True, 'pass': True, 'private_temp_removed': True,
            'transport_source_unchanged': True, 'support_sources_unchanged': True, 'client_unchanged': True}

    def validate(self, report):
        receipt.validate_cli_request_budget_report(report, client_version='2.1.316',
            auth_mode='api-key', transport_sha='a' * 64, runner_sha='b' * 64,
            support_sha={'proxy_transport.py': 'd' * 64, 'reference_request_gate.py': 'e' * 64})

    def test_missing_changed_or_extra_support_source_proof_is_rejected(self):
        for mode in ('missing', 'changed', 'extra', 'unstable'):
            report = self.fixture()
            if mode == 'missing': report.pop('support_source_sha256')
            elif mode == 'changed': report['support_source_sha256']['proxy_transport.py'] = 'f' * 64
            elif mode == 'extra': report['support_source_sha256']['unknown.py'] = 'f' * 64
            else: report['support_sources_unchanged'] = False
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                self.validate(report)

    def test_current_six_case_matrix_is_accepted(self):
        self.validate(self.fixture())

    def test_stale_unknown_client_filtered_and_duplicate_matrices_are_rejected(self):
        for field, value in (('transport_source_sha256', 'c' * 64), ('runner_sha256', 'c' * 64),
                             ('client_sha256', 'c' * 64), ('measured_client_version', '2.1.312'),
                             ('reference_auth_mode', 'bearer'), ('pass', 'true'),
                             ('real_upstream_requests', False), ('real_upstream_requests', 1),
                             ('operator_inputs_loaded', True), ('proxy_tls_decryption', True),
                             ('certificate_verification_disabled', True), ('private_temp_removed', False)):
            report = self.fixture()
            report[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(AssertionError):
                self.validate(report)
        for mode in ('filtered', 'duplicate', 'missing-success'):
            report = self.fixture()
            if mode == 'filtered': report['cases'].pop(0)
            elif mode == 'duplicate': report['cases'][0] = copy.deepcopy(report['cases'][1])
            else: report['cases'][-1]['synthetic_initial_status'] = 400
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                self.validate(report)

    def test_summary_claims_cannot_hide_repeats_bad_shape_failure_or_cleanup(self):
        changes = ((('observed_http_requests',), 2), (('observed_inference_requests',), True),
            (('synthetic_initial_status',), 200.0),
            (('requests',), []), (('requests', 0, 'model_matches'), False),
            (('requests', 0, 'auth_mode_matches'), False), (('requests', 0, 'max_tokens'), 257),
            (('requests', 0, 'stream'), False), (('requests', 0, 'redirect_target'), True),
            (('proxy', 'allowed_tunnels'), 2), (('proxy', 'rejected_requests'), 1),
            (('proxy', 'tls_decrypted'), True),
            (('cli', 'semantic_success'), True), (('cli', 'process_stopped'), False),
            (('cli', 'output_readers_stopped'), False), (('cli', 'max_retries_environment'), 1),
            (('fixture_active_handlers',), 1), (('forced_fixture_cleanup',), 1))
        for path, value in changes:
            report = self.fixture()
            target = report['cases'][0]
            for key in path[:-1]: target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(AssertionError):
                self.validate(report)
        for field, value in (('semantic_success', False), ('exit_code', 1), ('num_turns', 2)):
            report = self.fixture()
            report['cases'][-1]['cli'][field] = value
            with self.subTest(success_field=field), self.assertRaises(AssertionError):
                self.validate(report)

    def test_directory_summary_binds_all_four_reports_and_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            directory = root / 'audit' / 'parity-repair'
            directory.mkdir(parents=True)
            (root / 'client_compatibility_transport.py').write_bytes(b'synthetic-transport')
            (directory / 'cli_tls_request_budget_audit.py').write_bytes(b'synthetic-runner')
            for name in ('proxy_transport.py', 'reference_request_gate.py'):
                (root / name).write_bytes(name.encode())
            paths = []
            for version in ('2.1.312', '2.1.316'):
                for mode in ('api-key', 'bearer'):
                    report = self.fixture(version, mode)
                    report.update(transport_source_sha256=receipt.sha(root / 'client_compatibility_transport.py'),
                                  runner_sha256=receipt.sha(directory / 'cli_tls_request_budget_audit.py'),
                                  support_source_sha256={name: receipt.sha(root / name)
                                      for name in ('proxy_transport.py', 'reference_request_gate.py')})
                    path = directory / ('cli-tls-request-budget-' + receipt.CLI_BUDGET_REVISION + '-final-' + version.rsplit('.', 1)[-1]
                                        + '-' + mode + '-20261101.json')
                    path.write_text(json.dumps(report), encoding='utf-8')
                    paths.append(path)
            with patch.object(receipt, 'ROOT', root):
                summary = receipt.validate_cli_request_budget_matrix(directory)
                self.assertTrue(summary['pass'])
                self.assertEqual(summary['cases'], 24)
                self.assertEqual(len(summary['reports']), 4)
                for report in summary['reports']:
                    self.assertEqual(report['report_sha256'], receipt.sha(root / report['report']))
                (root / 'client_compatibility_transport.py').write_bytes(b'changed-transport')
                with self.assertRaises(AssertionError):
                    receipt.validate_cli_request_budget_matrix(directory)
                (root / 'client_compatibility_transport.py').write_bytes(b'synthetic-transport')
                (directory / 'cli_tls_request_budget_audit.py').write_bytes(b'changed-runner')
                with self.assertRaises(AssertionError):
                    receipt.validate_cli_request_budget_matrix(directory)
                (directory / 'cli_tls_request_budget_audit.py').write_bytes(b'synthetic-runner')
                (root / 'proxy_transport.py').write_bytes(b'changed-helper')
                with self.assertRaises(AssertionError):
                    receipt.validate_cli_request_budget_matrix(directory)
                (root / 'proxy_transport.py').write_bytes(b'proxy_transport.py')
                paths[-1].unlink()
                with self.assertRaises(FileNotFoundError):
                    receipt.validate_cli_request_budget_matrix(directory)

if __name__ == '__main__':
    unittest.main()
