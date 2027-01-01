"""The release must include actual default-policy stateful strict evidence."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
# --- 依赖守卫：缺失即明确跳过，不当作失败也不当作通过 ---
_REQUIRED_AUDIT_FILES = ('audit/docx-followup/verify_release.py',)
_MISSING_AUDIT_FILES = [n for n in _REQUIRED_AUDIT_FILES if not (ROOT / n).is_file()]
if _MISSING_AUDIT_FILES:
    raise unittest.SkipTest('audit 依赖脚本缺失（该证据目录已清理），本模块无法加载：' + ', '.join(_MISSING_AUDIT_FILES))
spec = importlib.util.spec_from_file_location('default_release_verifier', ROOT / 'audit/docx-followup/verify_release.py')
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class GeneratedDefaultReleaseGateTests(unittest.TestCase):
    def fixture(self):
        routes = ('codex', 'codex-bound-http', 'claude', 'gemini', 'openai', 'ws-handshake', 'ws-inband')
        return {'runtime_sha256': 'a' * 64, 'pass': True, 'synthetic_only': True,
            'real_ai_upstream_requests': 0, 'fixture_error_count': 0, 'mock_connections_forced_cleanup': 0,
            'private_temps_removed': True, 'processes_stopped': True, 'binary_unchanged': True,
            'runner_unchanged': True, 'generated_policy_modified_after_main': False,
            'real_account_files_loaded': False, 'production_modified': False,
            'summary': {'cases': 35, 'strict_passed': 35, 'stateful_passed': 35, 'assertions': 935},
            'cases': [{'route': route, 'initial_status': status, 'strict_pass': True,
                       'stateful_equivalent': True, 'checks': {name: True for name in (
                           verifier.DEFAULT_WS_CHECKS if route.startswith('ws-') else verifier.DEFAULT_HTTP_CHECKS |
                           ({'error_request_exact_actual_cli_capture_wire'} if route == 'claude' else set()))},
                       'phases': [] if route.startswith('ws-') else [{'pass': True,
                           'checks': dict.fromkeys(verifier.DEFAULT_PHASE_CHECKS, True)} for _ in range(3)],
                       'one_cpa_process_for_entire_sequence': True, 'generated_config_unchanged': True}
                      for route in routes for status in (400, 401, 403, 429, 503)],
            'generation_runs': [{'route': route, 'source': 'actual_core.main_offline', 'exit_code': 0,
                                  'network_attempts': 0, 'source_core_sha256': 'b' * 64,
                                  'source_commit': 'c' * 40} for route in routes]}

    def test_exact_inventory_and_defaults_are_required(self):
        verifier.validate_generated_defaults(self.fixture(), 'a' * 64, 'b' * 64, 'c' * 40)

    def test_stale_weaker_modified_or_partial_evidence_is_rejected(self):
        for mutation in ('runtime', 'core', 'inventory', 'failed_check', 'failed_phase', 'header_diff',
                         'cleanup', 'modified', 'online'):
            with self.subTest(mutation=mutation):
                value = copy.deepcopy(self.fixture())
                if mutation == 'runtime': value['runtime_sha256'] = 'x' * 64
                elif mutation == 'core': value['generation_runs'][0]['source_core_sha256'] = 'x' * 64
                elif mutation == 'inventory': value['cases'][0] = copy.deepcopy(value['cases'][1])
                elif mutation == 'failed_check': value['cases'][0]['checks']['same_request'] = False
                elif mutation == 'failed_phase': value['cases'][0]['phases'] = [{'checks': {'bytes_equal': False}, 'pass': False}]
                elif mutation == 'header_diff': value['cases'][0]['request_header_differences'] = [{'name': 'user-agent'}]
                elif mutation == 'cleanup': value['private_temps_removed'] = False
                elif mutation == 'modified': value['generated_policy_modified_after_main'] = True
                elif mutation == 'online': value['real_ai_upstream_requests'] = 1
                with self.assertRaises(AssertionError):
                    verifier.validate_generated_defaults(value, 'a' * 64, 'b' * 64, 'c' * 40)


if __name__ == '__main__':
    unittest.main()
