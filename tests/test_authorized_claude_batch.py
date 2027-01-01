"""Authorized batch planning never turns failure into key/model/auth fallback."""
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cpa_account_injector as core

ROOT = Path(__file__).resolve().parents[1]
# --- 依赖守卫：缺失即明确跳过，不当作失败也不当作通过 ---
_REQUIRED_AUDIT_FILES = ('audit/authorized-account-validation-20261101/batch_claude.py',)
_MISSING_AUDIT_FILES = [n for n in _REQUIRED_AUDIT_FILES if not (ROOT / n).is_file()]
if _MISSING_AUDIT_FILES:
    raise unittest.SkipTest('audit 依赖脚本缺失（该证据目录已清理），本模块无法加载：' + ', '.join(_MISSING_AUDIT_FILES))
spec = importlib.util.spec_from_file_location('authorized_claude_batch',
    ROOT / 'audit/authorized-account-validation-20261101/batch_claude.py')
batch = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = batch
spec.loader.exec_module(batch)


class AuthorizedClaudeBatchTests(unittest.TestCase):
    def test_plan_deduplicates_exact_credentials_and_excludes_denied_subdomains(self):
        accounts = [core.Account(1, 'https://fixture.invalid', 'synthetic-key', ('claude',)),
                    core.Account(2, 'https://fixture.invalid', 'synthetic-key', ('claude',)),
                    core.Account(3, 'https://a.jianzhile.vip.', 'synthetic-denied', ('claude',))]
        document = {'claude-api-key': [{'api-key': 'synthetic-key', 'base-url': 'https://fixture.invalid',
                                      'models': [{'name': 'claude-opus-9'}, {'name': 'claude-opus-8'}]}]}
        plan, skipped = batch.build_plan(accounts, document, {})
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0].model, 'claude-opus-9')
        self.assertEqual(skipped[0]['reason'], 'permanent_or_extra_deny')
        self.assertNotIn('synthetic-key', json.dumps(plan[0].public()))
        self.assertEqual(plan[0].public()['auth_mode'], 'bearer')

    def test_manual_referenced_protocol_route_precedes_generic_default(self):
        models = {'models': [{'name': 'claude-opus-9'}, {'name': 'gpt-9-custom-route'}, {'name': 'claude-99-mini'}]}
        declared = SimpleNamespace(models=[SimpleNamespace(name='gpt-9-custom-route', ref='gpt-9')])
        self.assertEqual(batch.choose_model(models, {}, declared), 'gpt-9-custom-route')
        self.assertEqual(batch.choose_model(models, {}), 'claude-opus-9')

    def test_explicit_previous_tier_uses_highest_lower_same_family_series(self):
        entry = {'models': [{'name': name} for name in ('claude-opus-5-5', 'claude-sonnet-5-5',
            'claude-fable-5-1', 'claude-opus-5', 'claude-99-mini', 'gpt-6.1-sol')]}
        declared = SimpleNamespace(models=[SimpleNamespace(name='claude-opus-5-5', ref='claude-opus-5-5')])
        self.assertEqual(batch.choose_model(entry, {}, declared, tier='previous'), 'claude-fable-5-1')

    def test_previous_custom_reference_stays_in_its_canonical_family(self):
        entry = {'models': [{'name': name} for name in ('custom-current', 'custom-previous',
            'gpt-8-base', 'claude-opus-9', 'claude-opus-8')]}
        declared = SimpleNamespace(models=[SimpleNamespace(name='custom-current', ref='gpt-9-base'),
                                            SimpleNamespace(name='custom-previous', ref='gpt-8-base')])
        self.assertEqual(batch.choose_model(entry, {}, declared, tier='previous'), 'custom-previous')

    def test_previous_absent_or_unranked_stops_without_inventing_candidate(self):
        for names in [('claude-opus-9', 'claude-sonnet-9', 'gpt-8-base', 'claude-8-mini'), ('custom-unknown',)]:
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, '^no_previous_eligible_model$'):
                batch.choose_model({'models': [{'name': name} for name in names]}, {}, tier='previous')

    def test_previous_plan_records_public_tier_without_altering_model_inventory(self):
        accounts = [core.Account(1, 'https://fixture.invalid', 'synthetic-key', ('claude',))]
        document = {'claude-api-key': [{'api-key': 'synthetic-key', 'base-url': 'https://fixture.invalid',
                                      'models': [{'name': 'claude-opus-9'}, {'name': 'claude-opus-8'}]}]}
        before = json.dumps(document)
        targets, _ = batch.build_plan(accounts, document, {}, tier='previous')
        self.assertEqual(targets[0].model, 'claude-opus-8')
        self.assertEqual(targets[0].public()['tier'], 'previous')
        self.assertEqual(json.dumps(document), before)

    def test_duplicate_or_missing_generated_mapping_stops_instead_of_guessing(self):
        accounts = [core.Account(1, 'https://fixture.invalid', 'synthetic-key', ('claude',))]
        with self.assertRaises(ValueError):
            batch.build_plan(accounts, {}, {})

    def test_host_capacity_defers_other_declared_accounts_without_rotating_keys(self):
        accounts = [core.Account(1, 'https://fixture.invalid', 'synthetic-key-one', ('claude',)),
                    core.Account(2, 'https://fixture.invalid', 'synthetic-key-two', ('claude',))]
        targets = [batch.Target(account.lineno, 'fixture.invalid', 'claude-opus-9', account, index)
                   for index, account in enumerate(accounts)]
        failure = {'category': 'direct_capacity_failure', 'applied': False,
                   'attempts': {'direct': 1, 'cpa': 0}}
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(batch.binding, 'verify_and_apply', return_value=(['unchanged'], failure)) as verify:
            rows = batch.run_targets(targets, ['unchanged'], accounts, None, Path('synthetic-client'),
                                     Path(temporary) / 'run', sleeper=lambda *_: None)
        self.assertEqual(verify.call_count, 1)
        self.assertEqual(rows[1]['category'], 'deferred_host_capacity')
        self.assertEqual(rows[1]['attempts'], {'direct': 0, 'cpa': 0})

    def test_default_initialization_is_offline_and_does_not_modify_protected_inputs(self):
        before = {name: batch.sha(ROOT / name) for name in batch.PROTECTED}
        code = """import importlib.util,pathlib,socket,sys
from unittest.mock import patch
root=pathlib.Path(sys.argv[1])
spec=importlib.util.spec_from_file_location('isolated_batch',root/'audit/authorized-account-validation-20261101/batch_claude.py')
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')):
 values=module.initialize(root)
assert all(values)
print('isolated_offline_initialization_passed')
"""
        result = subprocess.run([sys.executable, '-c', code, str(ROOT)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('isolated_offline_initialization_passed', result.stdout)
        self.assertEqual(before, {name: batch.sha(ROOT / name) for name in batch.PROTECTED})

    def test_cpa_capacity_diagnostic_defers_rest_of_host_even_under_mismatch_category(self):
        accounts = [core.Account(1, 'https://fixture.invalid', 'synthetic-key-one', ('claude',)),
                    core.Account(2, 'https://fixture.invalid', 'synthetic-key-two', ('claude',))]
        targets = [batch.Target(a.lineno, 'fixture.invalid', 'claude-opus-9', a, i) for i, a in enumerate(accounts)]
        failure = {'category': 'cpa_mismatch', 'applied': False, 'attempts': {'direct': 1, 'cpa': 1},
                   'cpa_diagnostics': {'reported_http_codes': [429], 'error_types': ['rate_limit_error'], 'error_codes': []}}
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(batch.binding, 'verify_and_apply', return_value=(['unchanged'], failure)) as verify:
            results = batch.run_targets(targets, ['unchanged'], accounts, None, Path('synthetic-client'),
                Path(temporary) / 'run', sleeper=lambda *_: None)
        self.assertEqual(verify.call_count, 1)
        self.assertEqual(results[-1]['category'], 'deferred_host_capacity')


if __name__ == '__main__':
    unittest.main()
