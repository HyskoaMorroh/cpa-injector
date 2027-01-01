"""Credential-bound application; all endpoints/keys/binaries are synthetic."""
import copy
import hashlib
import importlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import config_integrity as integrity
import runtime_contracts as runtime
import client_compatibility as binding
import client_compatibility_transport as transport

GOOD = {'category': 'equivalent_basic_task', 'complete': True,
        'checks': {'direct_task': True, 'cpa_task': True, 'bounded_transport': True, 'cleanup': True}}


class CompatibilityBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.binary = Path(self.temp.name) / 'runtime.exe'
        self.binary.write_bytes(b'synthetic-not-executed')
        self.client = Path(self.temp.name) / 'client.exe'
        self.client.write_bytes(b'synthetic-cli-not-executed')
        self.contract = SimpleNamespace(capabilities={'native-messages'}, source_commit='1' * 40,
             schema_version=2, server_schema_json='{}',
             artifacts=[SimpleNamespace(path=self.binary, sha256=hashlib.sha256(self.binary.read_bytes()).hexdigest())])
        self.request = binding.VerificationRequest(client='claude-code', account_row=28,
                  model='gpt-9.1-sol', client_binary=self.client, enabled=True)
        self.accounts = [core.Account(28, 'https://fixture.invalid', 'synthetic-secret-key-one', ('claude',)),
                         core.Account(29, 'https://fixture.invalid', 'synthetic-secret-key-two', ('claude',))]
        self.lines = '''# preserve top
port: 8317
request-retry: 1
api-keys: [synthetic-local-secret]
claude-api-key:
  - api-key: synthetic-secret-key-one  # preserve credential note
    base-url: https://fixture.invalid
    native-messages: true
    native-header-defaults: {} # preserve policy note
    weight: 7
    models:
      - name: claude-opus-9-1  # preserve old model note
        display-name: Keep metadata
  # preserve second entry note
  - api-key: synthetic-secret-key-two
    base-url: https://fixture.invalid
    native-messages: true
    models: [{name: claude-opus-9-1}]
codex-api-key:
  - api-key: synthetic-codex-secret
    base-url: https://other.invalid/v1
    models: [{name: gpt-9.1}]
'''.splitlines()
        self.observed = []
        def driver(**kwargs):
            self.observed.append(copy.deepcopy(kwargs))
            return copy.deepcopy(GOOD)
        self.driver = driver
        self.validation = patch.object(runtime, 'validate_output_schema')
        self.schema = self.validation.start()
        self.addCleanup(self.validation.stop)
        self.reverify = patch.object(runtime, '_reverify')
        self.reverify.start()
        self.addCleanup(self.reverify.stop)

    def run_binding(self, **kwargs):
        return binding.verify_and_apply(core, self.lines, self.accounts, self.contract,
                  self.request, driver=kwargs.pop('driver', self.driver), **kwargs)

    def proxy_outcome(self, mode='https'):
        digest = self.contract.artifacts[0].sha256
        measured = patch.dict(transport.NATIVE_PROXY_RUNTIMES, {digest: transport.NATIVE_PROXY_CONTRACT})
        measured.start()
        self.addCleanup(measured.stop)
        return dict(copy.deepcopy(GOOD), transport_boundary='reference_guard_native_cpa',
            native_proxy_budget={
                'contract': transport.NATIVE_PROXY_CONTRACT, 'runtime_sha256': digest,
                'proxy_mode': mode, 'original_proxy_connector_retained': True,
                'max_native_http_calls': 1, 'local_requests_forwarded': 1,
                'local_requests_rejected': 0, 'local_request_bytes': 120,
                'local_response_bytes': 200, 'local_byte_budget_exceeded': False,
                'local_timed_out': False, 'local_active_handlers': 0,
                'encrypted_wire_byte_bound_proven': False})

    def test_direct_legacy_fake_receipt_gets_explicit_safe_transport_fields(self):
        _, report = self.run_binding()
        self.assertEqual(report['transport_boundary'], 'strict_connect_pair')
        self.assertIsNone(report['native_proxy_budget'])

    def test_native_proxy_proof_preserves_explicit_entry_and_global_settings(self):
        self.lines.insert(9, '    proxy-url: https://user:private-proxy@proxy.invalid:443')
        self.lines.insert(0, 'proxy-url: socks5://global.invalid:1080')
        outcome = self.proxy_outcome()
        observed = []
        def driver(**kwargs):
            observed.append(kwargs['candidate_document'])
            return outcome
        result, report = self.run_binding(driver=driver)
        self.assertTrue(report['applied'])
        final = yaml.safe_load('\n'.join(result))
        self.assertEqual(final['proxy-url'], 'socks5://global.invalid:1080')
        self.assertEqual(final['claude-api-key'][0]['proxy-url'], 'https://user:private-proxy@proxy.invalid:443')
        self.assertEqual(observed[0]['proxy-url'], final['proxy-url'])
        self.assertEqual(observed[0]['claude-api-key'][0]['proxy-url'], final['claude-api-key'][0]['proxy-url'])
        self.assertEqual(report['transport_boundary'], 'reference_guard_native_cpa')
        self.assertEqual(report['native_proxy_budget'], outcome['native_proxy_budget'])
        self.assertNotIn('proxy-url', report['parameter_delta'])
        for secret in ('user', 'private-proxy', 'proxy.invalid', 'global.invalid'):
            self.assertNotIn(secret, json.dumps(report))

    def test_success_cannot_use_missing_forged_or_wrong_mode_native_proxy_budget(self):
        self.lines.insert(9, '    proxy-url: https://proxy.invalid:443')
        good = self.proxy_outcome()
        invalid = [dict(copy.deepcopy(good), transport_boundary='strict_connect_pair'),
                   dict(copy.deepcopy(good), transport_boundary='private-boundary'),
                   dict(copy.deepcopy(good), native_proxy_budget=None)]
        for field, value in [('contract', 'private-contract'), ('runtime_sha256', '0' * 64),
                             ('proxy_mode', 'http'), ('max_native_http_calls', True),
                             ('local_requests_forwarded', True), ('local_byte_budget_exceeded', 0),
                             ('private-uri', 'http://user:private@proxy.invalid')]:
            changed = copy.deepcopy(good)
            changed['native_proxy_budget'][field] = value
            invalid.append(changed)
        missing = copy.deepcopy(good)
        missing['native_proxy_budget'].pop('max_native_http_calls')
        invalid.append(missing)
        for index, outcome in enumerate(invalid):
            with self.subTest(index=index):
                result, report = self.run_binding(driver=lambda **kw: outcome)
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])
                for secret in ('private-contract', 'private-uri', 'private-boundary', 'user:private'):
                    self.assertNotIn(secret, json.dumps(report))

    def test_native_budget_cannot_claim_direct_or_unsupported_runtime_configuration(self):
        outcome = self.proxy_outcome()
        result, report = self.run_binding(driver=lambda **kw: outcome)
        self.assertEqual(result, self.lines)
        self.assertFalse(report['applied'])
        self.lines.insert(9, '    proxy-url: https://proxy.invalid')
        with patch.dict(transport.NATIVE_PROXY_RUNTIMES, {}, clear=True):
            result, report = self.run_binding(driver=lambda **kw: outcome)
        self.assertEqual(result, self.lines)
        self.assertFalse(report['applied'])

    def test_entry_direct_override_of_external_global_requires_strict_pair(self):
        self.lines.insert(9, '    proxy-url: " NoNe "')
        self.lines.insert(0, 'proxy-url: https://global.invalid')
        result, report = self.run_binding()
        self.assertTrue(report['applied'])
        self.assertEqual(report['transport_boundary'], 'strict_connect_pair')
        self.assertEqual(yaml.safe_load('\n'.join(result))['proxy-url'], 'https://global.invalid')

    def test_success_adds_only_same_credential_model_and_measured_parameters(self):
        before = integrity.load_document(self.lines, validate_values=False)
        result, report = self.run_binding()
        after = integrity.load_document(result, validate_values=False)
        first = after['claude-api-key'][0]
        self.assertIn({'name': self.request.model}, first['models'])
        self.assertEqual(first['fingerprint-profile'], 'claude-code-cli')
        self.assertEqual(first['request-retry'], 0)
        self.assertEqual(first['native-header-defaults'], {})
        self.assertEqual(after['request-retry'], 1)
        expected = copy.deepcopy(before)
        expected['claude-api-key'][0] = first
        self.assertEqual(after, expected)
        self.assertEqual(first['models'][0], before['claude-api-key'][0]['models'][0])
        for comment in core._yaml_comment_starts(self.lines).values():
            self.assertIsInstance(comment, int)
        for note in ('preserve top', 'preserve credential note', 'preserve policy note',
                     'preserve old model note', 'preserve second entry note'):
            self.assertIn(note, '\n'.join(result))
        candidate = self.observed[0]['candidate_document']
        self.assertEqual(len(candidate['claude-api-key']), 1)
        self.assertNotIn('codex-api-key', candidate)
        self.assertEqual(candidate['request-retry'], 0)
        self.assertEqual(report['category'], 'equivalent_basic_task')
        self.assertTrue(report['applied'])
        self.assertFalse(report['raw_requests_byte_identical_proven'])
        serialized = json.dumps(report)
        for hidden in ('synthetic-secret-key-one', 'synthetic-secret-key-two', 'fixture.invalid',
                       'synthetic-local-secret', str(self.client), str(self.binary)):
            self.assertNotIn(hidden, serialized)
        self.assertGreaterEqual(self.schema.call_count, 2)

    def test_direct_failures_never_apply_or_reclassify_as_parameter_success(self):
        for category in ('direct_capacity_failure', 'direct_authentication_failure', 'direct_model_rejection',
                         'direct_client_restriction', 'direct_transport_or_api_failure', 'cpa_mismatch'):
            with self.subTest(category=category):
                result, report = self.run_binding(driver=lambda **kw: {'category': category, 'complete': False})
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])
                self.assertEqual(report['category'], category)

    def test_exact_direct_404_model_not_found_records_hashed_key_model_ttl(self):
        ttl = Path(self.temp.name) / 'model-404-ttl.json'
        outcome = {
            'category': 'direct_model_rejection', 'complete': False,
            'direct': {'failure_diagnostics': {
                'error_codes': ['model_not_found'],
                'reported_http_codes': [404],
                'error_types': [],
            }},
        }
        with patch.object(core, 'MODEL_GENERATION_STARTED_AT', 1), \
                patch.object(core, 'MODEL_404_TTL_FILE', ttl):
            result, report = self.run_binding(driver=lambda **kw: outcome)
        self.assertEqual(result, self.lines)
        self.assertFalse(report['applied'])
        self.assertTrue(ttl.exists())
        raw = ttl.read_text(encoding='utf-8')
        self.assertNotIn('synthetic-secret-key-one', raw)
        self.assertNotIn('synthetic-secret-key-two', raw)
        with patch.object(core, 'MODEL_404_TTL_FILE', ttl):
            self.assertEqual(core.filter_model_404(
                'fixture.invalid', binding.SECTION, ('synthetic-secret-key-one',),
                ['gpt-9.1-sol']), [])
            self.assertEqual(core.filter_model_404(
                'fixture.invalid', binding.SECTION, ('synthetic-secret-key-two',),
                ['gpt-9.1-sol']), ['gpt-9.1-sol'])
            self.assertEqual(core.filter_model_404(
                'fixture.invalid', binding.SECTION, ('synthetic-secret-key-one',),
                ['another-model']), ['another-model'])

    def test_generic_model_rejection_or_missing_404_does_not_write_ttl(self):
        ttl = Path(self.temp.name) / 'model-404-ttl.json'
        for codes, statuses in (
                (['invalid_model'], [404]),
                (['unsupported_model'], [404]),
                (['model_not_found'], [400]),
                (['model_not_found'], [])):
            outcome = {
                'category': 'direct_model_rejection', 'complete': False,
                'direct': {'failure_diagnostics': {
                    'error_codes': codes, 'reported_http_codes': statuses,
                    'error_types': [],
                }},
            }
            with self.subTest(codes=codes, statuses=statuses), \
                    patch.object(core, 'MODEL_GENERATION_STARTED_AT', 1), \
                    patch.object(core, 'MODEL_404_TTL_FILE', ttl):
                if ttl.exists():
                    ttl.unlink()
                self.run_binding(driver=lambda **kw: outcome)
                self.assertFalse(ttl.exists())

    def test_success_label_without_all_strict_predicates_is_not_applicable(self):
        bad = [dict(GOOD, checks={}), dict(GOOD, complete=1),
               dict(GOOD, checks=dict(GOOD['checks'], cleanup=False))]
        for receipt in bad:
            with self.subTest(receipt=receipt):
                result, report = self.run_binding(driver=lambda **kw: receipt)
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])

    def test_offline_preview_and_default_off_never_call_transport(self):
        for request in (binding.VerificationRequest('claude-code', 28, 'gpt-9.1-sol', self.client, enabled=False),
                        binding.VerificationRequest('claude-code', 28, 'gpt-9.1-sol', self.client, offline=True),
                        binding.VerificationRequest('claude-code', 28, 'gpt-9.1-sol', self.client, dry_run=True)):
            self.request = request
            result, report = self.run_binding()
            self.assertEqual(result, self.lines)
            self.assertEqual(report['category'], 'skipped')
        self.assertEqual(self.observed, [])

    def test_permanent_deny_and_subdomains_precede_driver(self):
        for host in ('jianzhile.vip', 'sub.jianzhile.vip', 'api.facai.cloudns.org',
                     'sub.api.facai.cloudns.org', 'motomoto.lol', 'x.motomoto.lol',
                     'jianzhile.vip:8443', 'x.motomoto.lol:443'):
            with self.subTest(host=host):
                self.accounts[0] = core.Account(28, 'https://' + host, 'synthetic-secret-key-one', ('claude',))
                result, report = self.run_binding()
                self.assertEqual(result, self.lines)
                self.assertEqual(report['category'], 'unsupported')
        self.assertEqual(self.observed, [])

    def test_exact_endpoint_key_and_type_must_match_one_mapping(self):
        for account in (core.Account(28, 'https://wrong.invalid', 'synthetic-secret-key-one', ('claude',)),
                        core.Account(28, 'https://fixture.invalid', 'wrong-secret', ('claude',)),
                        core.Account(28, 'https://fixture.invalid', 'synthetic-secret-key-one', ('codex',))):
            self.accounts[0] = account
            result, report = self.run_binding()
            self.assertFalse(report['applied'])
            self.assertEqual(result, self.lines)
        self.assertEqual(self.observed, [])

    def test_manual_false_and_exclusions_and_alias_are_not_overridden(self):
        for text in ('native-messages: false', 'excluded-models: [gpt-*]', 'prefix: private',
                     'request-retry: 2'):
            with self.subTest(text=text):
                original = list(self.lines)
                if text.startswith('native-messages'):
                    self.lines = [x.replace('native-messages: true', text) for x in original]
                else:
                    self.lines = original[:9] + ['    ' + text] + original[9:]
                result, report = self.run_binding()
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])
                self.lines = original
        self.assertEqual(self.observed, [])

    def test_absent_and_flow_model_lists_preserve_all_other_values(self):
        original = list(self.lines)
        for models in ('    models: [] # keep inline note',
                       '    models: [{name: claude-opus-9-1, display-name: Keep}] # keep inline note', None):
            with self.subTest(models=models):
                self.lines = original[:10] + ([models] if models else []) + original[13:]
                before = yaml.safe_load('\n'.join(self.lines))
                result, report = self.run_binding()
                self.assertTrue(report['applied'])
                after = yaml.safe_load('\n'.join(result))
                expected = copy.deepcopy(before)
                expected['claude-api-key'][0].update(after['claude-api-key'][0])
                self.assertEqual(after, expected)
                if models:
                    self.assertIn('# keep inline note', '\n'.join(result))
        self.lines = original

    def test_client_or_runtime_tampering_after_driver_prevents_application(self):
        def tamper(**kwargs):
            self.binary.write_bytes(b'synthetic-tampered-runtime')
            return copy.deepcopy(GOOD)
        result, report = self.run_binding(driver=tamper)
        self.assertEqual(result, self.lines)
        self.assertFalse(report['applied'])
        self.assertEqual(report['reason'], 'runtime_or_client_changed_during_pair')

    def test_future_provider_credentials_and_plugins_are_removed_only_in_private_candidate(self):
        original = list(self.lines)
        self.lines.extend(['meta-api-key: [{api-key: synthetic-meta-secret}]',
                           'interactions-api-key: [{api-key: synthetic-interactions-secret}]',
                           'future-api-key: [{api-key: synthetic-future-secret}]',
                           'plugins: {enabled: false, configs: {side-effect: {enabled: true}}}'])
        before = yaml.safe_load('\n'.join(self.lines))
        result, report = self.run_binding()
        self.assertTrue(report['applied'])
        candidate = self.observed[0]['candidate_document']
        for name in ('meta-api-key', 'interactions-api-key', 'future-api-key', 'plugins'):
            self.assertNotIn(name, candidate)
            self.assertEqual(yaml.safe_load('\n'.join(result))[name], before[name])
        self.lines = original

    def test_schema_rejection_prevents_any_transport(self):
        self.schema.side_effect = runtime.RuntimeContractError('synthetic schema rejection')
        result, report = self.run_binding()
        self.assertEqual(result, self.lines)
        self.assertFalse(report['applied'])
        self.assertEqual(self.observed, [])

    def test_active_plugin_policy_cannot_be_claimed_by_plugin_disabled_private_pair(self):
        self.lines.append('plugins: {enabled: true, configs: {rewrite: {enabled: true}}}')
        result, report=self.run_binding()
        self.assertEqual(result,self.lines)
        self.assertFalse(report['applied'])
        self.assertEqual(self.observed,[])

    def test_case_insensitive_exclusion_and_alternate_auth_never_dispatch(self):
        original = list(self.lines)
        for field in ('excluded-models: [" GPT-* "]',
                      'headers: {x-api-key: synthetic-other-account-key}',
                      'native-header-defaults: {Authorization: "Bearer synthetic-other-account-key"}'):
            with self.subTest(field=field):
                self.lines = ([line.replace('native-header-defaults: {}', field) for line in original]
                              if field.startswith('native-header-defaults:') else
                              original[:9] + ['    ' + field] + original[9:])
                result, report = self.run_binding()
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])
        self.assertEqual(self.observed, [])
        self.lines = original

    def test_driver_exception_text_and_unapproved_receipt_fields_never_escape(self):
        def failure(**kwargs):
            raise RuntimeError('synthetic-secret-key-one raw remote body')
        _, report = self.run_binding(driver=failure)
        self.assertNotIn('synthetic-secret-key-one', json.dumps(report))
        _, report = self.run_binding(driver=lambda **kw: dict(GOOD, raw_body='synthetic-secret-key-one'))
        self.assertNotIn('synthetic-secret-key-one', json.dumps(report))

    def test_same_model_name_already_registered_keeps_metadata(self):
        self.lines = [x.replace('claude-opus-9-1', 'gpt-9.1-sol') for x in self.lines]
        result, report = self.run_binding()
        first = yaml.safe_load('\n'.join(result))['claude-api-key'][0]
        self.assertEqual(len(first['models']), 1)
        self.assertEqual(first['models'][0]['display-name'], 'Keep metadata')
        self.assertTrue(report['applied'])

    def test_disabled_weight_reopens_only_after_successful_same_credential_pair(self):
        self.lines = [line.replace('weight: 7', 'weight: 0  # preserve closed account note')
                      for line in self.lines]
        before = yaml.safe_load('\n'.join(self.lines))
        result, report = self.run_binding()
        self.assertTrue(report['applied'])
        self.assertEqual(yaml.safe_load('\n'.join(result))['claude-api-key'][0]['weight'], 1)
        self.assertEqual(self.observed[0]['candidate_document']['claude-api-key'][0]['weight'], 1)
        self.assertIn('# preserve closed account note', '\n'.join(result))
        self.assertEqual(yaml.safe_load('\n'.join(result))['claude-api-key'][1], before['claude-api-key'][1])
        failed, receipt = self.run_binding(driver=lambda **kw: {'category': 'direct_capacity_failure', 'complete': False})
        self.assertEqual(failed, self.lines)
        self.assertFalse(receipt['applied'])

    def test_reference_identity_unpins_old_cli_only_after_qualified_pair(self):
        import client_compatibility as binding
        original = list(self.lines)
        self.lines = original[:9] + [
            '    headers:',
            '      user-agent: claude-cli/2.1.280 (external, cli) # keep old client note',
            '      x-stainless-lang: js',
            '      x-private-custom: synthetic-private-header-value',
        ] + original[9:]
        with patch.object(binding, 'identity_defaults_delta', return_value=({}, {})):
            old, _ = self.run_binding()
        self.assertIn('user-agent', yaml.safe_load('\n'.join(old))['claude-api-key'][0]['headers'])
        result, report = self.run_binding()
        entry = yaml.safe_load('\n'.join(result))['claude-api-key'][0]
        self.assertEqual(entry['headers'], {'x-private-custom': 'synthetic-private-header-value'})
        self.assertEqual(entry['native-header-defaults']['user-agent'], 'claude-cli/2.1.280 (external, cli)')
        self.assertIn('# keep old client note', '\n'.join(result))
        self.assertEqual(set(report['identity_header_defaults']), {'user-agent', 'x-stainless-lang'})
        self.assertNotIn('claude-cli/2.1.280', json.dumps(report))
        self.assertNotIn('synthetic-private-header-value', json.dumps(report))
        failed, receipt = self.run_binding(driver=lambda **kw: {'category': 'direct_capacity_failure', 'complete': False})
        self.assertEqual(failed, self.lines)
        self.assertFalse(receipt['applied'])

    def test_explicit_identity_header_declarations_stay_authoritative(self):
        self.lines = self.lines[:9] + ['    headers: {user-agent: "claude-cli/2.1.280 (external, cli)"}'] + self.lines[9:]
        with patch.object(core, 'credential_props', return_value={'headers': {'user-agent': 'claude-cli/2.1.280 (external, cli)'}}):
            result, report = self.run_binding()
        entry = yaml.safe_load('\n'.join(result))['claude-api-key'][0]
        self.assertEqual(entry['headers']['user-agent'], 'claude-cli/2.1.280 (external, cli)')
        self.assertEqual(report['identity_header_defaults'], {})


if __name__ == '__main__':
    unittest.main()
