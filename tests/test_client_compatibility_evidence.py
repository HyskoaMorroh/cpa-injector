"""Reuse only intact, signed, exactly bound basic-task evidence; no network."""
import copy
import hashlib
import hmac
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import client_compatibility as binding
import client_compatibility_evidence as evidence
import client_compatibility_transport as transport
import config_integrity as integrity
import runtime_contracts as runtime
from test_runtime_contracts import write_fixture


class ClientCompatibilityEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        descriptor, self.binary, description = write_fixture(self.base / 'runtime')
        description['capabilities']['native-messages'] = {'section': 'claude-api-key', 'type': 'bool'}
        schema = description['server_schema']
        schema['config_structs']['ClaudeKey']['native-header-defaults'] = 'map[string]string'
        schema['section_fields']['claude-api-key'].append('native-header-defaults')
        schema['section_field_types']['claude-api-key']['native-header-defaults'] = 'map[string]string'
        descriptor.write_text(json.dumps(description), encoding='utf-8')
        self.contract = runtime.load_verified_contract(descriptor)
        runtime.apply_core_schema(core, self.contract)
        self.addCleanup(runtime.clear_core_schema, core)
        self.client = self.base / 'client.exe'
        self.client.write_bytes(b'synthetic measured client, never executed')
        self.client_digest = hashlib.sha256(self.client.read_bytes()).hexdigest()
        self.measured = patch.object(evidence, 'MEASURED_CLIENT_SHA256', frozenset({self.client_digest}))
        self.measured.start()
        self.addCleanup(self.measured.stop)
        self.network = patch.object(socket.socket, 'connect', side_effect=AssertionError('network forbidden'))
        self.network.start()
        self.addCleanup(self.network.stop)
        self.key = 'synthetic-evidence-credential-one'
        self.accounts = [core.Account(7, 'https://fixture.invalid', self.key, ('claude',)),
                         core.Account(8, 'https://fixture.invalid', 'synthetic-second-key', ('claude',))]
        self.model = 'gpt-9.1-sol'
        self.lines = '''port: 8317
request-retry: 1
api-keys: [synthetic-local-key]
# preserve original comment
claude-api-key:
  - api-key: synthetic-evidence-credential-one
    base-url: https://fixture.invalid
    native-messages: true
    native-header-defaults: {}
    weight: 3
    models:
      - name: claude-opus-9-1 # preserve model comment
  - api-key: synthetic-second-key
    base-url: https://fixture.invalid
    native-messages: true
    models: [{name: claude-opus-9-1}]
'''.splitlines()
        self.path = self.base / 'evidence.json'
        self.result = self.make_result()
        self.write()

    def make_result(self):
        document = integrity.load_document(self.lines, validate_values=False)
        delta = binding._plan_delta(document['claude-api-key'][0], self.model)
        transition, identity_hashes = binding.identity_defaults_delta(core, document['claude-api-key'][0], self.accounts[0])
        delta.update(transition)
        planned = binding._text_edit(core, self.lines, 0, delta, identity_transition=transition)
        final = integrity.load_document(planned, validate_values=False)
        endpoint = 'https://fixture.invalid'
        return {'schema_version': 1, 'verification_kind': 'reference_client_basic_task_pair',
            'reference_auth_mode': 'api-key',
            'client': 'claude-code', 'section': 'claude-api-key', 'protocol': 'messages',
            'model': self.model, 'registered_model': self.model, 'model_added': True,
            'endpoint_sha256': hashlib.sha256(endpoint.encode()).hexdigest(),
            'credential_hmac_sha256': hmac.new(self.key.encode(),
                ('claude-api-key\0' + endpoint).encode(), hashlib.sha256).hexdigest(),
            'runtime_sha256': hashlib.sha256(self.binary.read_bytes()).hexdigest(),
            'client_sha256': self.client_digest, 'runtime_source_commit': self.contract.source_commit,
            'runtime_schema_sha256': evidence.schema_digest(self.contract), 'core_version': core.VERSION,
            'upstream_policy_sha256': evidence.policy_digest(final, 0, self.model),
            'identity_header_defaults': identity_hashes,
            'transport_boundary': 'strict_connect_pair', 'native_proxy_budget': None,
            'category': 'equivalent_basic_task', 'checks': dict.fromkeys(binding.REQUIRED_CHECKS, True),
            'parameter_delta': {key: value for key, value in delta.items()
                                if key not in ('models', 'headers', 'native-header-defaults')},
            'applied': True, 'output_written': True,
            'written_configuration_sha256': hashlib.sha256('\n'.join(planned).encode()).hexdigest()}

    def write(self, *, sign=True):
        if sign:
            self.result['evidence_hmac_sha256'] = evidence.sign_result(self.result, self.key)
        self.path.write_bytes(binding._report_bytes(self.result))

    def apply(self):
        return evidence.apply_evidence(core, self.lines, self.accounts, self.contract, self.path, self.client)

    def native_proxy_result(self):
        self.lines.insert(9, '    proxy-url: https://user:private-proxy@proxy.invalid:443')
        self.lines.insert(0, 'proxy-url: socks5://global.invalid:1080')
        self.result = self.make_result()
        digest = self.result['runtime_sha256']
        measured = patch.dict(transport.NATIVE_PROXY_RUNTIMES, {digest: transport.NATIVE_PROXY_CONTRACT})
        measured.start()
        self.addCleanup(measured.stop)
        self.result.update(transport_boundary='reference_guard_native_cpa', native_proxy_budget={
            'contract': transport.NATIVE_PROXY_CONTRACT, 'runtime_sha256': digest,
            'proxy_mode': 'https', 'original_proxy_connector_retained': True,
            'max_native_http_calls': 1, 'local_requests_forwarded': 1,
            'local_requests_rejected': 0, 'local_request_bytes': 120,
            'local_response_bytes': 200, 'local_byte_budget_exceeded': False,
            'local_timed_out': False, 'local_active_handlers': 0,
            'encrypted_wire_byte_bound_proven': False})
        self.write()

    def test_transport_boundary_and_native_proxy_budget_are_signed(self):
        original = evidence.sign_result(self.result, self.key)
        for field, value in [('transport_boundary', 'reference_guard_native_cpa'),
                             ('native_proxy_budget', {'contract': 'forged'})]:
            changed = dict(copy.deepcopy(self.result), **{field: value})
            with self.subTest(field=field):
                self.assertNotEqual(evidence.sign_result(changed, self.key), original)

    def test_saved_evidence_requires_both_transport_fields(self):
        original = copy.deepcopy(self.result)
        for field in ('transport_boundary', 'native_proxy_budget'):
            self.result = copy.deepcopy(original)
            self.result.pop(field)
            self.write(sign=False)
            with self.subTest(field=field):
                self.assertFalse(self.apply()[1]['applied'])

    def test_native_proxy_evidence_preserves_policy_without_network(self):
        self.native_proxy_result()
        result, report = self.apply()
        self.assertTrue(report['applied'])
        final = yaml.safe_load('\n'.join(result))
        self.assertEqual(final['proxy-url'], 'socks5://global.invalid:1080')
        self.assertEqual(final['claude-api-key'][0]['proxy-url'], 'https://user:private-proxy@proxy.invalid:443')
        self.assertNotIn('proxy-url', self.result['parameter_delta'])
        self.assertNotIn('private-proxy', json.dumps(report))

    def test_valid_mac_cannot_authorize_invalid_native_proxy_budget(self):
        self.native_proxy_result()
        original = copy.deepcopy(self.result)
        changes = [('contract', 'wrong'), ('runtime_sha256', '0' * 64),
                   ('proxy_mode', 'http'), ('max_native_http_calls', True),
                   ('local_requests_rejected', False), ('encrypted_wire_byte_bound_proven', 0),
                   ('private-uri', 'http://private.invalid')]
        for field, value in changes:
            self.result = copy.deepcopy(original)
            self.result['native_proxy_budget'][field] = value
            self.write()
            with self.subTest(field=field):
                self.assertFalse(self.apply()[1]['applied'])
        self.result = copy.deepcopy(original)
        self.result['native_proxy_budget'].pop('contract')
        self.write()
        self.assertFalse(self.apply()[1]['applied'])
        self.result = copy.deepcopy(original)
        self.result['native_proxy_budget'] = None
        self.write()
        self.assertFalse(self.apply()[1]['applied'])
        self.result = copy.deepcopy(original)
        self.write()
        with patch.dict(transport.NATIVE_PROXY_RUNTIMES, {}, clear=True):
            self.assertFalse(self.apply()[1]['applied'])

    def test_signed_boundary_cannot_disagree_with_effective_proxy_configuration(self):
        original = copy.deepcopy(self.result)
        self.native_proxy_result()
        native = copy.deepcopy(self.result)
        self.result['transport_boundary'] = 'strict_connect_pair'
        self.result['native_proxy_budget'] = None
        self.write()
        self.assertFalse(self.apply()[1]['applied'])
        self.lines = [line for line in self.lines if 'proxy-url:' not in line]
        self.result = original
        self.result['transport_boundary'] = native['transport_boundary']
        self.result['native_proxy_budget'] = native['native_proxy_budget']
        self.write()
        self.assertFalse(self.apply()[1]['applied'])

    def test_global_and_entry_proxy_changes_invalidate_native_proxy_evidence(self):
        self.native_proxy_result()
        original = list(self.lines)
        for before, after in [('https://user:private-proxy@proxy.invalid:443', 'https://other.invalid:443'),
                              ('socks5://global.invalid:1080', 'socks5://other.invalid:1080')]:
            self.lines = [line.replace(before, after) for line in original]
            with self.subTest(before=before):
                self.assertFalse(self.apply()[1]['applied'])

    def test_success_reuses_only_selected_credential_model_and_proven_delta(self):
        result, report = self.apply()
        after = integrity.load_document(result, validate_values=False)
        before = integrity.load_document(self.lines, validate_values=False)
        self.assertTrue(report['applied'])
        self.assertFalse(report['current_live_verification'])
        self.assertFalse(report['complete_feature_equivalence_proven'])
        self.assertIn({'name': self.model}, after['claude-api-key'][0]['models'])
        self.assertNotIn({'name': self.model}, after['claude-api-key'][1]['models'])
        expected = copy.deepcopy(before)
        expected['claude-api-key'][0] = after['claude-api-key'][0]
        self.assertEqual(after, expected)
        self.assertEqual(after['request-retry'], 1)
        self.assertIn('# preserve original comment', '\n'.join(result))
        self.assertIn('# preserve model comment', '\n'.join(result))
        for secret in (self.key, 'fixture.invalid', str(self.client), str(self.binary)):
            self.assertNotIn(secret, json.dumps(report))

    def test_tampered_signed_field_with_valid_public_envelope_is_ignored(self):
        self.result['parameter_delta']['request-retry'] = 4
        self.write(sign=False)
        result, report = self.apply()
        self.assertEqual(result, self.lines)
        self.assertFalse(report['applied'])

    def test_wrong_credential_or_endpoint_or_type_cannot_apply(self):
        for account in (core.Account(7, 'https://fixture.invalid', 'wrong-key', ('claude',)),
                        core.Account(7, 'https://different.invalid', self.key, ('claude',)),
                        core.Account(7, 'https://fixture.invalid', self.key, ('codex',))):
            with self.subTest(account_type=account.types):
                self.accounts[0] = account
                result, report = self.apply()
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])

    def test_runtime_client_source_schema_or_version_change_invalidates_proof(self):
        for name, value in (('runtime_sha256', '0' * 64), ('client_sha256', '0' * 64),
                            ('runtime_source_commit', '0' * 40), ('runtime_schema_sha256', '0' * 64),
                            ('core_version', '0.0.0')):
            original = copy.deepcopy(self.result)
            self.result[name] = value
            self.write()
            result, report = self.apply()
            self.assertEqual(result, self.lines)
            self.assertFalse(report['applied'])
            self.result = original

    def test_current_binary_tampering_and_unmeasured_client_invalidate_proof(self):
        self.client.write_bytes(b'changed-client')
        self.assertFalse(self.apply()[1]['applied'])
        self.client.write_bytes(b'synthetic measured client, never executed')
        with patch.object(evidence, 'MEASURED_CLIENT_SHA256', frozenset({'0' * 64})):
            self.assertFalse(self.apply()[1]['applied'])
        self.binary.write_bytes(b'changed-runtime')
        self.assertFalse(self.apply()[1]['applied'])

    def test_false_excluded_alias_and_explicit_retry_policy_win(self):
        original = list(self.lines)
        for addition in ('    native-messages: false', '    excluded-models: [GPT-*]',
                         '    request-retry: 2', '    fingerprint-profile: oauth-cli',
                         '    proxy-url: http://proxy.invalid:8080'):
            with self.subTest(addition=addition):
                self.lines = [line for line in original if not (addition.startswith('    native-messages:')
                    and line.strip().startswith('native-messages:'))]
                self.lines.insert(9, addition)
                result, report = self.apply()
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])
        self.lines = original

    def test_changed_headers_payload_or_model_metadata_invalidates_prior_policy(self):
        for extra in ('    headers: {x-policy: changed}',
                      'payload: {default: [{models: [{name: gpt-9.1-sol}], params: {temperature: 0.7}}]}'):
            with self.subTest(extra=extra):
                original = list(self.lines)
                self.lines = original[:10] + [extra] + original[10:] if extra.startswith('    ') else original + [extra]
                result, report = self.apply()
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])
                self.lines = original

    def test_missing_interim_failed_or_malformed_proof_is_ignored(self):
        original = copy.deepcopy(self.result)
        for change in ({'applied': False}, {'output_written': False}, {'category': 'direct_capacity_failure'},
                       {'checks': {}}, {'checks': dict.fromkeys(binding.REQUIRED_CHECKS, 1)},
                       {'registered_model': 'gpt-9.0'}, {'parameter_delta': {'headers': {'x-secret': 'private'}}}):
            self.result = dict(copy.deepcopy(original), **change)
            self.write()
            self.assertFalse(self.apply()[1]['applied'])
        self.path.write_text('{}', encoding='utf-8')
        self.assertFalse(self.apply()[1]['applied'])
        self.path.unlink()
        self.assertFalse(self.apply()[1]['applied'])

    def test_signed_proof_for_permanently_denied_host_is_never_reused(self):
        original = list(self.lines)
        self.lines = [line.replace('fixture.invalid', 'x.jianzhile.vip') for line in self.lines]
        self.accounts[0] = core.Account(7, 'https://x.jianzhile.vip', self.key, ('claude',))
        self.result = self.make_result()
        self.result['endpoint_sha256'] = hashlib.sha256(b'https://x.jianzhile.vip').hexdigest()
        self.result['credential_hmac_sha256'] = hmac.new(self.key.encode(),
            b'claude-api-key\0https://x.jianzhile.vip', hashlib.sha256).hexdigest()
        self.write()
        self.assertFalse(self.apply()[1]['applied'])
        self.lines = original

    def test_reuse_is_idempotent_and_has_no_network_or_evidence_write(self):
        saved = self.path.read_bytes()
        self.lines, report = self.apply()
        self.assertTrue(report['applied'])
        repeated, second = self.apply()
        self.assertEqual(repeated, self.lines)
        self.assertTrue(second['applied'])
        self.assertEqual(self.path.read_bytes(), saved)

    def test_other_models_or_other_credentials_do_not_invalidate_target_policy(self):
        self.lines.insert(12, '      - name: claude-opus-9-2')
        self.lines = [line.replace('synthetic-second-key', 'synthetic-replaced-other-key') for line in self.lines]
        result, report = self.apply()
        self.assertTrue(report['applied'])
        first = yaml.safe_load('\n'.join(result))['claude-api-key'][0]
        self.assertIn({'name': 'claude-opus-9-2'}, first['models'])
        self.assertIn({'name': self.model}, first['models'])

    def test_extra_public_report_fields_cannot_inject_any_configuration(self):
        self.result['untrusted_extra'] = {'headers': {'x-injection': 'synthetic-private-text'},
                                           'proxy-url': 'http://unexpected.invalid'}
        self.write()
        result, report = self.apply()
        self.assertTrue(report['applied'])
        self.assertNotIn('x-injection', '\n'.join(result))
        self.assertNotIn('unexpected.invalid', '\n'.join(result))
        self.assertNotIn('synthetic-private-text', json.dumps(report))

    def test_plugin_activation_or_policy_change_cannot_reuse_plugin_disabled_proof(self):
        before=list(self.lines)
        for plugin in ('plugins: {enabled: true, configs: {rewrite: {enabled: true}}}',
                       'plugins: {enabled: false, configs: {rewrite: {enabled: true}}}'):
            with self.subTest(plugin=plugin):
                self.lines=before+[plugin]
                result,report=self.apply()
                self.assertEqual(result,self.lines)
                self.assertFalse(report['applied'])
        self.lines=before

    def test_model_alias_and_metadata_changes_invalidate_existing_evidence(self):
        original = list(self.lines)
        for spec in ('      - {name: gpt-9.1-sol, alias: private-model}',
                     '      - {name: gpt-9.1-sol, display-name: changed-metadata}'):
            with self.subTest(spec=spec):
                self.lines = original[:12] + [spec] + original[12:]
                result, report = self.apply()
                self.assertEqual(result, self.lines)
                self.assertFalse(report['applied'])
        self.lines = original

    def test_unknown_delta_and_boolean_retry_are_rejected_even_with_valid_mac(self):
        original = copy.deepcopy(self.result)
        for delta in ({'request-retry': False}, {'weight': True}, {'native-messages': True},
                      {'fingerprint-profile': 'oauth-cli'}, {'proxy-url': 'direct'}):
            self.result = dict(copy.deepcopy(original), parameter_delta=delta)
            self.write()
            self.assertFalse(self.apply()[1]['applied'])

    def test_duplicate_credential_identity_and_wrong_public_envelope_are_ignored(self):
        self.accounts.append(core.Account(19, 'https://fixture.invalid', self.key, ('claude',)))
        self.assertFalse(self.apply()[1]['applied'])
        self.accounts.pop()
        self.path.write_text(json.dumps({'generator': binding.REPORT_GENERATOR,
            'schema_version': 1, 'result': self.result, 'sha256': '0' * 64}), encoding='utf-8')
        self.assertFalse(self.apply()[1]['applied'])

    def test_unmarked_current_deactivation_is_not_reopened_by_prior_evidence(self):
        self.lines = [line.replace('weight: 3', 'weight: 0') for line in self.lines]
        result, report = self.apply()
        self.assertEqual(result, self.lines)
        self.assertFalse(report['applied'])

    def test_report_change_during_application_prevents_any_delta(self):
        original = evidence.policy_digest
        def change_report(*args):
            value = original(*args)
            self.path.write_text('unowned changed data', encoding='utf-8')
            return value
        with patch.object(evidence, 'policy_digest', side_effect=change_report):
            result, report = self.apply()
        self.assertEqual(result, self.lines)
        self.assertFalse(report['applied'])

    def identity_source(self):
        self.lines[9:9] = ['    headers:', '      User-Agent: claude-cli/2.1.280 (external, cli)',
            '      x-stainless-os: MacOS', '      x-custom: keep-custom-value']
        self.result = self.make_result()
        self.write()

    def test_signed_identity_transition_reconstructs_same_defaults_and_is_idempotent(self):
        self.identity_source()
        self.assertEqual(set(self.result['identity_header_defaults']), {'user-agent', 'x-stainless-os'})
        result, report = self.apply()
        self.assertTrue(report['applied'])
        entry = yaml.safe_load('\n'.join(result))['claude-api-key'][0]
        self.assertEqual(entry['headers'], {'x-custom': 'keep-custom-value'})
        self.assertEqual(entry['native-header-defaults']['User-Agent'], 'claude-cli/2.1.280 (external, cli)')
        self.lines = result
        repeated, second = self.apply()
        self.assertEqual(repeated, result)
        self.assertTrue(second['applied'])

    def test_changed_identity_source_hash_or_explicit_declaration_prevents_migration(self):
        self.identity_source()
        original = list(self.lines)
        self.lines = [line.replace('MacOS', 'Windows') for line in original]
        self.assertFalse(self.apply()[1]['applied'])
        self.lines = original
        with patch.object(core, 'credential_props', return_value={'headers': {'user-agent': 'explicit'}}):
            self.assertFalse(self.apply()[1]['applied'])

    def test_identity_hashes_cannot_authorize_auth_or_custom_headers(self):
        self.result['identity_header_defaults'] = {'authorization': hashlib.sha256(b'anything').hexdigest()}
        self.write()
        self.assertFalse(self.apply()[1]['applied'])


if __name__ == '__main__':
    unittest.main()
