"""Actual core.main uses the finite verifier and preserves operator files."""
from fixture_generation import generate_fixture
import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from fixture_directories import current_directory, single_directory_batch, write_directories

import yaml

import client_compatibility as binding
import client_compatibility_evidence as evidence
import test_native_messages_generation as messages
from test_client_compatibility_binding import GOOD

core = messages.common.core


class CompatibilityGenerationTests(unittest.TestCase):
    def setUp(self):
        messages.common.NativeGenerationDefaultsTests.setUp(self)
        description = json.loads(self.descriptor.read_text(encoding='utf-8'))
        description['capabilities']['native-messages'] = {'section': 'claude-api-key', 'type': 'bool'}
        schema = description['server_schema']
        schema['config_structs']['ClaudeKey']['native-header-defaults'] = 'map[string]string'
        schema['section_fields']['claude-api-key'].append('native-header-defaults')
        schema['section_field_types']['claude-api-key']['native-header-defaults'] = 'map[string]string'
        self.descriptor.write_text(json.dumps(description), encoding='utf-8')

    def run_main(self, *extra):
        arguments = ['--config', str(self.config), '--accounts', str(self.accounts), '--out', str(self.output),
            '--no-contracts', '--no-vendor-sources', '--no-sites', '--verify-client', 'claude-code',
            '--verify-account-row', '28', '--verify-model', 'gpt-9.1-sol', '--reference-cli', str(self.client)]
        return generate_fixture(core, [*arguments, *extra])

    def prepare_inputs(self):
        self.client = self.base / 'client.exe'
        self.client.write_bytes(b'synthetic-reference-client')
        self.config.write_text('port: 8317\nrequest-retry: 1\napi-keys: [synthetic-local-auth]\n# keep source\n', encoding='utf-8')
        self.accounts.write_text('# physical line\n' * 27 +
             'https://fixture.invalid,synthetic-claude-key,claude\n' +
             'https://fixture.invalid,synthetic-other-key,claude\n', encoding='utf-8')
        # This only establishes Claude availability, never the cross-family pairing.
        write_directories(self.config, (core.SECTION_CLAUDE, 'https://fixture.invalid',
                                        'synthetic-claude-key', ['claude-opus-9-1']))
        self.report = self.output.parent / 'client-compatibility-report.json'

    def test_unverified_placeholder_does_not_start_pairing(self):
        self.prepare_inputs()
        (self.base / 'site_model_inventory.json').write_text('{}', encoding='utf8')
        with patch('client_compatibility_transport.verify_claude_pair') as pair:
            with self.assertRaises(core.InjectorError):
                self.run_main()
            pair.assert_not_called()
        self.assertEqual(json.loads(self.report.read_text())['result']['category'], 'unsupported')
        self.assertFalse(self.output.exists())

    def test_actual_main_applies_model_only_to_proven_credential(self):
        self.prepare_inputs()
        protected = (self.config.read_bytes(), self.accounts.read_bytes())
        captured = []
        def driver(**kw):
            captured.append(kw)
            return copy.deepcopy(GOOD)
        with patch('client_compatibility_transport.verify_claude_pair', side_effect=driver):
            with current_directory(core.SECTION_CLAUDE, 'https://fixture.invalid', 'synthetic-claude-key', ['claude-opus-9-1']):
                self.assertEqual(self.run_main(), 0)
        document = yaml.safe_load(self.output.read_text(encoding='utf-8'))
        entries = {entry['api-key']: entry for entry in document['claude-api-key']}
        self.assertIn('gpt-9.1-sol', {model['name'] for model in entries['synthetic-claude-key']['models']})
        self.assertNotIn('gpt-9.1-sol', {model['name'] for model in entries['synthetic-other-key']['models']})
        self.assertEqual(entries['synthetic-claude-key']['request-retry'], 0)
        self.assertEqual(document['request-retry'], 1)
        self.assertEqual(len(captured), 1)
        self.assertTrue(json.loads(self.report.read_text())['result']['applied'])
        self.assertEqual((self.config.read_bytes(), self.accounts.read_bytes()), protected)

    def test_signed_evidence_restores_same_model_offline_without_new_upstream_calls(self):
        self.prepare_inputs()
        with patch('client_compatibility_transport.verify_claude_pair', return_value=copy.deepcopy(GOOD)):
            with current_directory(core.SECTION_CLAUDE, 'https://fixture.invalid', 'synthetic-claude-key', ['claude-opus-9-1']):
                self.assertEqual(self.run_main(), 0)
        batch = single_directory_batch(self.config, core.SECTION_CLAUDE,
                                       'https://fixture.invalid', 'synthetic-claude-key')
        saved = self.report.read_bytes()
        signature = json.loads(saved)['result']['evidence_hmac_sha256']
        self.assertRegex(signature, r'^[0-9a-f]{64}$')
        self.output.unlink()
        fake_hash = hashlib.sha256(self.client.read_bytes()).hexdigest()
        with patch.object(evidence, 'MEASURED_CLIENT_SHA256', frozenset({fake_hash})), patch(
                'client_compatibility_transport.verify_claude_pair', side_effect=AssertionError('no upstream')):
            code = generate_fixture(core, ['--config', str(self.config), '--accounts', str(self.accounts),
                '--out', str(self.output), '--no-contracts', '--no-vendor-sources', '--no-sites', '--offline',
                '--batch-directory-evidence', str(batch),
                '--client-evidence', str(self.report), '--reference-cli', str(self.client)])
        self.assertEqual(code, 0)
        document = yaml.safe_load(self.output.read_text(encoding='utf-8'))
        entries = {entry['api-key']: entry for entry in document['claude-api-key']}
        self.assertIn('gpt-9.1-sol', {model['name'] for model in entries['synthetic-claude-key']['models']})
        self.assertNotIn('gpt-9.1-sol', {model['name'] for model in entries['synthetic-other-key']['models']})
        self.assertEqual(self.report.read_bytes(), saved)

    def test_direct_failure_writes_secret_free_report_and_no_configuration_or_runtime(self):
        self.prepare_inputs()
        with patch('client_compatibility_transport.verify_claude_pair', return_value={
                 'category': 'direct_capacity_failure', 'complete': False}):
            with self.assertRaises(core.InjectorError):
                with current_directory(core.SECTION_CLAUDE, 'https://fixture.invalid', 'synthetic-claude-key', ['claude-opus-9-1']):
                    self.run_main()
        self.assertTrue(self.report.is_file())
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.output.parent.glob('*.exe')), [])
        saved = self.report.read_text()
        self.assertIn('direct_capacity_failure', saved)
        self.assertNotIn('synthetic-claude-key', saved)
        self.assertNotIn('fixture.invalid', saved)

    def test_offline_and_preview_do_not_call_transport(self):
        self.prepare_inputs()
        with patch('client_compatibility_transport.verify_claude_pair', side_effect=AssertionError('no transport')):
            self.assertEqual(self.run_main('--offline', '--dry-run'), 0)
            self.assertFalse(self.output.parent.exists())
            self.assertEqual(self.run_main('--offline'), 0)
        self.assertEqual(json.loads(self.report.read_text())['result']['category'], 'skipped')
        self.assertTrue(self.output.is_file())

    def test_report_conflict_rejected_before_metadata_refresh(self):
        self.prepare_inputs()
        with self.assertRaises(core.InjectorError):
            self.run_main('--compatibility-report', str(self.accounts))
        core.fetch_catalog.assert_not_called()
        self.assertFalse(self.output.parent.exists())

    def test_reference_verification_reopens_only_selected_closed_account_after_pair(self):
        self.prepare_inputs()
        self.config.write_text('port: 8317\nrequest-retry: 1\napi-keys: [synthetic-local-auth]\n'
            'claude-api-key:\n  - api-key: synthetic-claude-key\n    base-url: https://fixture.invalid\n'
            '    native-messages: true\n    weight: 0 # keep verified reactivation note\n'
            '    models: [{name: claude-opus-9-1}]\n'
            '  - api-key: synthetic-other-key\n    base-url: https://fixture.invalid\n'
            '    native-messages: true\n    weight: 0\n    models: [{name: claude-opus-9-1}]\n', encoding='utf-8')
        with patch('client_compatibility_transport.verify_claude_pair', return_value=copy.deepcopy(GOOD)):
            self.assertEqual(self.run_main(), 0)
        entries = yaml.safe_load(self.output.read_text(encoding='utf-8'))['claude-api-key']
        weights = {entry['api-key']: entry['weight'] for entry in entries}
        self.assertEqual(weights, {'synthetic-claude-key': 1, 'synthetic-other-key': 0})
        self.assertIn('# keep verified reactivation note', self.output.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
