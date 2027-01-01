import copy
import hashlib
import json
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import client_contracts as clients
import contracts


PROVIDER = '''pub enum WireApi { #[default] Responses, }
pub struct ModelProviderInfo {
    pub base_url: Option<String>,
    pub env_key: Option<String>,
    pub env_http_headers: Option<HashMap<String, String>>,
    pub supports_websockets: bool,
    pub wire_api: WireApi,
}
'''
ENDPOINT = '''export type CustomEndpointApiType = 'chat-completions' | 'responses' | 'messages';
interface _CustomEndpointModelConfig {
 url: string;
 apiType?: CustomEndpointApiType;
 requestHeaders?: Record<string, string>;
 statefulResponses?: boolean;
}
function route() { return '/responses'; }
function messages() { return '/messages'; }
function chat() { return '/chat/completions'; }
'''
MODELS = json.dumps({'models': [
    {'slug': 'gpt-9.2-pro', 'visibility': 'list', 'supported_in_api': True,
     'context_window': 200000, 'display_name': 'Example'},
    {'slug': 'gpt-9.2-internal', 'visibility': 'hide', 'supported_in_api': True},
    {'slug': 'gpt-9.2-noapi', 'visibility': 'list', 'supported_in_api': False},
    {'slug': 'gpt-9.2-unknown', 'supported_in_api': True},
]})
SOURCES = {'codex': {'repo': 'openai/codex', 'ref': 'main', 'files': {
    'codex_provider': 'codex-rs/model-provider-info/src/lib.rs',
    'codex_models': 'codex-rs/models-manager/models.json',
    'codex_version': 'codex-rs/Cargo.toml',
}}}


class ClientFactTests(unittest.TestCase):
    def test_registry_contains_exactly_the_seven_requested_public_projects(self):
        self.assertEqual({s['repo'] for s in clients.SOURCE_REGISTRY.values()}, {
            'router-for-me/CLIProxyAPI', 'cpamp-hq/cpamp',
            'farion1231/cc-switch', 'anthropics/claude-code', 'openai/codex',
            'microsoft/vscode', 'Wei-Shaw/sub2api'})

    def test_explicit_client_protocol_and_provider_fields_are_extracted(self):
        facts = clients.extract_client_facts({'codex_provider': PROVIDER,
                                              'vscode_custom_endpoint': ENDPOINT})
        self.assertEqual(facts['codex']['wire_apis'], ['responses'])
        self.assertIn('env_http_headers', facts['codex']['provider_parameters'])
        self.assertEqual(facts['vscode']['api_types'], ['chat-completions', 'messages', 'responses'])
        self.assertIn('requestHeaders', facts['vscode']['configuration_parameters'])
        self.assertNotIn('TLS_equivalent', json.dumps(facts))

    def test_unknown_text_and_changelog_do_not_create_routable_models(self):
        facts = clients.extract_client_facts({'unknown': 'gpt-99.0-test claude-opus-99-0',
                                              'claude_changelog': '## 2.2.0\nAdded claude-opus-99-0'})
        result = clients.supplement_model_catalog({}, {'facts': facts})
        self.assertEqual(result, {})

    def test_supplement_only_uses_explicit_listed_api_models_without_mutating_input(self):
        original = {'codex-pro': [{'id': 'gpt-9.1', 'owned_by': 'custom', 'extra': [1]}]}
        saved = copy.deepcopy(original)
        facts = clients.extract_client_facts({'codex_models': MODELS})
        result = clients.supplement_model_catalog(original, {'facts': facts})
        self.assertEqual(original, saved)
        self.assertEqual([m['id'] for m in result['codex-pro']], ['gpt-9.1', 'gpt-9.2-pro'])
        self.assertEqual(result['codex-pro'][1]['context_length'], 200000)
        self.assertEqual(result['codex-pro'][0], original['codex-pro'][0])
        self.assertEqual(clients.supplement_model_catalog(result, {'facts': facts}), result)

    def test_models_already_present_in_another_catalogue_group_are_preserved(self):
        original = {'another': [{'id': 'gpt-9.2-pro', 'context_length': 42}]}
        facts = clients.extract_client_facts({'codex_models': MODELS})
        self.assertEqual(clients.supplement_model_catalog(original, {'facts': facts}), original)

    def test_body_fields_and_session_headers_are_reported_as_names_only(self):
        source = '''let req = ResponsesApiRequest { input: input, tools: tools,
            parallel_tool_calls: true, include: vec![] };
            const HEADER: &str = "x-codex-turn-state";
            headers.insert("x-client-request-id", dynamic_value);'''
        facts = clients.extract_client_facts({'codex_request': source})['codex']
        self.assertIn('parallel_tool_calls', facts['request_parameters'])
        self.assertIn('x-codex-turn-state', facts['dynamic_header_names'])
        self.assertNotIn('header_values', facts)

    def test_unrelated_rust_fields_do_not_become_request_parameters(self):
        facts = clients.extract_client_facts({'codex_request': 'struct Unrelated { input: String, tools: Vec<()> }'})
        self.assertEqual(facts['codex']['request_parameters'], [])


class ClientSourceCacheTests(unittest.TestCase):
    def get_fixture(self, url, timeout=25):
        if url.endswith('/models.json'):
            return MODELS
        if url.endswith('/Cargo.toml'):
            return '[workspace.package]\nversion = "0.155.1"\n'
        return PROVIDER

    def test_online_facts_have_origin_hash_version_and_no_full_source_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'client-contracts-cache.json')
            with mock.patch.object(contracts, '_get', side_effect=self.get_fixture) as get:
                result = clients.refresh_client_contracts(cache, source_overrides=SOURCES)
            get.assert_called()
            project = result['projects']['codex']
            self.assertEqual(project['version'], '0.155.1')
            record = project['files']['codex_provider']
            self.assertEqual(record['sha256'], hashlib.sha256(PROVIDER.encode()).hexdigest())
            self.assertEqual(record['status'], 'online')
            self.assertTrue(record['source_url'].startswith('https://raw.githubusercontent.com/openai/codex/'))
            self.assertNotIn('text', record)
            self.assertIn('base_url', result['facts']['codex']['provider_parameters'])
            self.assertLess(len(record['evidence']), 9)
            self.assertIn('schema_version', json.loads(cache.read_text(encoding='utf-8')))

    def test_offline_uses_public_snapshot_without_network_or_repository_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'client-contracts-cache.json')
            with mock.patch.object(contracts, '_get', side_effect=self.get_fixture):
                clients.refresh_client_contracts(cache, source_overrides=SOURCES)
            with mock.patch.object(contracts, '_get', side_effect=AssertionError('network forbidden')):
                result = clients.refresh_client_contracts(cache, offline=True, source_overrides=SOURCES)
            record = result['projects']['codex']['files']['codex_provider']
            self.assertEqual(record['status'], 'cache')
            self.assertEqual(record['verification_status'], 'not-verified-this-run')
            self.assertEqual(result['facts']['codex']['wire_apis'], ['responses'])

    def test_online_revalidates_even_a_just_written_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'cache.json')
            with mock.patch.object(contracts, '_get', side_effect=self.get_fixture):
                clients.refresh_client_contracts(cache, source_overrides=SOURCES)
            with mock.patch.object(contracts, '_get', side_effect=self.get_fixture) as get:
                clients.refresh_client_contracts(cache, source_overrides=SOURCES)
            self.assertEqual(get.call_count, len(SOURCES['codex']['files']))

    def test_failure_keeps_stale_facts_and_reports_fetch_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'client-contracts-cache.json')
            with mock.patch.object(contracts, '_get', side_effect=self.get_fixture):
                clients.refresh_client_contracts(cache, source_overrides=SOURCES)
            blob = json.loads(cache.read_text(encoding='utf-8'))
            for record in blob['projects']['codex']['files'].values():
                record['fetched_at'] = 1
            cache.write_text(json.dumps(blob), encoding='utf-8')
            with mock.patch.object(contracts, '_get', return_value=None):
                result = clients.refresh_client_contracts(cache, source_overrides=SOURCES)
            self.assertEqual(result['projects']['codex']['files']['codex_provider']['status'], 'stale-cache')
            self.assertTrue(result['errors'])
            self.assertIn('base_url', result['facts']['codex']['provider_parameters'])

    def test_frozen_public_snapshot_is_used_as_last_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = pathlib.Path(tmp, 'bundle')
            bundle.mkdir()
            with mock.patch.object(contracts, '_get', side_effect=self.get_fixture):
                clients.refresh_client_contracts(bundle / 'client-contracts-cache.json', source_overrides=SOURCES)
            with mock.patch.object(sys, '_MEIPASS', str(bundle), create=True), \
                 mock.patch.object(contracts, '_get', side_effect=AssertionError('network forbidden')):
                result = clients.refresh_client_contracts(pathlib.Path(tmp, 'missing.json'), offline=True,
                                                           source_overrides=SOURCES)
            self.assertEqual(result['projects']['codex']['files']['codex_provider']['status'], 'bundled-cache')

    def test_invalid_source_override_is_rejected_before_fetching(self):
        with mock.patch.object(contracts, '_get') as get:
            with self.assertRaises(ValueError):
                clients.refresh_client_contracts(None, source_overrides={
                    'codex': {'repo': 'https://secret@example.invalid', 'files': {'x': '../accounts.txt'}}})
        get.assert_not_called()

    def test_malformed_cache_is_not_treated_as_a_fact(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'cache.json')
            cache.write_text('[]', encoding='utf-8')
            with mock.patch.object(contracts, '_get', side_effect=AssertionError('network forbidden')):
                result = clients.refresh_client_contracts(cache, offline=True, source_overrides=SOURCES)
            self.assertFalse(result['facts'])
            self.assertTrue(result['errors'])

    def test_cached_source_identity_must_match_registered_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'cache.json')
            with mock.patch.object(contracts, '_get', side_effect=self.get_fixture):
                clients.refresh_client_contracts(cache, source_overrides=SOURCES)
            blob = json.loads(cache.read_text(encoding='utf-8'))
            blob['projects']['codex']['repo'] = 'untrusted/project'
            cache.write_text(json.dumps(blob), encoding='utf-8')
            result = clients.refresh_client_contracts(cache, offline=True, source_overrides=SOURCES)
            self.assertFalse(result['facts'])

    def test_api_backoff_reset_is_exposed_without_retrying_in_offline_mode(self):
        with mock.patch.object(contracts, '_SOURCE_API_BLOCKED_UNTIL', 1793190000.0):
            result = clients.refresh_client_contracts(None, offline=True, source_overrides=SOURCES)
        self.assertEqual(result['github_api_blocked_until'], 1793190000.0)


if __name__ == '__main__':
    unittest.main()
