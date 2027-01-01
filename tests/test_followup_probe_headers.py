import json
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import probe


class ProbeAuthenticationHeadersTests(unittest.TestCase):
    def capture_models(self, section, origin='https://fixture.example', headers=None, key='dummy-key'):
        calls = []
        def request(url, hdr, *args, **kwargs):
            calls.append(dict(hdr))
            return 200, json.dumps({'data': [{'id': 'fixture-model'}]}).encode(), {}, '', 0
        with mock.patch.object(probe, '_request', side_effect=request):
            probe.probe_models(origin, key, headers=headers, section=section, enabled=True)
        return calls[0]

    def test_codex_uses_only_bearer_authentication(self):
        headers = self.capture_models('codex-api-key')
        self.assertEqual(headers['authorization'], 'Bearer dummy-key')
        self.assertNotIn('x-api-key', headers)
        self.assertNotIn('x-goog-api-key', headers)

    def test_third_party_claude_matches_cpa_bearer_authentication(self):
        headers = self.capture_models('claude-api-key')
        self.assertEqual(headers['authorization'], 'Bearer dummy-key')
        self.assertNotIn('x-api-key', headers)

    def test_directory_requests_plain_json_without_mutating_client_headers(self):
        configured = {'Accept-Encoding': 'gzip, deflate, br, zstd', 'X-Route': 'claude'}
        headers = self.capture_models('claude-api-key', headers=configured)
        self.assertEqual(headers['accept-encoding'], 'identity')
        self.assertEqual(headers['x-route'], 'claude')
        self.assertEqual(configured['Accept-Encoding'], 'gzip, deflate, br, zstd')

    def test_first_party_claude_api_key_uses_x_api_key(self):
        headers = self.capture_models('claude-api-key', 'https://api.anthropic.com:443')
        self.assertEqual(headers['x-api-key'], 'dummy-key')
        self.assertNotIn('authorization', headers)

    def test_non_default_port_does_not_select_first_party_claude_rule(self):
        headers = self.capture_models('claude-api-key', 'https://api.anthropic.com:8443')
        self.assertIn('authorization', headers)
        self.assertNotIn('x-api-key', headers)

    def test_gemini_uses_x_goog_api_key(self):
        headers = self.capture_models('gemini-api-key')
        self.assertEqual(headers['x-goog-api-key'], 'dummy-key')
        self.assertNotIn('authorization', headers)
        self.assertNotIn('x-api-key', headers)

    def test_explicit_auth_header_replaces_the_section_default_case_insensitively(self):
        headers = self.capture_models('codex-api-key', headers={'X-API-Key': 'explicit-dummy', 'X-Route': 'r'})
        self.assertEqual(headers['x-api-key'], 'explicit-dummy')
        self.assertEqual(headers['x-route'], 'r')
        self.assertNotIn('authorization', headers)

    def test_explicit_multiple_auth_headers_are_preserved_as_requested(self):
        headers = self.capture_models('codex-api-key', headers={
            'Authorization': 'Bearer explicit', 'X-API-Key': 'explicit'})
        self.assertEqual(headers['authorization'], 'Bearer explicit')
        self.assertEqual(headers['x-api-key'], 'explicit')

    def test_gateway_authentication_does_not_depend_on_key_prefix(self):
        normal = self.capture_models('claude-api-key', key='dummy-key')
        oauth_shaped = self.capture_models('claude-api-key', key='sk-ant-oat-dummy-offline')
        self.assertEqual(set(normal), set(oauth_shaped))
        self.assertIn('authorization', oauth_shaped)

    def test_identity_requests_do_not_overwrite_explicit_authentication(self):
        calls = []
        def request(url, headers, *args, **kwargs):
            calls.append(dict(headers))
            return 200, b'{}', {}, '', 0
        with mock.patch.object(probe, '_request', side_effect=request), mock.patch.object(probe.time, 'sleep'):
            probe.probe_client_identity('https://fixture.example', 'dummy-key', 'claude-fixture',
                                        [('X-API-Key', 'explicit-dummy')], enabled=True)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(h.get('x-api-key') == 'explicit-dummy' for h in calls))
        self.assertTrue(all('authorization' not in h for h in calls))

    def test_site_passes_the_section_to_the_existing_model_probe(self):
        with mock.patch.object(probe, 'probe_models', return_value=(['fixture'], 200, '/v1/models', '')) as models:
            probe.probe_site('fixture.example', 'gemini-api-key', 'https://fixture.example', 'dummy-key', enabled=True)
        self.assertEqual(models.call_args.kwargs['section'], 'gemini-api-key')


if __name__ == '__main__':
    unittest.main()
