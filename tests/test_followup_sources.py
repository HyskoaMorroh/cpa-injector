import json
import pathlib
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import contracts

LEGACY_SCHEMA = '\n'.join('type ' + name + ' struct {}' for name in
                          ('ClaudeKey', 'CodexKey', 'GeminiKey', 'OpenAICompatibility'))
VENDOR_OLD = json.dumps({'models': [{'slug': 'gpt-8-astra', 'visibility': 'list'}]})
VENDOR_NEW = json.dumps({'models': [{'slug': 'gpt-9-astra', 'visibility': 'list'}]})


class RuntimeSourcePolicyTests(unittest.TestCase):
    def test_fresh_contract_cache_does_not_skip_online_revalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'contracts.json')
            files = {alias: 'cached' for alias in {**contracts.CPA_FILES, **contracts.CPAMP_FILES}}
            files['config_types'] = LEGACY_SCHEMA
            cache.write_text(json.dumps({'fetched_at': time.time(), 'files': files}), encoding='utf-8')
            updated_go = 'package fixture\nconst updated = true\n'
            with mock.patch.object(contracts, '_get', side_effect=lambda url:
                                   LEGACY_SCHEMA if url.endswith('/config_types.go') else
                                   'export const updated = true;' if url.endswith('.ts') else updated_go) as get:
                result, note = contracts.fetch_sources(str(cache))
            self.assertTrue(get.called)
            self.assertEqual(result['claude_request'], updated_go)
            self.assertIn('在线复核', note)
            stored = json.loads(cache.read_text(encoding='utf-8'))
            self.assertEqual(stored['verification_status'], 'verified-online')
            self.assertGreater(stored['online_verified_at'], 0)

    def test_fresh_vendor_cache_does_not_skip_online_revalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'vendors.json')
            cache.write_text(json.dumps({'fetched_at': time.time(), 'files': {'codex_models': VENDOR_OLD}}),
                             encoding='utf-8')
            with mock.patch.object(contracts, 'VENDOR_SOURCES', {'codex_models': contracts.VENDOR_SOURCES['codex_models']}), \
                 mock.patch.object(contracts, '_get', return_value=VENDOR_NEW) as get:
                result, notes = contracts.fetch_vendor_sources(str(cache))
            self.assertTrue(get.called)
            self.assertEqual(result['codex_models'], VENDOR_NEW)
            self.assertIn('在线复核', notes['codex_models'])

    def test_online_failure_never_reads_local_project_fallback(self):
        with mock.patch.object(contracts, '_get', return_value=None), \
             mock.patch.object(contracts, '_from_local_dirs', side_effect=AssertionError('local project read')) as local:
            with self.assertRaises(contracts.ContractError):
                contracts.fetch_sources(None, local_fallback_dirs=('C:/fixture-project',))
        local.assert_not_called()

    def test_offline_partial_snapshot_remains_partial_without_local_projects(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'contracts.json')
            cache.write_text(json.dumps({'fetched_at': time.time(), 'files': {'config_types': LEGACY_SCHEMA}}),
                             encoding='utf-8')
            with mock.patch.object(contracts, '_get') as get, \
                 mock.patch.object(contracts, '_from_local_dirs', side_effect=AssertionError('local project read')) as local:
                result, note = contracts.fetch_sources(str(cache), offline=True,
                                                       local_fallback_dirs=('C:/fixture-project',))
            self.assertNotIn('cpamp_providers', result)
            self.assertIn('本次未在线复核', note)
            self.assertIn('已忽略', note)
            get.assert_not_called()
            local.assert_not_called()

    def test_vendor_missing_snapshot_never_uses_project_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / contracts.VENDOR_SOURCES['codex_models']['path']
            source.parent.mkdir(parents=True)
            source.write_text(VENDOR_NEW, encoding='utf-8')
            with mock.patch.object(contracts, '_get') as get:
                result, notes = contracts.fetch_vendor_sources(offline=True, local_fallback_dirs=(str(root),))
            self.assertEqual(result, {})
            self.assertIn('本次未在线复核', notes['codex_models'])
            self.assertIn('已忽略', notes['codex_models'])
            get.assert_not_called()

    def test_source_outage_preserves_original_last_known_good_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'contracts.json')
            cache.write_text(json.dumps({'fetched_at': time.time(), 'files': {'config_types': LEGACY_SCHEMA}}),
                             encoding='utf-8')
            original = cache.read_bytes()
            with mock.patch.object(contracts, '_get', return_value=None):
                result, note = contracts.fetch_sources(str(cache))
            self.assertEqual(result['config_types'], LEGACY_SCHEMA)
            self.assertIn('本次未在线复核', note)
            self.assertEqual(cache.read_bytes(), original)


class HTTPRevalidationTests(unittest.TestCase):
    def test_begin_refresh_keeps_rate_limit_and_negative_cache(self):
        now = time.time()
        with mock.patch.object(contracts, '_SOURCE_API_CACHE', {
                'positive': (now + 60, b'body', now), 'negative': (now + 60, None, now)}), \
             mock.patch.object(contracts, '_SOURCE_API_BLOCKED_UNTIL', now + 600), \
             mock.patch.object(contracts, '_UNAVAILABLE_SOURCE_HOSTS', {'raw.githubusercontent.com'}):
            contracts.begin_source_refresh()
            self.assertNotIn('positive', contracts._SOURCE_API_CACHE)
            self.assertIn('negative', contracts._SOURCE_API_CACHE)
            self.assertGreater(contracts._SOURCE_API_BLOCKED_UNTIL, now)
            self.assertEqual(contracts._UNAVAILABLE_SOURCE_HOSTS, set())

    def test_etag_304_reuses_body_only_after_online_revalidation(self):
        url = 'https://raw.githubusercontent.com/example/project/main/config.go'
        not_modified = urllib.error.HTTPError(url, 304, 'Not Modified', {}, None)
        with mock.patch.object(contracts, '_SOURCE_HTTP_CACHE', {}), \
             mock.patch('urllib.request.build_opener') as make_opener:
            response = make_opener.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.headers = {'ETag': '"fixture-etag"'}
            response.read.return_value = b'public fixture'
            self.assertEqual(contracts._get_bytes(url, 1), b'public fixture')
            make_opener.return_value.open.side_effect = not_modified
            self.assertEqual(contracts._get_bytes(url, 1), b'public fixture')
            request = make_opener.return_value.open.call_args.args[0]
            self.assertEqual(request.get_header('If-none-match'), '"fixture-etag"')
            self.assertEqual(contracts._SOURCE_HTTP_CACHE[url]['http_status'], 304)
            self.assertGreater(contracts._SOURCE_HTTP_CACHE[url]['online_verified_at'], 0)


if __name__ == '__main__':
    unittest.main()
