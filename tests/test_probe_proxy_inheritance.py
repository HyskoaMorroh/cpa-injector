"""Probe routing follows runtime proxy inheritance without making network calls."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import probe


class ProbeProxyInheritanceTests(unittest.TestCase):
    GLOBAL = 'http://global-user:global-pass@proxy.example:8080'
    ENTRY = 'https://entry-user:p%40ss@proxy.example:8443'
    CHILD = 'http://child-user:p%3Ass@proxy.example:9000'

    def target(self, entry_proxy=..., child_proxy=..., global_proxy=..., *, openai=False):
        entry = {'base-url': 'https://safe.example', 'api-key': 'synthetic-key'}
        document = {}
        if global_proxy is not ...:
            document['proxy-url'] = global_proxy
        if entry_proxy is not ...:
            entry['proxy-url'] = entry_proxy
        if openai:
            child = {'api-key': entry.pop('api-key')}
            if child_proxy is not ...:
                child['proxy-url'] = child_proxy
            entry['api-key-entries'] = [child]
            document[core.SECTION_OPENAI] = [entry]
        else:
            document[core.SECTION_CODEX] = [entry]
        args = SimpleNamespace(probe_all=False, offline=False, dry_run=False,
                               probe=False, probe_site=['safe.example'], probe_identity=False,
                               probe_concurrency=1)
        with patch.object(core, '_load_probe_module', return_value=probe), \
             patch.object(core, 'log'), \
             patch.object(probe, 'probe_many', return_value=[]) as many:
            core._run_probes(args, [], yaml.safe_dump(document).splitlines())
        return many.call_args.args[0][0]

    def test_flat_absent_or_blank_entry_inherits_global(self):
        for value in (..., None, '', ' \t '):
            with self.subTest(value=value):
                self.assertEqual(self.target(value, global_proxy=self.GLOBAL)['proxy_url'], self.GLOBAL)

    def test_blank_child_inherits_entry(self):
        for value in (..., None, '', ' \t '):
            with self.subTest(value=value):
                target = self.target(self.ENTRY, value, self.GLOBAL, openai=True)
                self.assertEqual(target['proxy_url'], self.ENTRY)

    def test_blank_child_and_entry_inherit_global(self):
        for child in (..., None, '', ' \t '):
            for entry in (..., None, '', ' \t '):
                with self.subTest(child=child, entry=entry):
                    self.assertEqual(self.target(entry, child, self.GLOBAL, openai=True)['proxy_url'], self.GLOBAL)

    def test_explicit_child_proxy_preserves_uri_and_beats_entry_global(self):
        self.assertEqual(self.target(self.ENTRY, self.CHILD, self.GLOBAL, openai=True)['proxy_url'], self.CHILD)

    def test_explicit_direct_sentinel_beats_lower_precedence_proxy(self):
        for sentinel in ('direct', 'none', ' DiReCt ', '\tNoNe\t'):
            with self.subTest(sentinel=sentinel):
                self.assertEqual(self.target(self.ENTRY, sentinel, self.GLOBAL, openai=True)['proxy_url'], sentinel)

    def test_no_configured_proxy_is_empty(self):
        self.assertEqual(self.target()['proxy_url'], '')


class ProbeDirectProxyTests(unittest.TestCase):
    def assert_direct(self, request):
        for sentinel in ('direct', 'none', ' DiReCt ', '\tNoNe\t'):
            with self.subTest(sentinel=sentinel):
                with patch.object(probe, '_opener') as opener, \
                     patch.object(probe, '_wait_for_host'), \
                     patch.object(probe, '_HOST_COOLDOWN_UNTIL', {}), \
                     patch.object(probe.urllib.request, 'urlopen', side_effect=AssertionError('network forbidden')):
                    response = opener.return_value.open.return_value.__enter__.return_value
                    response.status = 200
                    response.read.return_value = b'{}'
                    response.headers.items.return_value = []
                    result = request(sentinel)
                    self.assertEqual(result[0], 200)
                    opener.assert_called_once_with('')

    def test_public_request_direct_sentinels_disable_proxy(self):
        self.assert_direct(lambda value: probe._request('https://safe.example', {}, proxy_url=value, enabled=True))

    def test_single_request_direct_sentinels_disable_proxy(self):
        self.assert_direct(lambda value: probe._request_once('https://safe.example', {}, None, value, 1, [], enabled=True))


if __name__ == '__main__':
    unittest.main()
