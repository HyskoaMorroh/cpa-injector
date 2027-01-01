import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import model_audit as audit
import probe
import cpa_account_injector as core


class SharedBudget(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'catalog.sqlite3'
        scope = patch.object(probe, '_catalog_probe_db', return_value=self.path)
        scope.start()
        self.addCleanup(scope.stop)
        transport = patch.object(probe, '_request', return_value=(200,b'{"data":[{"id":"gpt-example"}]}',{},'',1))
        self.send = transport.start()
        self.addCleanup(transport.stop)
        self.target = dict(host='catalog.invalid', origin='https://catalog.invalid/v1', section=core.SECTION_CODEX,
                           api_key='fake', headers=(('accept','application/json'),), enabled=True)
        self.entry = {'base-url': self.target['origin'], 'api-key':'fake','headers':{'Accept':'application/json'},
                      'models':[{'name':'gpt-example'}]}

    def run_audit(self, entries, cache):
        return audit.audit_document({core.SECTION_CODEX: entries}, 3, cache=cache, concurrency=1)['rows']

    def collect(self):
        observation = probe.probe_catalog_once(**self.target)
        return audit.seed_catalog_cache([self.target], [observation], core.normalize_base_url)

    def test_same_route_and_cooldown(self):
        cache = self.collect()
        self.assertEqual(len(cache),1)
        self.assertEqual(self.run_audit([self.entry], cache)[0]['status'], 'ok')
        self.assertEqual(self.run_audit([self.entry], {})[0]['status'], 'skipped')
        self.send.assert_called_once()

    def test_boundaries(self):
        cache = self.collect()
        entries = [dict(self.entry, **delta) for delta in ({'api-key':'other'}, {'headers':{}},
                   {'base-url':'https://catalog.invalid/other/v1'}, {'proxy-url':'direct'})]
        self.assertEqual([r['status'] for r in self.run_audit(entries,cache)], ['skipped']*4)
        self.send.assert_called_once()

    def test_no_transfer_between_protocols(self):
        cache = self.collect()
        self.assertFalse(any(key[0]==core.SECTION_CLAUDE for key in cache))
        result = audit.audit_document({core.SECTION_CLAUDE:[self.entry]}, 4, cache=cache)
        self.assertEqual(self.send.call_count, 2)
        self.assertEqual(self.send.call_args.args[4], 4)

    def test_incomplete_not_empty(self):
        self.send.return_value=(200,b'{"data":[],"next_page_token":"more"}',{},'',1)
        cache = self.collect()
        self.assertEqual(cache,{})
        self.assertEqual(self.run_audit([self.entry],cache)[0]['status'],'skipped')
        self.send.assert_called_once()

    def test_empty_directory_is_evidence(self):
        self.send.return_value=(200,b'{"data":[]}',{},'',1)
        cache = self.collect()
        self.assertEqual(self.run_audit([self.entry],cache)[0]['status'],'mismatch')
        self.send.assert_called_once()

    def test_hold_and_rate_limit(self):
        self.send.return_value=(429,b'{}',{'retry-after':'90000'},'',1)
        self.assertEqual(self.collect(),{})
        self.assertEqual(self.run_audit([self.entry],{})[0]['status'],'skipped')
        self.send.assert_called_once()

    def test_strict_path_and_scope(self):
        r = probe.probe_catalog_once(**self.target)
        for delta in ({'origin':'https://catalog.invalid/tenant/v1'},{'api_key':'other'},{'section':'claude-api-key'}):
            self.assertEqual(audit.seed_catalog_cache([{**self.target,**delta}],[r],core.normalize_base_url),{})
        r.models_source = 'https://catalog.invalid/another/models'
        self.assertEqual(audit.seed_catalog_cache([self.target],[r],core.normalize_base_url),{})
