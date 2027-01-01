import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import browser_inventory as browser
import cpa_account_injector as core
import site_inventory as policy
import probe


class WebOnlyTests(unittest.TestCase):
    owner = 'api.facai.cloudns.org'
    web = 'ai.facai.cloudns.org'
    recipes = Path(core.__file__).with_name('browser_sites.json')

    @patch("probe.WEBSITE_HISTORY_ONLY", frozenset())  # Exercise the explicitly authorized web-only path.
    def test_web_only(self):
        for host in (self.owner, self.web):
            self.assertFalse(probe.probe_allowed('https://' + host)[0])
        cmd = ['--read-site-models', self.owner, '--browser-login']
        with patch.object(browser, 'collect_logged_in_site', return_value=['test-model']) as capture:
            self.assertEqual(core.main(cmd), 0)
            capture.assert_called_once()
            self.assertTrue(capture.call_args.kwargs['require_authenticated'])
            self.assertEqual(capture.call_args.args[0], self.owner)
            with patch.object(core, 'read_probe_deny', return_value=({self.web}, '')):
                with self.assertRaises(core.InjectorError):
                    core.main(cmd)
            self.assertEqual(core.main(cmd[:-1]), 0)
            capture.assert_called_once()

    def test_web_only_never_enters_network_classification(self):
        sites = browser._load_sites(self.recipes)
        args = SimpleNamespace(browser_inventory=True, browser_login=True, probe_all=True)
        with patch.object(policy, 'classify_site_platform', side_effect=AssertionError('forbidden classification')):
            core._classify_site_platforms(args, {self.owner: {'https://' + self.owner}},
                                          {h: sites[h] for h in (self.web, self.owner)}, policy)
        for host in (self.owner, self.web):
            with patch('sub2api_detection.inspect_sub2api', side_effect=AssertionError('unexpected network')):
                result = policy.classify_site_platform('https://' + host, enabled=True, allow_network=True)
                self.assertEqual(result['reason'], 'probe_denied')

    @patch("probe.WEBSITE_HISTORY_ONLY", frozenset())  # Exercise the explicitly authorized web-only path.
    def test_web_only_skips_anonymous_catalog(self):
        with patch.object(browser, 'capture_site', side_effect=AssertionError('unexpected anonymous catalog')), \
             patch.object(browser, '_read_oauth_catalog', side_effect=browser.InventoryError('login reached')) as login:
            with self.assertRaisesRegex(browser.InventoryError, 'login reached'):
                browser.collect_logged_in_site(self.owner, self.recipes, 'unused.json', current_only=False,
                                               allow_login=True, require_authenticated=True)
            login.assert_called_once()

    @patch("probe.WEBSITE_HISTORY_ONLY", frozenset())  # Exercise the explicitly authorized web-only path.
    def test_one_login(self):
        sites = browser._load_sites(self.recipes)
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(self.recipes), browser_login=True,
                               site_inventory='unused.json', refresh_site_inventory=True)
        def capture_site(host, *call_args, **kwargs):
            kwargs['evidence'].update(source_kind='website_session', login_verified=True,
                                      complete=True, page_count=1)
            return ['test-model']
        with patch.object(core,'_classify_site_platforms'), patch.object(core,'SITE_MODEL_SOURCE_RECIPES',{}), patch.object(browser,'_load_sites',return_value={k:sites[k] for k in (self.web,self.owner)}), patch.object(browser,'collect_logged_in_site',side_effect=capture_site) as capture:
            core._refresh_browser_inventory(args)
            capture.assert_called_once()
            self.assertEqual(capture.call_args.args[0],self.owner)
            self.assertTrue(core.BROWSER_INVENTORY_STATUS[self.owner]['login_verified'])
            self.assertEqual(core.BROWSER_INVENTORY_STATUS[self.owner]['source_kind'], 'website_session')
            args.browser_site = [self.web]
            core._refresh_browser_inventory(args)
            self.assertEqual(capture.call_args.args[0], self.web)

    def test_provenance(self):
        event = dict(host=self.owner, source='https://'+self.web+'/pricing', mode='browser', status='captured',
                     source_kind='website_public',login_verified=False, complete=True, page_count=1,
                     observed_at='2026-12-16T09:00:00Z', models=['a','a','b'])
        with patch.object(core,'SITE_MODEL_INVENTORY',{}), patch.object(core,'MODEL_GENERATION_STARTED_AT',0), patch.object(core,'SITE_MODEL_SOURCE_RECIPES',{self.owner:{'login_required':True}}):
            rows=core._capture_pre_rules_evidence([event,dict(event,source_kind='website_session',login_verified=True),dict(event,complete=False),dict(event,host='other.example')],None)['website']
            self.assertEqual([row['eligible_for_online_union'] for row in rows],[False,True,False,False])
            self.assertEqual(rows[0]['models'],['a','b'])

    def test_requested_login_refresh_fails_for_required_hosts_not_captured_this_run(self):
        args = SimpleNamespace(browser_login=True, refresh_site_inventory=True)
        status = {'status': 'skipped', 'reason': 'missing_same_origin_catalog_recipe'}
        with patch.object(core, 'BROWSER_INVENTORY_REQUIRED_HOSTS', {'missing.example'}), \
             patch.object(core, 'BROWSER_INVENTORY_STATUS', {'missing.example': status}), \
             patch.object(core, 'BROWSER_INVENTORY_FAILURES', {}):
            acceptance = core._website_collection_acceptance(args, [{
                'host': 'linuxdo.example', 'eligible_for_current_run': True,
                'status': 'captured', 'source_kind': 'website_session',
                'login_verified': True, 'complete': True, 'page_count': 1,
            }])
        self.assertEqual(acceptance['status'], 'failed')
        self.assertEqual(acceptance['failed_hosts'], ['missing.example'])
        self.assertEqual(acceptance['failure_count'], 1)

    def test_requested_login_refresh_requires_a_current_complete_authenticated_receipt(self):
        args = SimpleNamespace(browser_login=True, refresh_site_inventory=True)
        status = {'status': 'captured', 'login_required': True}
        incomplete = [{'host': self.owner, 'source': 'https://'+self.web+'/pricing',
                       'source_kind': 'website_session', 'login_verified': True,
                       'complete': False, 'page_count': 1}]
        with patch.object(core, 'BROWSER_INVENTORY_REQUIRED_HOSTS', {self.owner}), \
             patch.object(core, 'BROWSER_INVENTORY_STATUS', {self.owner: status}), \
             patch.object(core, 'BROWSER_INVENTORY_FAILURES', {}), \
             patch.object(core, 'SITE_MODEL_SOURCE_RECIPES', {self.owner: {'login_required': True}}):
            acceptance = core._website_collection_acceptance(args, incomplete)
        self.assertEqual(acceptance['status'], 'failed')
        self.assertEqual(acceptance['failed_hosts'], [self.owner])

    def test_requested_login_refresh_rejects_public_catalog_without_current_login(self):
        args = SimpleNamespace(browser_login=True, refresh_site_inventory=True)
        status = {'status': 'captured', 'login_required': True}
        public = [{'host': self.owner, 'source': 'https://'+self.web+'/models',
                   'source_kind': 'website_public', 'login_verified': False,
                   'complete': True, 'page_count': 1, 'status': 'captured',
                   'eligible_for_current_run': True}]
        with patch.object(core, 'BROWSER_INVENTORY_REQUIRED_HOSTS', {self.owner}), \
             patch.object(core, 'BROWSER_INVENTORY_STATUS', {self.owner: status}), \
             patch.object(core, 'BROWSER_INVENTORY_FAILURES', {}):
            acceptance = core._website_collection_acceptance(args, public)
        self.assertEqual(acceptance['status'], 'failed')
        self.assertEqual(acceptance['failed_hosts'], [self.owner])

    def test_requested_login_refresh_passes_only_on_current_complete_authenticated_receipt(self):
        args = SimpleNamespace(browser_login=True, refresh_site_inventory=True)
        status = {'status': 'captured', 'login_required': True}
        receipt = [{'host': self.owner, 'source': 'https://'+self.web+'/pricing',
                    'source_kind': 'website_session', 'login_verified': True,
                    'complete': True, 'page_count': 1, 'status': 'captured',
                    'eligible_for_current_run': True}]
        with patch.object(core, 'BROWSER_INVENTORY_REQUIRED_HOSTS', {self.owner}), \
             patch.object(core, 'BROWSER_INVENTORY_STATUS', {self.owner: status}), \
             patch.object(core, 'BROWSER_INVENTORY_FAILURES', {}), \
             patch.object(core, 'SITE_MODEL_SOURCE_RECIPES', {self.owner: {'login_required': True}}):
            acceptance = core._website_collection_acceptance(args, receipt)
        self.assertEqual(acceptance['status'], 'passed')
        self.assertEqual(acceptance['captured_hosts'], [self.owner])
        core._enforce_website_collection_acceptance(acceptance)

    def test_failed_requested_collection_gate_blocks_formal_write(self):
        acceptance = {'requested': True, 'status': 'failed', 'complete': False,
                      'failure_count': 1, 'failed_hosts': [self.owner]}
        with self.assertRaisesRegex(core.InjectorError, self.owner):
            core._enforce_website_collection_acceptance(acceptance)

    def test_collection_gate_allows_nonrequested_runs(self):
        core._enforce_website_collection_acceptance({
            'requested': False, 'status': 'not_requested', 'complete': None, 'failed_hosts': []})

    def test_requested_login_refresh_automatically_requires_pre_rules_evidence(self):
        args = SimpleNamespace(dry_run=False, pre_rules_evidence=False, browser_login=True,
                               refresh_site_inventory=True, offline=False)
        self.assertTrue(core._pre_rules_evidence_requested(args))
        args.offline = True
        self.assertTrue(core._pre_rules_evidence_requested(args))
        args.offline = False
        args.dry_run = True
        self.assertFalse(core._pre_rules_evidence_requested(args))

    def test_sub2api_is_exempt_but_linuxdo_web_login_is_required(self):
        args = SimpleNamespace(browser_login=True, refresh_site_inventory=True)
        with patch.object(core, 'BROWSER_INVENTORY_REQUIRED_HOSTS', {'linuxdo.example'}), \
             patch.object(core, 'BROWSER_INVENTORY_STATUS', {
                 'sub2api.example': {'status': 'skipped', 'reason': 'sub2api_api_only'},
                  'linuxdo.example': {'status': 'captured', 'complete': True, 'login_verified': True},
             }), \
             patch.object(core, 'BROWSER_INVENTORY_FAILURES', {}):
            acceptance = core._website_collection_acceptance(args, [{
                'host': 'linuxdo.example', 'eligible_for_current_run': True,
                'status': 'captured', 'source_kind': 'website_session',
                'login_verified': True, 'complete': True, 'page_count': 1,
            }])
        self.assertEqual(acceptance['status'], 'passed')
        self.assertEqual(acceptance['required_hosts'], ['linuxdo.example'])
