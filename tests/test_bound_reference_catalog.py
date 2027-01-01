import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import browser_inventory as browser
import checkin_bridge as bridge
import site_inventory as policy


class BoundReferenceCatalogTests(unittest.TestCase):
    host = 'fixture.invalid'
    origin = 'https://' + host
    page = origin + '/models'
    binding = 'a' * 64
    account = 'fixture-account'
    fingerprint = hashlib.sha256(account.encode()).hexdigest()[:12]
    site_user = 'b' * 12

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.sites = self.root / 'browser_sites.json'
        self.inventory = self.root / 'site_model_inventory.json'
        self.sites.write_text(json.dumps({self.host: {'page': self.page, 'login_url': self.origin + '/login'}}),
                              encoding='utf-8')

    def collect(self, **extra):
        return browser.collect_logged_in_site(self.host, self.sites, self.inventory,
                                              profile=self.root, current_only=False, allow_login=True,
                                              account_binding=self.binding, **extra)

    def gated(self, *_args, **kwargs):
        self.assertFalse(kwargs['login'])
        kwargs['evidence']['login_gate'] = True
        return []

    def test_verified_binding_automatically_reuses_exact_reference_account(self):
        site = {'id': 'fixture', 'base_url': self.origin, 'login_url': self.origin + '/login', 'login_method': 'passkey'}
        login = dict(ok=True, verified=True, origin=self.origin, account_fingerprint=self.fingerprint,
                     site_user_fingerprint=self.site_user)

        def read_page(*_args, **kwargs):
            self.assertEqual(kwargs['expected_site_user_fingerprint'], self.site_user)
            kwargs['evidence'].update(complete=True, page_count=1, catalog_url=self.page)
            return ['gpt-6-sol']

        with patch.object(policy, 'probe_only', return_value=False), \
                patch.object(browser, 'capture_site', side_effect=self.gated), \
                patch.object(browser, '_current_chrome_models', side_effect=read_page), \
                patch.object(bridge, 'root', return_value=self.root), \
                patch.object(bridge, '_reference_account_choices', return_value=(site, {}, ['other', self.account])), \
                patch.object(bridge, 'select_web_representative', side_effect=lambda *_a, **k: k['account']), \
                patch.object(bridge, 'close_owned_catalog_window', return_value=True) as close, \
                patch.object(bridge, 'login_only_for_host', return_value=login) as run_login:
            self.assertEqual(self.collect(reference_account_fingerprint=self.fingerprint), ['gpt-6-sol'])
            self.assertEqual(run_login.call_args.kwargs['account'], self.account)
            self.assertEqual(self.collect(), ['gpt-6-sol'])
            self.assertEqual(run_login.call_args.kwargs['account'], self.account)
        self.assertEqual(close.call_count, 2)
        for call in close.call_args_list:
            self.assertEqual(call.args, (login, self.page))
        data = json.loads(self.inventory.read_text(encoding='utf-8'))[self.host]['site']
        self.assertEqual(data['browser_model_lists'][self.binding]['site_user_fingerprint'], self.site_user)
        self.assertTrue(data['browser_model_lists'][self.binding]['login_verified'])
        self.assertNotIn('authenticated_listing', data)

    def test_failed_window_close_keeps_existing_inventory(self):
        session = dict(ok=True, verified=True, origin=self.origin, account_fingerprint=self.fingerprint,
                       site_user_fingerprint=self.site_user)
        site = {'id': 'fixture', 'base_url': self.origin, 'login_url': self.origin + '/login', 'login_method': 'passkey'}
        previous = b'{}'
        self.inventory.write_bytes(previous)
        with patch.object(policy, 'probe_only', return_value=False), \
                patch.object(browser, 'capture_site', side_effect=self.gated), \
                patch.object(browser, '_collect_verified_window_catalog', return_value=['gpt-6-sol']), \
                patch.object(bridge, 'root', return_value=self.root), \
                patch.object(bridge, '_reference_account_choices', return_value=(site, {}, [self.account])), \
                patch.object(bridge, 'select_web_representative', return_value=self.account), \
                patch.object(bridge, 'login_only_for_host', return_value=session), \
                patch.object(bridge, 'close_owned_catalog_window', return_value=False) as close:
            with self.assertRaisesRegex(browser.InventoryError, '未能安全关闭'):
                self.collect(reference_account_fingerprint=self.fingerprint)
        self.assertEqual(close.call_count, 1)
        self.assertEqual(close.call_args.args, (session, self.page))
        self.assertEqual(self.inventory.read_bytes(), previous)

    def test_unknown_binding_does_not_start_login_or_write_inventory(self):
        with patch.object(policy, 'probe_only', return_value=False), \
                patch.object(browser, 'capture_site', side_effect=self.gated), \
                patch.object(bridge, 'login_only_for_host') as login:
            with self.assertRaisesRegex(browser.InventoryError, '参考账号绑定'):
                self.collect()
            login.assert_not_called()
        self.assertFalse(self.inventory.exists())
