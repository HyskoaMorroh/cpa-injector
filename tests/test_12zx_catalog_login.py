import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import browser_inventory as inventory
import checkin_bridge as bridge

ROOT = Path(bridge.__file__).resolve().parent
MAIN = 'https://www.12zx.net'
API = 'https://api.12zx.net'
FINGERPRINT = hashlib.sha256(b'selected').hexdigest()[:12]
USER = '012345abcdef'


class TwelveZxCatalogLoginTest(unittest.TestCase):
    def test_default_recipe_uses_sso_and_keeps_explicit_password_path(self):
        cfg = json.loads((ROOT / 'browser_sites.json').read_text(encoding='utf-8-sig'))['api.12zx.net']
        self.assertEqual(cfg['login_method'], '12zx_sso')
        self.assertEqual(inventory._PORTAL_PAGES['api.12zx.net'], (API + '/pricing', API + '/login'))

    def test_bridge_accepts_only_the_owned_bound_api_return(self):
        recipe = {'id': '12zx', 'base_url': MAIN, 'login_url': MAIN + '/auth', 'login_method': 'passkey'}
        row = {'ApiOrigin': API, 'Api': {'UserSelf': '/api/auth/user'}}
        good = dict(ok=True, verified=True, origin=API, identity_source='12zx_sso',
                    account_fingerprint=FINGERPRINT, site_user_fingerprint=USER,
                    window_handle=123, browser_pid=456)
        with (patch.object(bridge, '_reference_account_choices', return_value=(recipe, row, ['selected'])),
              patch.object(bridge, 'select_web_representative', return_value='selected'),
              patch.object(bridge, '_staged_passkey_reference') as staged,
              patch.object(bridge, '_run_verified_login', return_value=good) as run):
            staged.return_value.__enter__.return_value = ROOT / 'checkin-reference'
            actual = bridge.login_12zx_catalog(ROOT, required_fingerprint=FINGERPRINT)
            self.assertEqual(actual, good)
            self.assertTrue(staged.call_args.kwargs['catalog_12zx'])
            self.assertTrue(run.call_args.kwargs['_cpa_12zx'])
            self.assertTrue(run.call_args.kwargs['keep_windows'])
            self.assertFalse(run.call_args.kwargs['cleanup_leftovers'])

    def test_sso_receipt_requires_api_origin_identity_and_exact_window(self):
        good = dict(ok=True, verified=True, origin=API, identity_source='12zx_sso',
                    account_fingerprint=FINGERPRINT, site_user_fingerprint=USER,
                    window_handle=123, browser_pid=456)
        for invalid in ({'origin': MAIN}, {'window_handle': True}, {'browser_pid': 0},
                        {'account_fingerprint': '123456789abc'}, {'site_user_fingerprint': ''},
                        {'identity_source': 'user_self'}, {'verified': False}):
            with self.subTest(invalid=invalid), patch.object(bridge, 'login_12zx_catalog', return_value=good | invalid),                     patch.object(inventory, '_collect_verified_and_close_window') as collect:
                with self.assertRaises(inventory.InventoryError):
                    inventory._read_12zx_sso_catalog('api.12zx.net', API + '/pricing', API + '/login', ROOT,
                                                     {}, required_account=FINGERPRINT)
                collect.assert_not_called()

    def test_reading_uses_verified_session_and_does_not_infer_protocols(self):
        good = dict(ok=True, verified=True, origin=API, identity_source='12zx_sso',
                    account_fingerprint=FINGERPRINT, site_user_fingerprint=USER,
                    window_handle=123, browser_pid=456)
        evidence = {}
        with patch.object(bridge, 'login_12zx_catalog', return_value=good),                 patch.object(inventory, '_collect_verified_and_close_window', return_value=['model-x']) as collect:
            self.assertEqual(inventory._read_12zx_sso_catalog(
                'api.12zx.net', API + '/pricing', API + '/login', ROOT, evidence), ['model-x'])
        self.assertEqual(collect.call_args.args[3], good)
        self.assertEqual(evidence['endpoint_rows'], [{'name': 'model-x', 'endpoint_types': [], 'available': None}])

    def test_rejects_wrong_page_or_denied_main_before_login(self):
        with patch.object(bridge, 'login_12zx_catalog') as login:
            with self.assertRaises(inventory.InventoryError):
                inventory._read_12zx_sso_catalog('api.12zx.net', API + '/another', API + '/login', ROOT, {})
            with self.assertRaises(inventory.InventoryError):
                inventory._read_12zx_sso_catalog('api.12zx.net', API + '/pricing', API + '/login',
                                                 ROOT, {}, deny_hosts=('www.12zx.net',))
            login.assert_not_called()


if __name__ == '__main__':
    unittest.main()
