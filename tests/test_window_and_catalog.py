import unittest
from unittest.mock import Mock, patch
import browser_inventory as browser
import cpa_account_injector as core


class WindowAndCatalog(unittest.TestCase):
    def test_maximize_rechecks_current_window_and_preserves_errors(self):
        for initial in ('normal', 'minimized', 'fullscreen', 'maximized'):
            with self.subTest(initial=initial):
                page = Mock()
                session = page.context.new_cdp_session.return_value
                states = [initial]
                def send(method, args=None):
                    if method == 'Browser.getWindowForTarget':
                        return {'windowId': 42, 'bounds': {'windowState': states[-1]}}
                    self.assertEqual(args['windowId'], 42)
                    if method == 'Browser.setWindowBounds':
                        states.append(args['bounds']['windowState'])
                    return {'bounds': {'windowState': states[-1]}}
                session.send.side_effect = send
                session.detach.side_effect = ValueError('fixture detach')
                browser._ensure_chrome_maximized(page)
                self.assertEqual(states[-1], 'maximized')
                if initial in ('minimized', 'fullscreen'):
                    self.assertEqual(states[1], 'normal')
                if initial == 'maximized':
                    self.assertEqual(len(states), 1)
                session.detach.assert_called_once()
        session.send.side_effect = RuntimeError('fixture failure')
        with self.assertRaises(browser.InventoryError) as err:
            browser._ensure_chrome_maximized(page)
        self.assertIsInstance(err.exception.__cause__, RuntimeError)

    def test_unconfirmed_maximize_aborts(self):
        page = Mock()
        session = page.context.new_cdp_session.return_value
        session.send.return_value = {'windowId': 7, 'bounds': {'windowState': 'normal'}}
        with self.assertRaisesRegex(browser.InventoryError, '最大化'):
            browser._ensure_chrome_maximized(page, timeout_ms=0)

    def test_public_page_and_union_use_identical_evidence(self):
        host = 'catalog.example'
        url = 'https://' + host + '/pricing'
        template = {'page': url, 'login_required': True, 'platform_type': 'other'}
        for path, cfg, pages, models, complete, expected in (
            ('?page=2', {}, 2, ['gpt-5.5'], True, True),
            ('', {}, 1, [], True, False),
            ('', {}, 0, ['a'], True, False),
            ('', {}, 2, ['a'], False, False),
            ('/other', {}, 1, ['a'], True, False),
            ('#/login', {}, 1, ['a'], True, False),
            ('', {'platform_type':'linuxdo'}, 1, ['a'], True, False),
            ('', {'platform_type':'sub2api'}, 1, ['a'], True, False),
            ('', {'login_host': 'alias.example'}, 1, ['a'], True, False),
        ):
            recipe = {**template, **cfg}
            event = dict(host=host, source=url+path, mode='browser', status='captured',
                         source_kind='website_public', login_verified=False, complete=complete,
                         page_count=pages, observed_at='2026-12-16T09:00:00Z', models=models, visible_directory=True)
            with self.subTest(path=path, cfg=cfg, pages=pages), patch.object(core, 'MODEL_GENERATION_STARTED_AT', 0), patch.object(core, 'SITE_MODEL_SOURCE_RECIPES', {host:recipe}):
                self.assertEqual(browser.visible_public_directory(host, recipe, url+path, models, pages, True, complete), expected)
                row = core._capture_pre_rules_evidence([event], None)['website'][0]
                self.assertEqual(row['eligible_for_online_union'], expected)
                self.assertFalse(row['login_verified'])
