import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import browser_inventory as browser


API = 'https://api.12zx.net'


def plan():
    return {'success': True, 'data': [{'model_name': 'sample-1'}, {'model_name': 'sample-10'}]}


def table(first='sample-1', second='sample-10'):
    return [[ [{'text': '模型标识'}, {'text': '厂商与能力'}, {'text': '价格 （ USD ）'}],
              [{'text': first + ' 热门 按 Token ' + first}, {'text': 'OpenAI'}, {'text': '按量'}],
              [{'text': second + ' 按 Token'}, {'text': 'Google'}, {'text': '按量'}] ]]


class ReadonlyPricingTests(unittest.TestCase):
    def test_registered_directories_are_same_origin(self):
        recipes = browser._load_sites(Path(browser.__file__).with_name('browser_sites.json'))
        for host, route in [('api.12zx.net', '/login'), ('ultrarouter.org', '/sign-in')]:
            cfg = recipes[host]
            self.assertEqual(cfg['page'], 'https://' + host + '/pricing')
            self.assertEqual(cfg['login_url'], 'https://' + host + route)
            self.assertIs(cfg['login_required'], True)
            self.assertNotIn('login_host', cfg)

    def test_12zx_model_names_have_no_inferred_endpoints(self):
        rows = browser._price_board_rows(plan())
        self.assertEqual([r['name'] for r in rows], ['sample-1', 'sample-10'])
        self.assertEqual([r['endpoint_types'] for r in rows], [[], []])
        self.assertIsNone(browser._pricing_rows(plan()))

    def test_12zx_does_not_accept_partial_or_duplicate_rows(self):
        for bad in [dict(plan(), success=1), dict(plan(), total=3), dict(plan(), has_more=True),
                    dict(plan(), next='2'), dict(plan(), data=[]), dict(plan(), data=[None]),
                    dict(plan(), data=[{'model_name': 'a'}, {'model_name': 'a'}]),
                    dict(plan(), data=[{'model_name': ' sample-1'}]),
                    dict(plan(), data=[{'model_name': 'sample-1', 'supported_endpoint_types': 'bad'}])]:
            with self.subTest(bad=bad):
                self.assertIsNone(browser._price_board_rows(bad))

    def test_12zx_counts_table_rows_not_duplicate_badges(self):
        rows = browser._price_board_rows(plan())
        check = browser._price_board_matches
        self.assertTrue(check(rows, table(), '命中数据：2 / 2'))
        for grid, counter in [(table(), '命中数据：2 / 3'), (table(), ''), (table(), '命中数据：1 / 1'),
                              (table('sample-10'), '命中数据：2 / 2'), (table('sample'), '命中数据：2 / 2'),
                              (table('unlisted'), '命中数据：2 / 2'), (table() * 2, '命中数据：2 / 2')]:
            self.assertFalse(check(rows, grid, counter))

    def test_visible_board_requires_exact_https_page_and_no_next_page(self):
        page = Mock(url=API + '/pricing')
        page.locator.return_value.inner_text.return_value = '命中数据：2 / 2'
        page.locator.return_value.count.return_value = 0
        page.evaluate.return_value = table()
        rows = browser._price_board_rows(plan())
        self.assertTrue(browser._visible_price_board(page, rows))
        page.locator.return_value.count.return_value = 1
        self.assertFalse(browser._visible_price_board(page, rows))
        page.locator.return_value.count.return_value = 0
        for route in ('/login', '/pricing?filter=one', '/pricing#/login', '/pricing-other'):
            page.url = API + route
            self.assertFalse(browser._visible_price_board(page, rows))
        page.url = API + '.invalid/pricing'
        self.assertFalse(browser._visible_price_board(page, rows))


class CatalogWindowTests(unittest.TestCase):
    def test_maximize_delayed_chrome_placement_retry_is_bound_to_same_window(self):
        for returned_id in (11, 12):
            with self.subTest(returned_id=returned_id):
                page = Mock()
                cdp = page.context.new_cdp_session.return_value
                calls, clock = [], [0.0]
                def respond(method, args=None):
                    if method == 'Browser.getWindowForTarget':
                        return {'windowId': returned_id if calls else 11, 'bounds': {'windowState': 'normal'}}
                    self.assertEqual(args['windowId'], 11)
                    if method == 'Browser.setWindowBounds':
                        calls.append(args)
                    return {'bounds': {'windowState': 'maximized' if len(calls) == 2 else 'normal'}}
                cdp.send.side_effect = respond
                page.wait_for_timeout.side_effect = lambda ms: clock.__setitem__(0, clock[0] + ms / 1000)
                with patch.object(browser.time, 'monotonic', side_effect=lambda: clock[0]):
                    if returned_id == 11:
                        browser._ensure_chrome_maximized(page, timeout_ms=1000)
                        self.assertEqual(len(calls), 2)
                    else:
                        with self.assertRaisesRegex(browser.InventoryError, '窗口已变化'):
                            browser._ensure_chrome_maximized(page, timeout_ms=1000)
                        self.assertEqual(len(calls), 1)
                cdp.detach.assert_called_once()

    def test_ccll_discovers_disabled_continue_and_rechecks_before_submit(self):
        source = Path(browser.__file__).with_name('chrome_current_inventory.ps1').read_text(encoding='utf-8-sig')
        discover = source.split('$submit = @($fields | Where-Object {', 1)[1].split('if ($submit.Count)', 1)[0]
        self.assertNotIn('IsEnabled', discover)
        self.assertIn('Continue', discover)
        self.assertIn('IsOffscreen', discover)
        submit = source.split('if ($passwordSuggestionSelected -and', 1)[1].split('$passwordSubmitted = $true', 1)[0]
        for check in ('$submit[0].Current.IsEnabled', 'GetForegroundWindow() -eq $owned',
                      '-ieq $SiteAccount', '(Address $window) -ceq $observedAddress'):
            self.assertIn(check, submit)
        self.assertEqual(submit.count('.Invoke()'), 1)
