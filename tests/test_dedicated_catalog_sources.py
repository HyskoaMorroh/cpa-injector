import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree as ET

import browser_inventory as browser
import cpa_account_injector as core
import operator_listing
import site_docs
import site_inventory as policy


class DedicatedScreenshots(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.host = 'screenshot.test'
        self.recipe = dict(platform_type='linuxdo', login_method='linuxdo', model_source='operator_listing',
                           linuxdo_screenshot_only=True, page='https://' + self.host + '/pricing')
        self.sites = self.root / 'sites.json'
        self.sites.write_text(json.dumps({self.host: self.recipe}), encoding='utf8')
        self.inv = self.root / 'inventory.json'
        self.old = json.dumps({self.host: {'site': {'operator_listing': {'models': ['stale-model'],
                               'complete': True, 'fetched_at': '2025-01-01', 'source': 'old'}}}}).encode()
        self.inv.write_bytes(self.old)

    def invoke(self, flags, evidence):
        opts = ['--site', self.host, '--sites', str(self.sites), '--inventory', str(self.inv), *flags]
        stream = io.StringIO()
        with patch.object(core, 'read_probe_deny', return_value=(set(), '')), \
             patch.object(policy, 'probe_only', side_effect=AssertionError('no network detection')), \
             patch.object(browser, 'collect_logged_in_site', side_effect=AssertionError('no login')), \
             patch.object(browser, 'collect_website_catalog', side_effect=AssertionError('no browser')), \
             patch.object(browser, '_read_operator_models', side_effect=AssertionError('no history')), \
             patch.object(operator_listing, 'read_dedicated_screenshots', return_value=evidence) as local, \
             redirect_stdout(stream), redirect_stderr(stream):
            code = browser.main(opts)
        self.assertEqual(self.inv.read_bytes(), self.old)
        self.assertNotIn('stale-model', stream.getvalue())
        self.assertNotIn('[写出]', stream.getvalue())
        return code, stream.getvalue(), local

    def test_dedicated_preview_never_authenticates_or_merges_sections(self):
        for flags in (['--login'], [], ['--website-catalog'], ['--current-chrome']):
            with self.subTest(flags=flags):
                code, output, local = self.invoke(flags, ({'codex-api-key': {'models': ['new-name'], 'files': []}}, {}))
                self.assertEqual(code, 0)
                self.assertEqual(local.call_count, 1)
                self.assertEqual(local.call_args.args[0], self.host)
                self.assertEqual(set(local.call_args.args[1]), set(core.SECTION_KIND))
                self.assertIn('codex-api-key', output)
                self.assertIn('new-name', output)
                self.assertIn('缺证', output)

    def test_dedicated_no_evidence_is_not_success(self):
        code, output, _ = self.invoke(['--login'], ({}, {}))
        self.assertEqual(code, 1)
        self.assertIn('缺证', output)

    def test_dedicated_preview_cannot_satisfy_a_requested_write(self):
        code, output, _ = self.invoke(['--login', '--write'], ({'codex-api-key': {'models': ['model'], 'files': []}}, {}))
        self.assertEqual(code, 1)
        self.assertIn('未写入', output)

    def test_dedicated_file_error_retains_good_section_but_fails_preview(self):
        code, output, _ = self.invoke(['--login'], ({'codex-api-key': {'models': ['valid'], 'files': []}},
                                                    {'claude-api-key': 'do not print paths'}))
        self.assertEqual(code, 1)
        self.assertIn('valid', output)
        self.assertIn('读取失败', output)
        self.assertNotIn('do not print paths', output)

    def test_anonymous_batch_never_reads_private_images(self):
        code, _, local = self.invoke(['--all-public'], ({}, {}))
        self.assertEqual(code, 0)
        local.assert_not_called()


class EvidenceColumns(unittest.TestCase):
    def row(self, verified=True):
        host = 'catalog.test'
        public = dict(source='https://' + host + '/pricing', complete=True, models=['p', 'q'],
                      fetched_at='2026-12-21T02:00:00+08:00')
        login = dict(public, login_verified=verified, site_user_fingerprint='abcdef012345',
                     account_fingerprint='abcdef012345', page_count=1, models=['r'],
                     fetched_at='2026-12-30T03:00:00+08:00')
        document = {core.SECTION_CODEX: [{'base-url': 'https://' + host, 'models': []}]}
        inventory = {host: {'site': {'public_listing': public, 'authenticated_listing': login}}}
        with patch.object(policy, 'probe_only', return_value=False):
            return site_docs.collect_rows(document, inventory, declared={}, used={}, scope={},
                                          inventory_module=policy, host_of=core.host_of)[0]

    def test_incomplete_identity_never_creates_a_timestamp_or_login_total(self):
        row = self.row(False)
        self.assertEqual(row['login_count'], '—')
        self.assertEqual(row['login_time'], '—')
        self.assertEqual(row['public_count'], '2')

    def test_distinct_source_and_time_cells_in_markdown_and_both_word_widths(self):
        row = self.row()
        values = {'核验登录目录': '1', '登录采集时间': '2026-12-30T03:00:00+08:00',
                  '公开目录': '2', '公开采集时间': '2026-12-21T02:00:00+08:00'}
        md = site_docs.render_markdown([row], {}, '2026-12-31 00:00:00')
        hdr, _, body = [s.strip('|').strip().split(' | ') for s in md.splitlines() if s.startswith('|')]
        self.assertEqual(len(hdr), len(body))
        for name, value in values.items():
            self.assertEqual(body[hdr.index(name)], value)
        for width in (8300, 15438):
            xml = ET.fromstring('<r ' + site_docs.W_NS + '>' + site_docs._table([row], width) + '</r>')
            rows = [[''.join(tc.itertext()) for tc in tr.findall('{*}tc')] for tr in xml.iter('{http://schemas.openxmlformats.org/wordprocessingml/2006/main}tr')]
            for name, value in values.items():
                self.assertEqual(rows[1][rows[0].index(name)], value)
