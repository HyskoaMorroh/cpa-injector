import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cpa_account_injector as core
from fixture_generation import generate_fixture


class FileSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.accounts = self.base / 'accounts.txt'
        self.accounts.write_text('https://example.invalid,synthetic-key,codex\n', encoding='utf-8')
        self.config = self.base / 'config.yaml'
        self.output = self.base / 'nested' / 'config.new.yaml'

    def run_core(self, *extra):
        args = ['--config', str(self.config), '--accounts', str(self.accounts),
                '--out', str(self.output), '--offline', '--no-sites',
                '--no-contracts', '--no-vendor-sources', *extra]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return generate_fixture(core, args)

    def test_preview_of_missing_config_never_creates_source(self):
        self.run_core('--dry-run')
        self.assertFalse(self.config.exists())
        self.assertFalse(self.output.exists())

    def test_invalid_accounts_never_creates_source(self):
        self.accounts.write_text('invalid-row\n', encoding='utf-8')
        with self.assertRaises(core.InjectorError):
            self.run_core()
        self.assertFalse(self.config.exists())

    def test_new_config_can_be_written_into_new_output_directory(self):
        self.assertEqual(self.run_core(), 0)
        self.assertTrue(self.output.is_file())
        self.assertFalse(self.config.exists())

    def test_out_cannot_overwrite_accounts(self):
        before = self.accounts.read_bytes()
        with self.assertRaises(core.InjectorError):
            self.run_core('--out', str(self.accounts))
        self.assertEqual(before, self.accounts.read_bytes())

    def test_out_cannot_overwrite_config_without_inplace(self):
        self.config.write_text('port: 8317\n', encoding='utf-8')
        before = self.config.read_bytes()
        with self.assertRaises(core.InjectorError):
            self.run_core('--out', str(self.config))
        self.assertEqual(before, self.config.read_bytes())

    def test_csv_quoted_key_and_distinct_tenant_paths_survive(self):
        self.accounts.write_text('https://example.invalid/team-a,"key,one",codex\n'
                                 'https://example.invalid/team-b,"key,one",codex\n', encoding='utf-8')
        rows = core.read_accounts(str(self.accounts))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].api_key, 'key,one')

    def test_yaml_quoted_special_key_roundtrips(self):
        import yaml
        key = 'key\twith\ncontrol\\and"quote'
        self.assertEqual(yaml.safe_load(core.yaml_dq(key)), key)

    def test_claude_and_gemini_tenant_paths_are_preserved(self):
        for section in [core.SECTION_CLAUDE, core.SECTION_GEMINI]:
            self.assertEqual(core.normalize_base_url('https://EXAMPLE.invalid:443/tenant/', section),
                             'https://example.invalid/tenant')

    def test_invalid_url_never_reaches_generation(self):
        for value in ['ftp://example.invalid', 'https://user:secret@example.invalid',
                      'https://example.invalid?key=secret', 'https://example.invalid/#fragment']:
            with self.subTest(value=value), self.assertRaises(core.InjectorError):
                core.normalize_base_url(value, core.SECTION_CODEX)

    def test_named_and_positional_arguments_share_the_core_parser(self):
        args = core.build_parser().parse_args(['-n', '-y', 'a.yaml', 'a.txt', 'b.yaml',
                                               '--probe-site', 'example.invalid',
                                               '--contract-cache', 'some cache.json'])
        self.assertTrue(args.dry_run)
        self.assertEqual(args.paths, ['a.yaml', 'a.txt', 'b.yaml'])
        self.assertEqual(args.contract_cache, 'some cache.json')

    def test_duplicate_yaml_fields_fail_without_printing_secret(self):
        secret = 'synthetic-secret-that-must-stay-private'
        self.config.write_text('port: 8317\nport: "' + secret + '"\n', encoding='utf-8')
        with self.assertRaises(core.InjectorError) as cm:
            self.run_core()
        self.assertNotIn(secret, str(cm.exception))

    def test_error_and_log_redact_key_and_proxy_password(self):
        core.register_secrets({'api-key': 'synthetic-sensitive-key',
                               'proxy-url': 'http://tester:proxy-password@localhost:8080'})
        self.assertNotIn('synthetic-sensitive-key', str(core.InjectorError('synthetic-sensitive-key')))
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            core.log('synthetic-sensitive-key proxy-password')
        self.assertNotIn('proxy-password', stream.getvalue())

    def test_cache_paths_cannot_overwrite_config_accounts_or_sites(self):
        self.config.write_text('port: 8317\n', encoding='utf-8')
        for option in ['--catalog-cache', '--contract-cache']:
            for path in [self.config, self.accounts, self.output]:
                before = path.read_bytes() if path.exists() else None
                with self.subTest(option=option, target=path.name), self.assertRaises(core.InjectorError):
                    self.run_core(option, str(path), '--dry-run')
                self.assertEqual(before, path.read_bytes() if path.exists() else None)

    def test_reference_cache_cannot_be_used_as_source_config(self):
        reference_cache = Path(core.program_dir()) / 'client-contracts-cache.json'
        with self.assertRaises(core.InjectorError):
            self.run_core('--config', str(reference_cache), '--dry-run')


if __name__ == '__main__':
    unittest.main()
