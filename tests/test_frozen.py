"""Real one-file distribution acceptance; run after build.ps1."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml
from cpa_account_injector import VERSION

PROJECT = Path(__file__).resolve().parents[1]


class FrozenDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='CPA 便携 (test) ! ')
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.exe = self.folder / 'cpa-injector.exe'
        shutil.copy2(PROJECT / 'cpa-injector.exe', self.exe)
        self.accounts = self.folder / 'accounts.txt'
        self.accounts.write_text('https://fixture.invalid/tenant,key-one,codex,claude,gemini,openai\n'
                                 'https://fixture.invalid/tenant,key-two,codex,claude,gemini,openai\n', encoding='utf-8')
        self.config = self.folder / 'config.yaml'
        self.config.write_text('# Keep this comment\nport: 8317\n', encoding='utf-8')
        self.output = self.folder / 'out' / 'config.new.yaml'

    def run_exe(self, *args, expected_exit=0):
        # Avoid dependence on this machine's Python, public caches or repos.
        env = dict(os.environ)
        env['PATH'] = str(Path(os.environ['SystemRoot']) / 'System32')
        for key in ('PYTHONPATH', 'PYTHONHOME', 'CPA_CONFIG', 'CPA_ACCOUNTS', 'CPA_OUT', 'CPA_SITES'):
            env.pop(key, None)
        result = subprocess.run([str(self.exe), '--offline', '--no-sites', *args], cwd=self.folder,
                                capture_output=True, text=True, encoding='utf-8', errors='replace',
                                timeout=45, env=env)
        self.assertEqual(result.returncode, expected_exit, result.stderr + result.stdout[-1800:])
        return result

    def test_one_exe_runs_offline_without_python_sources_or_adjacent_caches(self):
        before = self.config.read_bytes()
        result = self.run_exe('-n')
        self.assertEqual(before, self.config.read_bytes())
        self.assertFalse(self.output.exists())
        self.assertIn('预演', result.stdout)
        from PyInstaller.archive.readers import CArchiveReader

        descriptor = json.loads((PROJECT / 'runtime' / 'capabilities.json').read_text(encoding='utf-8'))
        expected_hash = descriptor['artifacts'][0]['sha256']
        archive = CArchiveReader(self.exe)
        runtime_name = next(name for name in archive.toc if name.replace(chr(92), '/').endswith('/CPA-native.exe'))
        self.assertEqual(hashlib.sha256(archive.extract(runtime_name)).hexdigest(), expected_hash)
        self.assertNotIn('key-one', result.stdout + result.stderr)
        self.assertNotIn('key-two', result.stdout + result.stderr)
        self.assertFalse((self.folder / 'models-cache.json').exists())

    def test_preview_does_not_write_missing_config_or_output(self):
        self.config.unlink()
        self.run_exe('-n')
        self.assertFalse(self.config.exists())
        self.assertFalse(self.output.exists())
        self.assertFalse(self.output.parent.exists())

    def test_repeated_run_is_idempotent_and_still_produces_output(self):
        for _ in range(2):
            result = self.run_exe(expected_exit=2)
            self.assertIn('正式生成须在线核验', result.stdout + result.stderr)
            self.assertFalse(self.output.exists())
            self.assertEqual(self.config.read_text(encoding='utf-8'), '# Keep this comment\nport: 8317\n')

    def test_cmd_invokes_new_frozen_core_and_preserves_error(self):
        shutil.copy2(PROJECT / 'inject.cmd', self.folder / 'inject.cmd')
        # Use the explicit relative form. On Windows hosts that set
        # NoDefaultCurrentDirectoryInExePath=1, cmd.exe does not search the
        # current directory for a bare script name, so `inject.cmd` alone is
        # "not recognized". ` .\inject.cmd` resolves identically everywhere and
        # still exercises the real wrapper's argument parsing and exit code.
        result = subprocess.run([os.environ.get('COMSPEC', 'cmd.exe'), '/d', '/c',
                                 '.\inject.cmd --version'], cwd=self.folder,
                                capture_output=True, text=True, encoding='utf-8', timeout=30)
        self.assertEqual(result.returncode, 0)
        self.assertIn(VERSION, result.stdout)
        self.accounts.write_text('bad-row\n', encoding='utf-8')
        result = subprocess.run([os.environ.get('COMSPEC', 'cmd.exe'), '/d', '/c',
                                 '.\inject.cmd --offline -n'], cwd=self.folder,
                                capture_output=True, text=True, encoding='utf-8', timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
