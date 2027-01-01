"""源 = 本工具自身产物时的第二次运行必须成功（回归：自检曾误判生成器专用属性）。

背景（实测复现 2026-11-05）：
  站点声明 identity-mode: force 时，第一次运行成功；把第一次的产物当源跑第二次，
  自检在「只受站点属性覆盖」的分支里比对 identity-mode，报
  「站点属性未按声明生效: identity-mode: 期望 'force' 实为 None」并拒绝写文件。
  根因：identity-mode / preserve-client-identity 属于 GENERATOR_PROPS，
  按设计永不写进 YAML，但该分支只跳过了 priority。
  本用例覆盖这个组合 —— 现有 916 项里没有覆盖，所以全绿却漏了它。
"""
from fixture_generation import generate_fixture
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cpa_account_injector as core


class TwoPassRerunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        (self.base / 'accounts.txt').write_text(
            'https://fixture.invalid,key-one,codex\n'
            'https://fixture.invalid,key-two,codex\n'
            'https://fixture.invalid,key-one,claude\n',
            encoding='utf-8')
        # 站点声明里带 identity-mode（生成器专用属性，永不落盘）。
        (self.base / 'custom_models.yaml').write_text(
            'version: 1\n'
            'sites:\n'
            '- host: fixture.invalid\n'
            '  sections:\n'
            '    codex-api-key:\n'
            '      mode: append\n'
            '      props:\n'
            '        identity-mode: force\n'
            '    claude-api-key:\n'
            '      mode: append\n'
            '      props:\n'
            '        identity-mode: force\n',
            encoding='utf-8')

    def _run(self, config, out):
        args = ['--config', str(config),
                '--accounts', str(self.base / 'accounts.txt'),
                '--out', str(out),
                '--sites', str(self.base / 'custom_models.yaml'),
                '--offline']
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return generate_fixture(core, args)

    def test_second_pass_over_own_output_succeeds(self):
        import yaml
        first = self.base / 'pass1.yaml'
        self.assertEqual(self._run(self.base / 'absent-source.yaml', first), 0)
        self.assertTrue(first.is_file(), '第一次运行应写出产物')

        second = self.base / 'pass2.yaml'
        # 源 = 第一次的产物。此前这里必然抛「站点属性未按声明生效」。
        self.assertEqual(self._run(first, second), 0)
        self.assertTrue(second.is_file(), '第二次运行应写出产物')

        doc1 = yaml.safe_load(first.read_text(encoding='utf-8'))
        doc2 = yaml.safe_load(second.read_text(encoding='utf-8'))
        self.assertEqual(doc1, doc2, '自身产物再生成后语义应一致')

    def test_declared_identity_mode_never_leaks_into_output(self):
        first = self.base / 'pass1.yaml'
        self.assertEqual(self._run(self.base / 'absent-source.yaml', first), 0)
        text = first.read_text(encoding='utf-8')
        self.assertNotIn('identity-mode', text)
        self.assertNotIn('preserve-client-identity', text)


if __name__ == '__main__':
    unittest.main()
