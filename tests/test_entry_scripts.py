"""一键入口脚本在任何目录名下都把参数原样交给程序。

回归（独立审查复现）：add-accounts-official.cmd 所在目录名带右括号时直接语法错误退出；
目录名带 % 时程序收到一个拼错的 --config 路径，于是静默地从零生成配置并打印 DONE。

做法：把脚本原样复制到临时目录，旁边放一个只打印参数的替身程序，不运行真实生成器。
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
STUB = ('import json, os, sys\n'
        'print("ARGV=" + json.dumps(sys.argv[1:], ensure_ascii=True))\n'
        'sys.exit(int(os.environ.get("STUB_EXIT", "0")))\n')
FOLDERS = ("plain", "with space", "中文目录", "100%done", "bang!dir", "paren (1)", "Program Files (x86)",
           "amp&dir", "caret^dir")


@unittest.skipUnless(os.name == "nt", "批处理入口只在 Windows 上运行")
class EntryScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def sandbox(self, name, *, with_inputs=True, with_config=True):
        folder = self.root / name
        folder.mkdir()
        for script in ("add-accounts-official.cmd", "inject.cmd"):
            shutil.copyfile(PROJECT / script, folder / script)
        (folder / "cpa_account_injector.py").write_text(STUB, encoding="utf-8")
        if with_inputs:
            for filename in ("accounts.txt", "custom_models.yaml"):
                (folder / filename).write_text("\n", encoding="utf-8")
        if with_config:
            (folder / "config.yaml").write_text("port: 8317\n", encoding="utf-8")
        return folder

    def run_script(self, script, raw="", exit_code=None):
        env = dict(os.environ)
        env.pop("STUB_EXIT", None)
        if exit_code is not None:
            env["STUB_EXIT"] = str(exit_code)
        # 与双击 / 在命令行里敲入等价：cmd 自己解析这一行。
        done = subprocess.run('cmd.exe /d /v:off /c ""%s" %s"' % (script, raw), capture_output=True,
                              cwd=str(self.root), env=env, timeout=120)
        output = done.stdout.decode("mbcs", "replace") + done.stderr.decode("mbcs", "replace")
        argv = None
        for line in done.stdout.decode("utf-8", "replace").splitlines():
            if line.startswith("ARGV="):
                argv = json.loads(line[5:])
        return done.returncode, argv, output

    @staticmethod
    def expected(folder, extra=()):
        base = str(folder) + "\\"
        return ["--target", "official", "--config", base + "config.yaml",
                "--accounts", base + "accounts.txt", "--sites", base + "custom_models.yaml",
                "--out", base + "out\\config.official.yaml", *extra]

    def test_official_entry_passes_exact_paths_from_any_folder_name(self):
        for name in FOLDERS:
            with self.subTest(folder=name):
                folder = self.sandbox(name)
                code, argv, output = self.run_script(folder / "add-accounts-official.cmd")
                self.assertEqual(argv, self.expected(folder), output[-400:])
                self.assertEqual(code, 0, output[-400:])
                self.assertIn("[2/2] DONE", output)
                self.assertTrue((folder / "out").is_dir())

    def test_official_entry_forwards_extra_arguments_unchanged(self):
        folder = self.sandbox("plain")
        cases = (
            ('--out "D:\\100%done\\c.yaml"', ["--out", "D:\\100%done\\c.yaml"]),
            ('--out "D:\\a^b\\c.yaml"', ["--out", "D:\\a^b\\c.yaml"]),
            ('--out "D:\\x (1)\\c.yaml"', ["--out", "D:\\x (1)\\c.yaml"]),
            ("--no-save-cooldown-status -n", ["--no-save-cooldown-status", "-n"]),
            ('--update-site "a.invalid" --update-site b.invalid', ["--update-site", "a.invalid", "--update-site", "b.invalid"]),
        )
        for raw, extra in cases:
            with self.subTest(arguments=raw):
                code, argv, output = self.run_script(folder / "add-accounts-official.cmd", raw)
                self.assertEqual(argv, self.expected(folder, extra), output[-400:])
                self.assertEqual(code, 0)

    def test_official_entry_reports_failure_with_the_program_exit_code(self):
        folder = self.sandbox("paren (2)")
        code, argv, output = self.run_script(folder / "add-accounts-official.cmd", exit_code=7)
        self.assertEqual(code, 7)
        self.assertIsNotNone(argv)
        self.assertIn("FAILED, exit code 7", output)
        self.assertNotIn("DONE", output)

    def test_official_entry_stops_before_running_when_an_input_file_is_missing(self):
        for missing in ("accounts.txt", "custom_models.yaml"):
            with self.subTest(missing=missing):
                folder = self.sandbox("missing (%s)" % missing.split(".")[0])
                (folder / missing).unlink()
                code, argv, output = self.run_script(folder / "add-accounts-official.cmd")
                self.assertEqual(code, 3)
                self.assertIsNone(argv, "缺输入文件时不该启动程序")
                self.assertIn(missing + " not found", output)

    def test_official_entry_says_so_when_there_is_no_config_to_start_from(self):
        folder = self.sandbox("fresh (1)", with_config=False)
        code, argv, output = self.run_script(folder / "add-accounts-official.cmd")
        self.assertEqual(code, 0)
        self.assertEqual(argv, self.expected(folder))
        self.assertIn("[NOTE] config.yaml was not found", output)
        folder = self.sandbox("existing (1)")
        _code, _argv, output = self.run_script(folder / "add-accounts-official.cmd")
        self.assertNotIn("[NOTE]", output)

    def test_plain_entry_passes_arguments_unchanged_from_any_folder_name(self):
        for name in FOLDERS:
            with self.subTest(folder=name):
                folder = self.sandbox(name)
                code, argv, output = self.run_script(folder / "inject.cmd", '--out "D:\\100%done\\a^b (1)\\c.yaml" -n')
                self.assertEqual(argv, ["--out", "D:\\100%done\\a^b (1)\\c.yaml", "-n"], output[-400:])
                self.assertEqual(code, 0)

    def test_scripts_never_expand_a_path_inside_a_block_and_never_use_call(self):
        for name in ("add-accounts-official.cmd", "inject.cmd"):
            code = [line for line in (PROJECT / name).read_text(encoding="ascii").splitlines()
                    if not line.strip().lower().startswith("rem")]
            with self.subTest(script=name):
                self.assertFalse([line for line in code if line.strip().lower().startswith("call ")], "不要用 CALL 启动程序")
                depth = 0
                for line in code:
                    stripped = line.strip()
                    if depth and "%" in stripped:
                        self.fail("括号块里展开了变量: " + stripped)
                    if stripped.endswith("(") and not stripped.lower().startswith("echo"):
                        depth += 1
                    elif stripped.startswith(")") and depth:
                        depth -= 1

    def test_scripts_are_ascii_with_windows_line_endings(self):
        for name in ("add-accounts-official.cmd", "inject.cmd"):
            raw = (PROJECT / name).read_bytes()
            with self.subTest(script=name):
                raw.decode("ascii")
                self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))


if __name__ == "__main__":
    unittest.main()
