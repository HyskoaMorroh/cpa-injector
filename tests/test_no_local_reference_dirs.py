"""生成器只引用线上仓库，不依赖本机的离线参考目录，也不写死任何绝对路径。

本机桌面上的 CLIProxyAPI-main、CPA-Manager-Plus-main、sub2api-main 等目录只是参考副本，
随时可能删除。这里从三面把住：
  1. 代码里的字符串（不含注释和文档字符串）不出现这些目录名，也不出现写死的盘符路径；
  2. 入口脚本只按自身位置定位；
  3. 实际跑一遍生成，记录打开过的每一个文件，没有一个落在这些目录里。
"""
from fixture_generation import generate_fixture
import ast
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import test_preserve_mode_parameters as preserve

PROJECT = Path(__file__).resolve().parents[1]
REFERENCE_DIRS = ("cliproxyapi-main", "cpa-manager-plus-main", "sub2api-main", "cc-switch-main",
                  "claude-code-main", "codex-main", "gemini-cli-main")
ABSOLUTE_PATH = re.compile(r"(?i)\b[a-z]:[\\/]+(users|output|program files|windows)\b|/users/[a-z]|/home/[a-z]")
MODULES = sorted(path for path in PROJECT.glob("*.py"))
_OPENED: list[str] = []
_RECORDING = [False]


def _audit(event, args):
    if _RECORDING[0] and event == "open" and args and isinstance(args[0], (str, bytes)):
        _OPENED.append(args[0].decode("utf-8", "replace") if isinstance(args[0], bytes) else args[0])


sys.addaudithook(_audit)


def code_strings(path):
    """模块里的字符串常量，不含文档字符串。"""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                docstrings.add(id(first.value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            yield node.lineno, node.value


class NoLocalReferenceTests(unittest.TestCase):
    def test_project_modules_exist(self):
        self.assertIn("cpa_account_injector.py", {path.name for path in MODULES})
        self.assertIn("contracts.py", {path.name for path in MODULES})

    def test_code_strings_never_name_the_offline_reference_directories(self):
        for path in MODULES:
            for lineno, value in code_strings(path):
                low = value.lower()
                for name in REFERENCE_DIRS:
                    with self.subTest(module=path.name, line=lineno, directory=name):
                        self.assertNotIn(name, low)

    def test_code_strings_contain_no_hardcoded_absolute_user_paths(self):
        for path in MODULES:
            for lineno, value in code_strings(path):
                with self.subTest(module=path.name, line=lineno):
                    self.assertIsNone(ABSOLUTE_PATH.search(value), value[:80])

    def test_entry_scripts_locate_everything_from_their_own_folder(self):
        for name in ("inject.cmd", "add-accounts-official.cmd", "build.ps1"):
            text = (PROJECT / name).read_text(encoding="utf-8", errors="replace")
            code = "\n".join(line for line in text.splitlines()
                             if not line.strip().lower().startswith(("rem ", "#", "::")))
            with self.subTest(script=name):
                self.assertIsNone(re.search(r"(?i)\b[a-z]:\\", code), "写死了盘符路径")
                self.assertTrue("%~dp0" in code or "$PSScriptRoot" in code)
                for directory in REFERENCE_DIRS:
                    self.assertNotIn(directory, code.lower())

    def test_upstream_sources_are_addressed_by_repository_not_by_local_folder(self):
        import contracts
        self.assertEqual(contracts.CPA_REPO, "router-for-me/CLIProxyAPI")
        self.assertEqual(contracts.CPAMP_REPO, "cpamp-hq/cpamp")
        for template in contracts.RAW_HOSTS:
            self.assertTrue(template.startswith("https://"))
            self.assertIn("{repo}", template)
            self.assertIn("{ref}", template)
        for url in core.CATALOG_URLS:
            self.assertTrue(url.startswith("https://"))
            self.assertIn("router-for-me/models", url)
        # 兼容旧调用的本机目录参数已不起作用：给了也不读。
        import inspect
        source = inspect.getsource(contracts.fetch_sources)
        self.assertNotIn("_from_local_dirs(", source)


class GenerationOpensNoReferenceDirectoryTests(unittest.TestCase):
    setUp = preserve.PreserveModeParameterTests.setUp

    def test_a_full_generation_never_opens_a_file_inside_a_reference_directory(self):
        args = ["--target", "official", "--config", str(self.config), "--accounts", str(self.accounts),
                "--out", str(self.output), "--offline", "--no-sites"]
        del _OPENED[:]
        _RECORDING[0] = True
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                code = generate_fixture(core, args)
        finally:
            _RECORDING[0] = False
        self.assertEqual(code, 0)
        self.assertTrue(self.output.is_file())
        self.assertTrue(_OPENED, "审计钩子没有记录到任何文件访问")
        offenders = [path for path in _OPENED if any(name in path.lower() for name in REFERENCE_DIRS)]
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
