"""一键脚本找解释器的办法、界面显示与保存的一致性。

每一组对应一类用合成数据复现出的问题：
  1. 同步模型到Codex.cmd 用裸的 python / py：遇到批处理垫片（pyenv-win 的 python.bat）时
     同步跑了，但控制权不返回，失败原因的说明和「按任意键」全部被跳过；只查 where python
     时，没装 PyYAML 的 Python 也算找到，随后报一句与原因无关的 [FAILED]；
  2. 入口脚本的探测只启动解释器（-I -c "pass"），而程序需要 PyYAML：隔离模式下看不到
     用户级目录里的 PyYAML，探测照样通过，程序启动后才以 ModuleNotFoundError 结束；
  3. 「跟随来源目录」状态下改了属性，界面显示「已改」，保存时却不写入；
  4. 声明里显式写的 probe-deny: [] 生成时被删；标量写法的 probe-deny 被按字符拆开；
  5. 模型条目子键的注释按出现序号对位，删掉靠前的模型后注释挪到另一个模型上；
  6. 手写的 verified-on 日期保存后被加上引号。
全部为合成数据；不联网，不弹出任何对话框，不运行真实生成器。
"""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
import cpa_account_injector as core
import cpa_gui as gui

try:
    import tkinter as tk
    from tkinter import ttk
    _probe_root = tk.Tk()
    _probe_root.destroy()
    HAS_DISPLAY = True
except Exception:  # noqa: BLE001
    HAS_DISPLAY = False

SYNC_SCRIPT = "同步模型到Codex.cmd"
ENTRY_SCRIPTS = ("add-accounts-official.cmd", "inject.cmd")
FOLDERS = ("plain", "with space", "中文目录", "100%done", "bang!dir", "paren (1)", "amp&dir", "caret^dir")
# 替身程序：第一件事就是 import yaml —— 真实程序也是这样，缺它就起不来。
STUB = ('import yaml\n'
        'import json, os, sys\n'
        'print("ARGV=" + json.dumps(sys.argv[1:], ensure_ascii=True))\n'
        'print("ISOLATED=%d" % sys.flags.isolated)\n'
        'sys.exit(int(os.environ.get("STUB_EXIT", "0")))\n')
FAKE_YAML = "# synthetic stand-in for PyYAML: enough for `import yaml` to succeed\n"


@unittest.skipUnless(os.name == "nt", "批处理入口只在 Windows 上运行")
class LauncherCase(unittest.TestCase):
    """公用夹具：两个临时虚拟环境（一个没有 yaml，一个在自己的 site-packages 里有）。"""

    @classmethod
    def setUpClass(cls):
        cls.class_tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.class_tmp.cleanup)
        base = Path(cls.class_tmp.name)
        cls.system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        cls.bare_python = cls.make_venv(base / "py-bare")
        cls.yaml_python = cls.make_venv(base / "py-yaml")
        (Path(cls.yaml_python).parent.parent / "Lib" / "site-packages" / "yaml.py").write_text(
            FAKE_YAML, encoding="utf-8")
        # 模拟「PyYAML 装在用户级目录」：-I 不看 PYTHONPATH，也不看用户级 site-packages。
        cls.user_site = base / "user-site"
        cls.user_site.mkdir()
        (cls.user_site / "yaml.py").write_text(FAKE_YAML, encoding="utf-8")

    @staticmethod
    def make_venv(home):
        subprocess.run([sys.executable, "-I", "-m", "venv", "--without-pip", str(home)], check=True,
                       capture_output=True, timeout=300)
        return str(home / "Scripts" / "python.exe")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def shim_dir(self, name, body, launcher="python.bat"):
        folder = self.root / name
        folder.mkdir()
        with open(folder / launcher, "w", encoding="ascii", newline="\r\n") as handle:
            handle.write(body)
        return str(folder)

    def forwarding_shim(self, interpreter, launcher="python.bat"):
        return self.shim_dir("shim-%d" % len(os.listdir(self.root)), '@echo off\n"%s" %%*\n' % interpreter, launcher)

    def run_script(self, script, raw="", path_dirs=(), exit_code=None, extra_env=None):
        env = dict(os.environ)
        for name in ("STUB_EXIT", "PYTHONPATH", "PYTHONHOME"):
            env.pop(name, None)
        if exit_code is not None:
            env["STUB_EXIT"] = str(exit_code)
        env.update(extra_env or {})
        # PATH 只留指定目录和 System32：没有 py 启动器，也没有别处的 python.exe。
        env["PATH"] = os.pathsep.join([*path_dirs, self.system])
        # 与双击 / 在命令行里敲入等价：cmd 自己解析这一行。标准输入接空设备，pause 立即返回。
        done = subprocess.run('cmd.exe /d /v:off /c ""%s" %s"' % (script, raw), capture_output=True,
                              stdin=subprocess.DEVNULL, cwd=str(self.root), env=env, timeout=180)
        output = done.stdout.decode("mbcs", "replace") + done.stderr.decode("mbcs", "replace")
        argv = isolated = None
        for line in done.stdout.decode("utf-8", "replace").splitlines():
            if line.startswith("ARGV="):
                argv = json.loads(line[5:])
            if line.startswith("ISOLATED="):
                isolated = line[9:].strip()
        return done.returncode, argv, isolated, output


# ---------------------------------------------------------------------------
# 1. 同步模型到Codex.cmd
# ---------------------------------------------------------------------------

class SyncScriptTests(LauncherCase):
    FIXED = ["--sync-db", "--all-providers", "--refresh-models", "--repair-config", "--pause"]

    def sandbox(self, name, official=False):
        folder = self.root / name
        (folder / "tools").mkdir(parents=True)
        shutil.copyfile(PROJECT / SYNC_SCRIPT, folder / SYNC_SCRIPT)
        (folder / "tools" / "sync_ccswitch_catalog.py").write_text(STUB, encoding="utf-8")
        (folder / "config.yaml").write_text("port: 8317\n", encoding="utf-8")
        if official:
            (folder / "out").mkdir()
            (folder / "out" / "config.official.yaml").write_text("port: 8317\n", encoding="utf-8")
        return folder

    def expected(self, config):
        return ["--config", str(config), *self.FIXED]

    def launchers(self):
        """(说明, PATH 目录)：真正的 python.exe，以及只有批处理垫片的两种写法。"""
        return (("python.exe", os.path.dirname(self.yaml_python)),
                ("python.bat 垫片", self.forwarding_shim(self.yaml_python)),
                ("python.cmd 垫片", self.forwarding_shim(self.yaml_python, "python.cmd")))

    def test_program_gets_exact_arguments_from_any_folder_name(self):
        for label, directory in self.launchers():
            for name in FOLDERS:
                with self.subTest(launcher=label, folder=name):
                    folder = self.sandbox("%s %d" % (name, len(os.listdir(self.root))))
                    code, argv, isolated, output = self.run_script(folder / SYNC_SCRIPT, "", [directory])
                    self.assertEqual(argv, self.expected(folder / "config.yaml"), output[-600:])
                    self.assertEqual(code, 0, output[-600:])
                    # 这个脚本原本就不带 -I 运行，保持不变。
                    self.assertEqual(isolated, "0")

    def test_default_and_explicit_config_are_passed_unchanged(self):
        awkward = self.root / "cfg 100%done (1) ^x&y"
        awkward.mkdir()
        explicit = awkward / "my config.yaml"
        explicit.write_text("port: 8317\n", encoding="utf-8")
        for label, directory in self.launchers():
            with self.subTest(launcher=label):
                folder = self.sandbox("official %d" % len(os.listdir(self.root)), official=True)
                _code, argv, _isolated, output = self.run_script(folder / SYNC_SCRIPT, "", [directory])
                self.assertEqual(argv, self.expected(folder / "out" / "config.official.yaml"), output[-600:])
                _code, argv, _isolated, output = self.run_script(folder / SYNC_SCRIPT, '"%s"' % explicit, [directory])
                self.assertEqual(argv, self.expected(explicit), output[-600:])

    def test_a_given_config_path_that_does_not_exist_stops_instead_of_using_another_file(self):
        # 路径写错，或把 --offline 之类的开关放在了路径的位置：此前悄悄改读根目录的 config.yaml。
        directory = os.path.dirname(self.yaml_python)
        for raw in ('"%s"' % (self.root / "no such folder" / "config.yaml"), "--offline"):
            with self.subTest(argument=raw):
                folder = self.sandbox("missing %d" % len(os.listdir(self.root)), official=True)
                code, argv, _isolated, output = self.run_script(folder / SYNC_SCRIPT, raw, [directory])
                self.assertIsNone(argv, "同步程序不应被启动")
                self.assertEqual(code, 1, output[-600:])
                self.assertIn("[ERROR] The configuration file given on the command line does not exist", output)
        # 不带参数时照旧用默认文件，并说出用的是哪一份。
        folder = self.sandbox("default %d" % len(os.listdir(self.root)), official=True)
        code, argv, _isolated, output = self.run_script(folder / SYNC_SCRIPT, "", [directory])
        self.assertEqual((code, argv), (0, self.expected(folder / "out" / "config.official.yaml")), output[-600:])
        self.assertIn("Using CPA configuration:", output)

    def test_failure_is_explained_whichever_way_python_was_started(self):
        # 垫片场景下原先同步跑完就直接结束：下面这些说明一句都不出现。
        told = {3: "[STOPPED] cc-switch is still running", 4: "[STOPPED] The sync would remove fields",
                7: "[FAILED] If cc-switch is running"}
        for label, directory in self.launchers():
            folder = self.sandbox("failing %d" % len(os.listdir(self.root)))
            for exit_code, message in told.items():
                with self.subTest(launcher=label, exit_code=exit_code):
                    code, argv, _isolated, output = self.run_script(folder / SYNC_SCRIPT, "", [directory], exit_code)
                    self.assertIsNotNone(argv, output[-600:])
                    self.assertEqual(code, exit_code)
                    self.assertIn(message, output)

    def test_a_shim_that_cannot_reach_python_is_reported(self):
        broken = {
            "垫片自己报错": "@echo off\necho pyenv: no python version is set 1>&2\nexit /b 1\n",
            "垫片打印了别的东西": "@echo off\necho this is not a path\n",
        }
        for label, body in broken.items():
            with self.subTest(case=label):
                shims = self.shim_dir("broken-%d" % len(os.listdir(self.root)), body)
                folder = self.sandbox("broken shim %d" % len(os.listdir(self.root)))
                code, argv, _isolated, output = self.run_script(folder / SYNC_SCRIPT, "", [shims])
                self.assertIsNone(argv, "程序不该被启动")
                self.assertEqual(code, 1, output[-600:])
                self.assertIn("[ERROR]", output)
                self.assertIn("batch wrapper", output)
                self.assertNotIn("Syncing", output)

    def test_python_without_pyyaml_gets_a_hint_instead_of_a_misleading_failure(self):
        for label, directory in (("python.exe", os.path.dirname(self.bare_python)),
                                 ("python.bat 垫片", self.forwarding_shim(self.bare_python))):
            with self.subTest(launcher=label):
                folder = self.sandbox("no yaml %d" % len(os.listdir(self.root)))
                code, argv, _isolated, output = self.run_script(folder / SYNC_SCRIPT, "", [directory])
                self.assertIsNone(argv, "缺 PyYAML 时程序起不来，不该去启动它")
                self.assertEqual(code, 1, output[-600:])
                self.assertIn("[ERROR]", output)
                self.assertIn("-m pip install PyYAML", output)
                self.assertNotIn("Traceback", output)
                self.assertNotIn("[FAILED]", output, "这不是 cc-switch 占用数据库")
                self.assertNotIn("Syncing", output)

    def test_no_python_at_all_is_reported_as_before(self):
        folder = self.sandbox("nothing")
        code, argv, _isolated, output = self.run_script(folder / SYNC_SCRIPT)
        self.assertIsNone(argv)
        self.assertEqual(code, 1)
        self.assertIn("[ERROR] Python not found in PATH.", output)
        self.assertNotIn("batch wrapper", output)


# ---------------------------------------------------------------------------
# 2. 入口脚本：探测的就是实际需要的
# ---------------------------------------------------------------------------

class EntryProbeTests(LauncherCase):
    def sandbox(self, name):
        folder = self.root / name
        folder.mkdir()
        for script in ENTRY_SCRIPTS:
            shutil.copyfile(PROJECT / script, folder / script)
        (folder / "cpa_account_injector.py").write_text(STUB, encoding="utf-8")
        for filename in ("accounts.txt", "custom_models.yaml"):
            (folder / filename).write_text("\n", encoding="utf-8")
        (folder / "config.yaml").write_text("port: 8317\n", encoding="utf-8")
        return folder

    def test_python_that_cannot_import_yaml_in_isolated_mode_is_reported_up_front(self):
        # PyYAML 只在 -I 看不到的地方（这里用 PYTHONPATH 代替用户级目录）。
        visible_elsewhere = {"PYTHONPATH": str(self.user_site)}
        check = subprocess.run([self.bare_python, "-c", "import yaml"], capture_output=True,
                               env=dict(os.environ, **visible_elsewhere), timeout=120)
        self.assertEqual(check.returncode, 0, "夹具：不带 -I 时应当找得到 yaml")
        for label, directory in (("python.exe", os.path.dirname(self.bare_python)),
                                 ("python.bat 垫片", self.forwarding_shim(self.bare_python))):
            folder = self.sandbox("no yaml %d" % len(os.listdir(self.root)))
            for script in ENTRY_SCRIPTS:
                with self.subTest(launcher=label, script=script):
                    code, argv, _isolated, output = self.run_script(folder / script, "-n", [directory],
                                                                    extra_env=visible_elsewhere)
                    self.assertIsNone(argv, "缺 PyYAML 时程序起不来，不该去启动它")
                    self.assertEqual(code, 3, output[-600:])
                    self.assertIn("[error]", output)
                    self.assertIn("cannot import PyYAML", output)
                    self.assertIn("-I -m pip install PyYAML", output)
                    self.assertNotIn("Traceback", output)
                    self.assertNotIn("DONE", output)
                    self.assertNotIn("batch wrapper", output)

    def test_python_with_yaml_in_its_own_site_packages_runs_isolated(self):
        for label, directory in (("python.exe", os.path.dirname(self.yaml_python)),
                                 ("python.bat 垫片", self.forwarding_shim(self.yaml_python))):
            folder = self.sandbox("has yaml %d" % len(os.listdir(self.root)))
            for script in ENTRY_SCRIPTS:
                with self.subTest(launcher=label, script=script):
                    code, argv, isolated, output = self.run_script(folder / script, "-n", [directory])
                    self.assertIsNotNone(argv, output[-600:])
                    self.assertEqual(argv[-1], "-n")
                    self.assertEqual(code, 0, output[-600:])
                    self.assertEqual(isolated, "1")

    def test_a_python_without_yaml_does_not_hide_one_that_has_it(self):
        # 排在前面的垫片指向没有 yaml 的解释器时，不该因此放弃 PATH 上能用的 python.exe。
        folder = self.sandbox("two pythons")
        code, argv, isolated, output = self.run_script(
            folder / "inject.cmd", "-n", [self.forwarding_shim(self.bare_python), os.path.dirname(self.yaml_python)])
        self.assertEqual(argv, ["-n"], output[-600:])
        self.assertEqual((code, isolated), (0, "1"))

    def test_the_hint_names_the_interpreter_even_when_its_folder_is_awkward(self):
        # 提示里要照抄就能用的命令：解释器所在目录带空格、%、^、&、括号、! 时照样完整写出。
        home = self.root / "py 100%done (1) ^x&y!z"
        interpreter = self.make_venv(home)
        shims = self.shim_dir("shims-awkward", '@echo off\n"%s" %%*\n' % interpreter.replace("%", "%%"))
        folder = self.sandbox("awkward interpreter")
        sync = self.root / "awkward sync"
        (sync / "tools").mkdir(parents=True)
        shutil.copyfile(PROJECT / SYNC_SCRIPT, sync / SYNC_SCRIPT)
        (sync / "tools" / "sync_ccswitch_catalog.py").write_text(STUB, encoding="utf-8")
        (sync / "config.yaml").write_text("port: 8317\n", encoding="utf-8")
        for script, code_expected, command in ((folder / "inject.cmd", 3, '"%s" -I -m pip install PyYAML'),
                                               (folder / "add-accounts-official.cmd", 3, '"%s" -I -m pip install PyYAML'),
                                               (sync / SYNC_SCRIPT, 1, '"%s" -m pip install PyYAML')):
            with self.subTest(script=script.name):
                code, argv, _isolated, output = self.run_script(script, "", [shims])
                self.assertIsNone(argv)
                self.assertEqual(code, code_expected, output[-600:])
                self.assertIn((command % interpreter).lower(), output.lower())


# ---------------------------------------------------------------------------
# 根目录全部 .cmd 的静态约束
# ---------------------------------------------------------------------------

class RootScriptRuleTests(unittest.TestCase):
    LAUNCH = ("py.exe ", "python.exe ", '"%PYEXE%" ', "%PY% ")

    @staticmethod
    def scripts():
        return sorted(PROJECT.glob("*.cmd"))

    @staticmethod
    def code_lines(path):
        return [line.strip() for line in path.read_text(encoding="ascii").splitlines()
                if line.strip() and not line.strip().lower().startswith("rem")]

    @classmethod
    def switches(cls, line):
        """启动解释器的一行里，解释器名之后、`-c` 或脚本路径之前的开关。"""
        for prefix in cls.LAUNCH:
            if line.startswith(prefix):
                rest = line[len(prefix):].split()
                taken = []
                for word in rest:
                    if word == "-c" or word.startswith('"'):
                        break
                    taken.append(word)
                return prefix.strip(), tuple(taken)
        return None

    def test_every_root_script_is_ascii_with_windows_line_endings(self):
        self.assertGreaterEqual(len(self.scripts()), 4)
        for path in self.scripts():
            raw = path.read_bytes()
            with self.subTest(script=path.name):
                raw.decode("ascii")
                self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))

    def test_no_root_script_starts_python_through_a_bare_name(self):
        # 裸的 python / py 可能解析到批处理垫片；不经 CALL 启动批处理，控制权不会回来。
        for path in self.scripts():
            for line in self.code_lines(path):
                with self.subTest(script=path.name, line=line[:60]):
                    lowered = line.lower()
                    self.assertFalse(lowered.startswith(("python ", "py ")), "裸名启动解释器")
                    self.assertNotIn("set \"py=python\"", lowered)
                    self.assertNotIn("set \"py=py ", lowered)

    def test_probe_and_run_use_the_same_switches_and_probe_what_is_needed(self):
        for name in (*ENTRY_SCRIPTS, SYNC_SCRIPT):
            probes, runs = {}, {}
            lines = self.code_lines(PROJECT / name)
            for line in lines:
                found = self.switches(line)
                if found is None:
                    continue
                launcher, taken = found
                if ' -c "import yaml"' in line:
                    probes.setdefault(launcher, set()).add(taken)
                elif ".py\"" in line:
                    runs.setdefault(launcher, set()).add(taken)
            with self.subTest(script=name):
                self.assertTrue(runs, "没找到启动程序的行")
                if name == SYNC_SCRIPT:
                    # 这个脚本把解释器放在变量里启动；探测行逐个写出，开关都应为空或只有 -3。
                    self.assertEqual(runs, {"%PY%": {()}})
                    self.assertEqual(probes, {"python.exe": {()}, "py.exe": {("-3",)}, '"%PYEXE%"': {()}})
                    self.assertIn('set "PY=py.exe -3"', lines)
                else:
                    self.assertEqual(probes, runs)
                    self.assertEqual(set(runs), {"py.exe", "python.exe", '"%PYEXE%"'})
                    self.assertEqual({taken for group in runs.values() for taken in group}, {("-I",)})

    def test_sync_script_never_expands_a_path_inside_a_block_and_never_uses_call(self):
        depth = 0
        for line in self.code_lines(PROJECT / SYNC_SCRIPT):
            self.assertFalse(line.lower().startswith("call "), "不要用 CALL 启动程序")
            if depth:
                for name in ("%ROOT%", "%CONFIG%", "%PY%", "%PYEXE%", "%FOUND%", "%~"):
                    self.assertNotIn(name, line, "括号块里展开了路径")
            if line.endswith("(") and not line.lower().startswith("echo"):
                depth = max(depth, 1)
            elif line == ")":
                depth = 0

    def test_toolbox_entry_goes_through_powershell_only(self):
        lines = self.code_lines(PROJECT / "CPA工具箱.cmd")
        launched = [line for line in lines if "python" in line.lower() or line.lower().startswith("py")]
        self.assertEqual(launched, [])
        # 启动器直接启动，不经 CALL：CALL 会把这一行再解析一遍，目录名里的 % 和 ^ 就坏了
        # （在这类目录里实际运行的测试见 test_r11_gui_followups.ToolboxEntryTests）。
        self.assertEqual([line for line in lines if line.lower().startswith("call ")], [])
        self.assertTrue(any(line.startswith('"%~dp0tools\\launcher\\ps-run.cmd" ') for line in lines))


# ---------------------------------------------------------------------------
# 声明文件的读写（不需要界面）
# ---------------------------------------------------------------------------

class DeclarationFileCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "custom_models.yaml")

    def write(self, text):
        with open(self.path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def read(self):
        with open(self.path, encoding="utf-8", newline="") as handle:
            return handle.read()

    def roundtrip(self, mutate=None):
        glob, sites = gui.load_sites_file(self.path)
        if mutate:
            mutate(glob, sites)
        gui.save_sites_file(glob, sites, self.path)
        return self.read()

    @staticmethod
    def models(sites, host="fixture.invalid", section="codex-api-key"):
        return next(site for site in sites if site["host"] == host)["sections"][section]["models"]

    @staticmethod
    def flat(text):
        return [line.strip() for line in text.splitlines()]

    def line_above(self, text, wanted):
        """去掉缩进后，wanted 这一行的上一行。"""
        lines = self.flat(text)
        return lines[lines.index(wanted) - 1]


# ---- 4. 禁探名单的写法 ----

class ProbeDenyShapeTests(DeclarationFileCase):
    HEAD = "version: 1\nglobal:\n"
    TAIL = "sites:\n- host: fixture.invalid\n  sections: {}\n"

    def test_shapes_the_generator_refuses_are_a_read_failure_here_too(self):
        refused = {
            "标量": "  probe-deny: denied.invalid\n",
            "逗号分隔的一行": "  probe-deny: denied.invalid, other.invalid\n",
            "映射": "  probe-deny:\n    denied.invalid: true\n",
            "数字": "  probe-deny: 7\n",
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.write(self.HEAD + body + self.TAIL)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                        patch.object(core, "SITE_SECTIONS", copy.deepcopy(core.SITE_SECTIONS)):
                    with self.assertRaises(core.InjectorError):
                        core.load_sites(self.path, {})
                with self.assertRaises(core.InjectorError) as caught:
                    gui.load_sites_file(self.path)
                self.assertIn("probe-deny", str(caught.exception))

    def test_lists_and_an_absent_or_empty_value_read_as_before(self):
        accepted = {
            "列表": ("  probe-deny:\n  - denied.invalid\n  - https://other.invalid/v1\n",
                   ["denied.invalid", "https://other.invalid/v1"]),
            "显式空名单": ("  probe-deny: []\n", []),
            "只写了键": ("  probe-deny:\n  probe-all: false\n", None),
        }
        for label, (body, expected) in accepted.items():
            with self.subTest(case=label):
                self.write(self.HEAD + body + self.TAIL)
                glob, sites = gui.load_sites_file(self.path)
                self.assertEqual(glob.get("probe-deny"), expected)
                self.assertEqual([site["host"] for site in sites], ["fixture.invalid"])


# ---- 5. 模型条目的注释按模型名对位 ----

MODEL_NOTES = """version: 1
sites:
- host: fixture.invalid
  sections:
    codex-api-key:
      mode: replace
      models:
      - name: gpt-9.1
        # NOTE-A vendor caps this one
        max-context-length: 400000
      - name: gpt-9.2
        max-context-length: 400000
      # NOTE-C newest, verify monthly
      - name: gpt-9.3
        # NOTE-C2 same number, different reason
        max-context-length: 400000  # NOTE-C3 inline
    claude-api-key:
      mode: append
      models:
      - name: gpt-9.1
        # NOTE-E the claude-side entry
        max-context-length: 400000
"""


class ModelNoteTests(DeclarationFileCase):
    MARKERS = ("NOTE-A", "NOTE-C newest", "NOTE-C2", "NOTE-C3", "NOTE-E")

    def assert_each_note_once(self, text):
        for marker in self.MARKERS:
            self.assertEqual(text.count(marker), 1, marker)

    def entry(self, text, section, name):
        """某段里某个模型条目的那几行（去掉缩进）。"""
        lines = self.flat(text)
        start = lines.index(section + ":")
        begin = lines.index("- name: " + name, start)
        stop = begin + 1
        while stop < len(lines) and not lines[stop].startswith("- name:") and not lines[stop].endswith("-api-key:") \
                and not (lines[stop].startswith("#") and stop + 1 < len(lines) and lines[stop + 1].startswith("- name:")):
            stop += 1
        return lines[begin:stop]

    def test_an_untouched_file_is_left_byte_for_byte_alone(self):
        self.write(MODEL_NOTES)
        self.assertEqual(self.roundtrip(), MODEL_NOTES)
        self.assertEqual(self.roundtrip(), MODEL_NOTES)
        self.assertFalse(os.path.exists(self.path + ".bak"))

    def test_deleting_an_earlier_model_does_not_move_its_notes_onto_another_model(self):
        self.write(MODEL_NOTES)
        text = self.roundtrip(lambda _glob, sites: self.models(sites).pop(0))
        self.assert_each_note_once(text)
        # 后面两个模型的注释原地不动。
        self.assertEqual(self.entry(text, "codex-api-key", "gpt-9.2"), ["- name: gpt-9.2", "max-context-length: 400000"])
        self.assertEqual(self.entry(text, "codex-api-key", "gpt-9.3"),
                         ["- name: gpt-9.3", "# NOTE-C2 same number, different reason",
                          "max-context-length: 400000  # NOTE-C3 inline"])
        self.assertEqual(self.line_above(text, "- name: gpt-9.3"), "# NOTE-C newest, verify monthly")
        # 被删模型的注释留在本段里，成了 models 上方的整行注释；另一段的同名模型不受影响。
        self.assertEqual(self.line_above(text, "models:"), "# NOTE-A vendor caps this one")
        lines = self.flat(text)
        self.assertLess(lines.index("# NOTE-A vendor caps this one"), lines.index("claude-api-key:"))
        self.assertEqual(self.entry(text, "claude-api-key", "gpt-9.1"),
                         ["- name: gpt-9.1", "# NOTE-E the claude-side entry", "max-context-length: 400000"])
        self.assertEqual(self.roundtrip(), text, "再保存一次不该再变")

    def test_reordering_models_carries_each_note_with_its_model(self):
        self.write(MODEL_NOTES)

        def newest_first(_glob, sites):
            models = self.models(sites)
            models.insert(0, models.pop())
        text = self.roundtrip(newest_first)
        self.assert_each_note_once(text)
        self.assertEqual(self.entry(text, "codex-api-key", "gpt-9.1"),
                         ["- name: gpt-9.1", "# NOTE-A vendor caps this one", "max-context-length: 400000"])
        self.assertEqual(self.entry(text, "codex-api-key", "gpt-9.2"), ["- name: gpt-9.2", "max-context-length: 400000"])
        self.assertEqual(self.entry(text, "codex-api-key", "gpt-9.3"),
                         ["- name: gpt-9.3", "# NOTE-C2 same number, different reason",
                          "max-context-length: 400000  # NOTE-C3 inline"])
        self.assertEqual(self.line_above(text, "- name: gpt-9.3"), "# NOTE-C newest, verify monthly")
        self.assertEqual(self.roundtrip(), text)

    def test_a_renamed_model_leaves_its_notes_in_the_section_not_on_a_neighbour(self):
        self.write(MODEL_NOTES)

        def rename(_glob, sites):
            self.models(sites)[2]["name"] = "gpt-9.3-renamed"
        text = self.roundtrip(rename)
        self.assert_each_note_once(text)
        lines = self.flat(text)
        models_row = lines.index("models:")
        for marker in ("# NOTE-C newest, verify monthly", "# NOTE-C2 same number, different reason", "# NOTE-C3 inline"):
            self.assertLess(lines.index(marker), models_row, marker)
            self.assertGreater(lines.index(marker), lines.index("codex-api-key:"), marker)
        self.assertEqual(self.entry(text, "codex-api-key", "gpt-9.1"),
                         ["- name: gpt-9.1", "# NOTE-A vendor caps this one", "max-context-length: 400000"])
        self.assertEqual(self.entry(text, "codex-api-key", "gpt-9.3-renamed"),
                         ["- name: gpt-9.3-renamed", "max-context-length: 400000"])
        self.assertEqual(self.roundtrip(), text)

    def test_a_note_follows_a_plain_model_that_gains_settings(self):
        self.write("version: 1\nsites:\n- host: fixture.invalid\n  sections:\n    codex-api-key:\n      mode: replace\n"
                   "      models:\n      - gpt-9.1\n      # NOTE-P keep: only this site has it\n      - gpt-9.2  # NOTE-Q inline\n"
                   "      - gpt-9.3\n")

        def add_setting(_glob, sites):
            self.models(sites)[1]["required"] = True
        text = self.roundtrip(add_setting)
        self.assertEqual(self.line_above(text, "- name: gpt-9.2  # NOTE-Q inline"), "# NOTE-P keep: only this site has it")
        self.assertEqual(yaml.safe_load(text)["sites"][0]["sections"]["codex-api-key"]["models"],
                         ["gpt-9.1", {"name": "gpt-9.2", "required": True}, "gpt-9.3"])
        self.assertEqual(self.roundtrip(), text)

    def test_removing_every_model_keeps_the_notes_in_the_section(self):
        self.write(MODEL_NOTES)
        text = self.roundtrip(lambda _glob, sites: self.models(sites).clear())
        self.assert_each_note_once(text)
        lines = self.flat(text)
        empty_list = lines.index("models: []")
        for marker in ("# NOTE-A vendor caps this one", "# NOTE-C newest, verify monthly",
                       "# NOTE-C2 same number, different reason", "# NOTE-C3 inline"):
            self.assertLess(lines.index("codex-api-key:"), lines.index(marker), marker)
            self.assertLess(lines.index(marker), empty_list, marker)
        self.assertEqual(self.roundtrip(), text)

    def test_notes_can_never_change_the_saved_data(self):
        self.write(MODEL_NOTES)
        for mutate in (lambda _g, sites: self.models(sites).pop(0),
                       lambda _g, sites: self.models(sites).reverse(),
                       lambda _g, sites: self.models(sites).clear()):
            glob, sites = gui.load_sites_file(self.path)
            mutate(glob, sites)
            gui.save_sites_file(glob, sites, self.path)
            again_glob, again_sites = gui.load_sites_file(self.path)
            self.assertEqual(again_sites, sites)
            self.assertEqual(again_glob, glob)
            self.write(MODEL_NOTES)


# ---- 6. verified-on 的日期写法 ----

class VerifiedOnTests(DeclarationFileCase):
    TEMPLATE = ("version: 1\nsites:\n- host: fixture.invalid\n  sections:\n    codex-api-key:\n      mode: replace\n"
                "      # DATE-NOTE checked against the vendor page\n      verified-on: {DATE}\n      models:\n      - gpt-9.1\n")

    def test_a_hand_written_date_is_not_given_quotes(self):
        for written in ("2026-11-01", "'2026-11-01'", "2026-11-01 08:30:00", "20261101", "checked in november"):
            with self.subTest(written=written):
                text = self.TEMPLATE.format(DATE=written)
                if os.path.exists(self.path + ".bak"):
                    os.unlink(self.path + ".bak")
                self.write(text)
                self.assertEqual(self.roundtrip(), text)
                self.assertFalse(os.path.exists(self.path + ".bak"), "没改动的文件不该被改写")

    def test_the_generator_reads_both_spellings_the_same(self):
        seen = []
        for written in ("2026-11-01", "'2026-11-01'"):
            self.write(self.TEMPLATE.format(DATE=written))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                    patch.object(core, "SITE_SECTIONS", copy.deepcopy(core.SITE_SECTIONS)):
                core.load_sites(self.path, {})
                seen.append(core.SITE_SECTIONS[("fixture.invalid", "codex-api-key")].verified_on)
        self.assertEqual(seen, ["2026-11-01", "2026-11-01"])


# ---------------------------------------------------------------------------
# 界面
# ---------------------------------------------------------------------------

CONFIG = """port: 8317
codex-api-key:
  - api-key: "synthetic-key-a"
    base-url: "https://fixture.invalid/v1"
    priority: 3
    models:
      - name: "gpt-9.1"
        alias: ""
"""
ACCOUNTS = "https://fixture.invalid,synthetic-key-a,codex\n"
EMPTY_DENY = ("version: 1\nglobal:\n  # DENY-NOTE list the sites that must never be probed\n  probe-deny: []\n"
              "sites:\n- host: fixture.invalid\n  sections: {}\n")
DECLARED_WITH_PROPS = ("# HEAD-NOTE hand written\nversion: 1\nsites:\n- host: fixture.invalid\n  sections:\n"
                       "    codex-api-key:\n      mode: replace\n"
                       "      props:\n        priority: 9\n      models:\n      - gpt-9.1\n      - gpt-custom-1\n")


@unittest.skipUnless(HAS_DISPLAY, "没有可用的图形环境")
class GuiSandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.box = self.tmp.name
        self.sites_file = os.path.join(self.box, "custom_models.yaml")
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.dialogs = []
        self.stack.enter_context(patch.object(core, "_KNOWN_SECRETS", set()))
        for name in ("SITE_SECTIONS", "SECTION_FIELDS", "ACTIVE_CATALOG"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        # 界面启动时会把文件里的禁探名单灌进 probe 模块；用完即还，不影响同一进程里的其它测试。
        self.stack.enter_context(patch.object(gui.probe, "PROBE_DENY_EXTRA", set()))
        self.stack.enter_context(patch.object(core, "program_dir", return_value=self.box))
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value={}))
        self.stack.enter_context(patch.object(gui, "_load_vendor_facts", lambda: None))
        gui._CATALOG_CACHE.update(cat=None, tried=False)
        gui._PLAN_MODELS_CACHE.update(key=None, val=None)
        for kind, answer in (("showinfo", "ok"), ("showwarning", "ok"), ("showerror", "ok"), ("askyesno", True)):
            self.stack.enter_context(patch.object(
                gui.messagebox, kind,
                side_effect=lambda title=None, message=None, _kind=kind, _answer=answer, **_kw:
                self.dialogs.append((_kind, title, message)) or _answer))
        for target, name in ((socket, "create_connection"), (socket.socket, "connect"),
                             (core.urllib.request, "urlopen"), (core.urllib.request, "build_opener")):
            self.stack.enter_context(patch.object(target, name, side_effect=AssertionError("network forbidden")))

    def start(self, sites_text, config=CONFIG, accounts=ACCOUNTS):
        for name, text in (("config.yaml", config), ("accounts.txt", accounts), ("custom_models.yaml", sites_text)):
            with open(os.path.join(self.box, name), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            app = gui.App()
        app.withdraw()
        app.update()
        self.addCleanup(self.destroy, app)
        self.started = []
        app.gen_tab._start_job = lambda argv, cfg, **_kwargs: self.started.append(argv)
        # 对话框一律用替身；wait_window 等的是一个并不存在的窗口，直接返回。
        app.wait_window = lambda _window=None: None
        return app

    @staticmethod
    def destroy(app):
        try:
            app.destroy()
        except Exception:  # noqa: BLE001
            pass

    def generate(self, app):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            app.gen_tab.run()
        app.update()

    def saved(self):
        with open(self.sites_file, encoding="utf-8", newline="") as handle:
            return handle.read()

    def select(self, app, host="fixture.invalid"):
        app.site_tab.host_var.set(host)
        app.site_tab.refresh_sections()
        app.update_idletasks()

    @staticmethod
    def section_box(app, section="codex-api-key"):
        return next(widget for widget in app.site_tab.body.winfo_children()
                    if isinstance(widget, gui.SectionBox) and widget.section == section)

    @staticmethod
    def radios(widget):
        for child in widget.winfo_children():
            if isinstance(child, ttk.Radiobutton):
                yield child
            yield from GuiSandboxTests.radios(child)

    def choose_mode(self, app, mode, section="codex-api-key"):
        next(radio for radio in self.radios(self.section_box(app, section)) if str(radio.cget("value")) == mode).invoke()
        app.update_idletasks()

    def edit_props(self, box, change):
        """走一遍「站点属性…」：对话框用替身，返回在现有属性上做了 change 之后的结果。"""
        class FakePropertyDialog:
            def __init__(self, _master, _section, props=None, host=""):
                self.result = change(dict(props or {}))
        with patch.object(gui, "PropertyDialog", FakePropertyDialog):
            box.edit_props()

    def notice(self, box):
        """模式选项下面那条「不会保存」的提示：没显示时返回空串。"""
        return box.unsaved.cget("text") if box.unsaved.winfo_manager() else ""

    def declared_section(self, section="codex-api-key"):
        document = yaml.safe_load(self.saved())
        for site in document.get("sites") or []:
            if site["host"] == "fixture.invalid":
                return (site.get("sections") or {}).get(section)
        return None

    # ---- 3. 「跟随来源目录」时改了东西 ----

    def test_browsing_an_undeclared_section_shows_no_notice(self):
        app = self.start("version: 1\nsites: []\n")
        self.select(app)
        box = self.section_box(app)
        self.assertEqual(box.mode_var.get(), gui.MODE_AUTO)
        self.assertEqual(self.notice(box), "")
        self.assertIn("priority=3", box.prop_lbl.cget("text"))
        self.assertNotIn("未保存", box.prop_lbl.cget("text"))
        self.assertNotIn("已改", box.prop_lbl.cget("text"))

    def test_a_property_change_while_following_the_catalog_is_shown_as_not_saved(self):
        app = self.start("version: 1\nsites: []\n")
        self.select(app)
        box = self.section_box(app)
        self.edit_props(box, lambda props: {**props, "priority": 9})
        shown = box.prop_lbl.cget("text")
        self.assertNotIn("已改", shown, "没保存的改动不能显示成已改")
        self.assertIn("改动未保存", shown)
        self.assertIn("priority=3", shown, "这一行要显示配置里实际会留下的值")
        self.assertNotIn("priority=9", shown)
        self.assertIn("属性", self.notice(box))
        self.assertIn("不会保存", self.notice(box))
        self.assertTrue([d for d in self.dialogs if d[0] == "showinfo" and "不会保存" in d[2]], "改完当场要说明")
        # 显示的与保存的一致：声明里确实没有这一段。
        self.assertEqual(app.site_tab.sites, [])
        self.generate(app)
        self.assertEqual(len(self.started), 1)
        self.assertIsNone(self.declared_section())
        self.assertNotIn("priority", self.saved())

    def test_choosing_a_mode_afterwards_saves_the_pending_property_change(self):
        app = self.start("version: 1\nsites: []\n")
        self.select(app)
        box = self.section_box(app)
        self.edit_props(box, lambda props: {**props, "priority": 9})
        self.choose_mode(app, "append")
        shown = box.prop_lbl.cget("text")
        self.assertIn("priority=9", shown)
        self.assertIn("已改", shown)
        self.assertNotIn("未保存", shown)
        self.assertEqual(self.notice(box), "")
        self.generate(app)
        self.assertEqual(self.declared_section()["props"]["priority"], 9)
        # 再切回「跟随来源目录」：声明撤掉，界面随即改口。
        self.choose_mode(app, gui.MODE_AUTO)
        self.assertIn("改动未保存", box.prop_lbl.cget("text"))
        self.assertNotIn("已改", box.prop_lbl.cget("text"))
        self.assertIn("不会保存", self.notice(box))
        self.generate(app)
        self.assertIsNone(self.declared_section())

    def test_a_property_dialog_closed_without_changes_says_nothing(self):
        app = self.start("version: 1\nsites: []\n")
        self.select(app)
        box = self.section_box(app)
        self.edit_props(box, lambda props: props)
        self.assertEqual(self.notice(box), "")
        self.assertEqual(self.dialogs, [])
        self.assertNotIn("未保存", box.prop_lbl.cget("text"))

    def test_a_model_change_while_following_the_catalog_is_flagged_too(self):
        app = self.start("version: 1\nsites: []\n")
        self.select(app)
        box = self.section_box(app)

        class FakeModelDialog:
            def __init__(self, _master, _section, model=None):
                self.result = {"name": "gpt-custom-1"}
        with patch.object(gui, "ModelDialog", FakeModelDialog):
            box.add_model()
        self.assertIn("模型列表", self.notice(box))
        self.assertNotIn("属性", self.notice(box))
        self.assertEqual(app.site_tab.sites, [])
        self.generate(app)
        self.assertIsNone(self.declared_section())
        self.choose_mode(app, "replace")
        self.assertEqual(self.notice(box), "")
        self.generate(app)
        self.assertEqual(self.declared_section()["models"], ["gpt-9.1", "gpt-custom-1"])

    def test_a_declared_section_shows_changed_and_never_the_notice(self):
        app = self.start(DECLARED_WITH_PROPS)
        self.select(app)
        box = self.section_box(app)
        self.assertEqual(self.notice(box), "")
        self.assertIn("priority=9", box.prop_lbl.cget("text"))
        self.assertIn("已改", box.prop_lbl.cget("text"))
        self.generate(app)
        self.assertEqual(self.saved(), DECLARED_WITH_PROPS)

    # ---- 4. 禁探名单 ----

    def test_an_explicit_empty_deny_list_survives_generating(self):
        app = self.start(EMPTY_DENY)
        self.assertEqual(app.load_errors, {})
        self.assertEqual(app.sites_glob.get("probe-deny"), [])
        for _ in range(2):
            self.generate(app)
        self.assertEqual(len(self.started), 2)
        self.assertEqual(self.saved(), EMPTY_DENY)
        self.assertFalse(os.path.exists(self.sites_file + ".bak"))

    def test_saving_the_deny_dialog_keeps_an_explicit_empty_list_and_still_drops_an_emptied_one(self):
        app = self.start(EMPTY_DENY)

        def save_dialog(result):
            class FakeDenyListDialog:
                # 对话框现在由调用方把声明文件里的名单条目交给它（entries / unknown）。
                def __init__(self, _master, entries=None, unknown=()):
                    self.result = result
            with patch.object(gui, "DenyListDialog", FakeDenyListDialog):
                app.site_tab.manage_deny()
        save_dialog([])
        self.generate(app)
        self.assertEqual(self.saved(), EMPTY_DENY)
        save_dialog(["denied.invalid"])
        self.assertEqual(gui.probe.deny_list()["extra"], ["denied.invalid"])
        self.generate(app)
        self.assertEqual(yaml.safe_load(self.saved())["global"]["probe-deny"], ["denied.invalid"])
        # 把填过的名单清空（确认后）：与原来一样，这个键不再写。
        save_dialog([])
        self.generate(app)
        self.assertNotIn("probe-deny", yaml.safe_load(self.saved()).get("global") or {})
        self.assertEqual(gui.probe.deny_list()["extra"], [])

    def test_a_scalar_deny_list_is_a_read_failure_and_is_never_split_into_letters(self):
        text = "version: 1\nglobal:\n  probe-deny: denied.invalid\nsites:\n- host: fixture.invalid\n  sections: {}\n"
        app = self.start(text)
        self.assertIn("站点声明 custom_models.yaml", app.load_errors)
        self.assertIn("probe-deny", app.load_errors["站点声明 custom_models.yaml"])
        self.assertEqual([host for host in gui.probe.deny_list()["extra"] if len(host) == 1], [],
                         "名单被拆成了单个字符")
        self.assertNotIsInstance(app.sites_glob.get("probe-deny"), str)
        app.update()
        self.assertTrue([d for d in self.dialogs if d[0] == "showerror"], "启动时应弹窗说明")
        self.generate(app)
        self.assertEqual(self.started, [], "读取失败时不该启动生成")
        self.assertEqual(self.saved(), text)
        self.assertFalse(os.path.exists(self.sites_file + ".bak"))


if __name__ == "__main__":
    unittest.main()
