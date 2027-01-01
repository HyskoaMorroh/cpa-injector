"""界面与入口脚本的六件事：名单条目不悄悄消失、写得出就读得回、代码页、程序外改动、属性提示、工具箱入口。

每一组对应一类用合成数据复现出的问题：
  1. 声明文件的自定义禁探名单里，生成器认可但 probe.py 认不出的条目（如带 * 通配符）被界面丢掉：
     摘要和「管理黑名单」里都看不到，点一次保存它就从文件里消失，生成器「名单里有认不出的条目
     就整次不检测」的保护随之解除；
  2. 界面能写出生成器不接受的内容（不合规的模型名、端口不是数字的上游地址），下次启动被判为
     读取失败、禁止生成，而界面里已经改不了；界面读得出、只是生成器不接受的文件同样被锁死；
  3. 垫片回退按 OEM 代码页输出解释器路径，控制台代码页不同时（程序自己会把它切到 65001）
     路径变成乱码，报错还把原因说反；
  4. 同一次运行里第二次起的改写不留备份，程序开着时手工改过的内容被整份覆盖后无处找回；
  5. 把已声明的段改回「跟随来源目录」时，没动过属性也提示「属性改动不会保存」；
  6. CPA工具箱.cmd 经 CALL 启动 ps-run.cmd，目录名带 % 或 ^ 时打不开。
全部为合成数据；不联网，不弹出任何对话框，不运行真实生成器和真实工具箱。
"""
import contextlib
import copy
import dis
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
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
ACCOUNTS_FILE = "# HEAD-NOTE my accounts\n" + ACCOUNTS
SITE_HEAD = ("# HEAD-NOTE hand written\nversion: 1\nsites:\n- host: fixture.invalid\n  sections:\n"
             "    codex-api-key:\n      mode: replace\n")
VALID_SITES = SITE_HEAD + "      models:\n      - gpt-9.1\n"
BAD_MODEL_SITES = SITE_HEAD + "      models:\n      - gpt-9.1\n      - gpt-5 (new)\n"
TWO_RECORDS = (VALID_SITES + "- host: fixture.invalid\n  update: true\n  sections:\n    codex-api-key:\n"
               "      mode: replace\n      models:\n      - gpt-9.1\n")
WILDCARD = "*.shop.fixture.invalid"
DENY_SITES = ("version: 1\nglobal:\n  # DENY-NOTE never probe these\n  probe-deny:\n  - '" + WILDCARD + "'\n"
              "  - other.fixture.invalid\nsites:\n- host: fixture.invalid\n  sections: {}\n")


def var(value):
    return SimpleNamespace(get=lambda: value)


class Dialogs:
    """把 messagebox 换成记录器：一个真实的对话框都不弹。"""

    def __init__(self, case, confirm=True):
        self.shown = []
        self.confirm = confirm
        for kind in ("showinfo", "showwarning", "showerror", "askyesno"):
            keeper = patch.object(gui.messagebox, kind, side_effect=self.recorder(kind))
            keeper.start()
            case.addCleanup(keeper.stop)

    def recorder(self, kind):
        def record(title=None, message=None, **_kw):
            self.shown.append((kind, title, message))
            return self.confirm if kind == "askyesno" else "ok"
        return record

    def of(self, kind):
        return [entry for entry in self.shown if entry[0] == kind]

    def text(self):
        return "\n".join("%s\n%s" % (title, message) for _kind, title, message in self.shown)


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = self.tmp.name
        self.accounts = os.path.join(self.folder, "accounts.txt")
        self.sites = os.path.join(self.folder, "custom_models.yaml")
        # 读账号表会把密钥登记进生成器的打码名单；用完即还，不影响同一进程里的其它测试。
        for target, name, value in ((core, "_KNOWN_SECRETS", set()), (gui.probe, "PROBE_DENY_EXTRA", set())):
            keeper = patch.object(target, name, value)
            keeper.start()
            self.addCleanup(keeper.stop)
        gui.take_write_notes()

    def put(self, path, text):
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def get(self, path):
        with open(path, encoding="utf-8", newline="") as handle:
            return handle.read()

    def names(self):
        return sorted(os.listdir(self.folder))


# ---------------------------------------------------------------------------
# 1. 禁探名单：来自文件的条目一条都不能因为界面操作而悄悄消失
# ---------------------------------------------------------------------------

class DenyListTests(TempCase):
    def tab(self, entries):
        app = SimpleNamespace(sites_glob={"probe-deny": list(entries)}, wait_window=lambda _w=None: None,
                              refresh_status=lambda: None)
        return SimpleNamespace(app=app, _refresh_probe_ui=lambda: None)

    def save_dialog(self, tab, edit=lambda text: text):
        """走一遍「管理黑名单」：文本框按真实的预填内容填好，edit 是使用者对它的改动，然后点保存。"""
        seen = {}
        real = gui.DenyListDialog

        class StandInDialog:
            def __init__(inner, _master, entries=None, unknown=()):
                inner.result = None
                seen["prefill"] = real.prefill_lines(entries, unknown)
                text = edit("\n".join(seen["prefill"]))
                inner.txt = SimpleNamespace(get=lambda *_a: text)
                real._ok(inner)                      # 真实的「保存黑名单」

            def destroy(inner):
                seen["closed"] = True

        with patch.object(gui, "DenyListDialog", StandInDialog):
            gui.SiteTab.manage_deny(tab)
        return seen

    def test_entries_probe_cannot_recognise_are_told_apart_not_dropped(self):
        known, unknown = gui.split_deny_entries(
            [WILDCARD, "https://Other.Fixture.invalid/v1", "foo bar.fixture.invalid", "", "other.fixture.invalid"])
        self.assertEqual(known, ["other.fixture.invalid"])
        self.assertEqual(unknown, [WILDCARD, "foo bar.fixture.invalid"])
        # 这些正是生成器收下、probe.py 却认不出的写法：生成器因此整次不检测。
        self.assertEqual(sorted(core._probe_deny_hosts(unknown)), sorted(unknown))
        self.assertEqual([gui.probe.normalize_host(item) for item in unknown], ["", ""])

    def test_the_dialog_shows_the_unrecognised_entry_and_saving_untouched_keeps_it(self):
        dialogs = Dialogs(self)
        tab = self.tab([WILDCARD, "other.fixture.invalid"])
        seen = self.save_dialog(tab)
        self.assertEqual(seen["prefill"], ["other.fixture.invalid", WILDCARD], "认不出的条目要出现在文本框里")
        self.assertNotIn("closed", seen, "认不出的行还在时保存不了")
        self.assertIn(WILDCARD, dialogs.of("showwarning")[0][2])
        self.assertEqual(tab.app.sites_glob["probe-deny"], [WILDCARD, "other.fixture.invalid"])

    def test_deleting_the_unrecognised_line_asks_first_and_no_keeps_it(self):
        dialogs = Dialogs(self, confirm=False)
        tab = self.tab([WILDCARD, "other.fixture.invalid"])
        self.save_dialog(tab, lambda text: text.replace(WILDCARD, ""))
        asked = dialogs.of("askyesno")
        self.assertEqual(len(asked), 1, "名单里少了一条必须先确认")
        self.assertIn(WILDCARD, asked[0][2])
        self.assertIn("不发任何检测请求", asked[0][2])
        self.assertEqual(tab.app.sites_glob["probe-deny"], [WILDCARD, "other.fixture.invalid"])

    def test_deleting_the_unrecognised_line_after_confirming_removes_it(self):
        dialogs = Dialogs(self, confirm=True)
        tab = self.tab([WILDCARD, "other.fixture.invalid"])
        self.save_dialog(tab, lambda text: text.replace(WILDCARD, ""))
        self.assertEqual(len(dialogs.of("askyesno")), 1)
        self.assertEqual(tab.app.sites_glob["probe-deny"], ["other.fixture.invalid"])

    def test_rewriting_the_line_as_a_host_name_makes_it_effective(self):
        Dialogs(self, confirm=True)
        tab = self.tab([WILDCARD, "other.fixture.invalid"])
        self.save_dialog(tab, lambda text: text.replace(WILDCARD, "shop.fixture.invalid"))
        self.assertEqual(tab.app.sites_glob["probe-deny"], ["other.fixture.invalid", "shop.fixture.invalid"])
        self.assertEqual(gui.split_deny_entries(tab.app.sites_glob["probe-deny"])[1], [])
        self.assertFalse(gui.probe.probe_allowed("api.shop.fixture.invalid")[0])

    def test_any_entry_that_goes_missing_is_confirmed_and_adding_is_not(self):
        dialogs = Dialogs(self, confirm=True)
        tab = self.tab(["https://first.fixture.invalid/v1", "second.fixture.invalid"])
        self.save_dialog(tab, lambda text: text + "\nthird.fixture.invalid")
        self.assertEqual(dialogs.of("askyesno"), [], "只增不减不用确认")
        self.assertEqual(tab.app.sites_glob["probe-deny"],
                         ["first.fixture.invalid", "second.fixture.invalid", "third.fixture.invalid"])
        self.save_dialog(tab, lambda text: text.replace("second.fixture.invalid", ""))
        self.assertEqual(len(dialogs.of("askyesno")), 1)
        self.assertIn("second.fixture.invalid", dialogs.of("askyesno")[0][2])
        self.assertEqual(tab.app.sites_glob["probe-deny"], ["first.fixture.invalid", "third.fixture.invalid"])

    def test_the_list_is_taken_from_the_file_not_from_what_probe_kept_in_memory(self):
        # probe 模块内存里的名单是空的（或被别的运行改过）时，文件里的条目照样出现在对话框里。
        Dialogs(self)
        gui.probe.set_deny_hosts([])
        tab = self.tab(["kept.fixture.invalid"])
        seen = self.save_dialog(tab)
        self.assertEqual(seen["prefill"], ["kept.fixture.invalid"])
        self.assertEqual(tab.app.sites_glob["probe-deny"], ["kept.fixture.invalid"])

    def test_a_built_in_host_repeated_in_the_file_stays_in_the_file(self):
        dialogs = Dialogs(self)
        builtin = sorted(gui.PROBE_DENY)[0]
        tab = self.tab([builtin, "other.fixture.invalid"])
        seen = self.save_dialog(tab)
        self.assertEqual(seen["prefill"], ["other.fixture.invalid"])
        self.assertEqual(dialogs.of("askyesno"), [])
        self.assertEqual(tab.app.sites_glob["probe-deny"], sorted([builtin, "other.fixture.invalid"]))

    def test_while_an_entry_is_unrecognised_no_site_is_shown_as_probeable(self):
        tab = self.tab([WILDCARD])
        tab._deny_unknown = lambda: gui.SiteTab._deny_unknown(tab)
        self.assertEqual(gui.SiteTab._probe_denied(tab, "fixture.invalid"), (True, gui.DENY_UNKNOWN_REASON))
        builtin = sorted(gui.PROBE_DENY)[0]
        self.assertNotEqual(gui.SiteTab._probe_denied(tab, builtin)[1], gui.DENY_UNKNOWN_REASON)
        tab.app.sites_glob["probe-deny"] = ["other.fixture.invalid"]
        self.assertEqual(gui.SiteTab._probe_denied(tab, "fixture.invalid"), (False, ""))

    def test_saving_the_file_without_opening_the_dialog_keeps_every_entry(self):
        self.put(self.sites, DENY_SITES)
        glob, sites = gui.load_sites_file(self.sites)
        self.assertEqual(glob["probe-deny"], [WILDCARD, "other.fixture.invalid"])
        gui.save_sites_file(glob, sites, self.sites)
        self.assertEqual(self.get(self.sites), DENY_SITES)


# ---------------------------------------------------------------------------
# 2. 界面收下的内容，生成器都读得回来
# ---------------------------------------------------------------------------

class DialogVerdictTests(TempCase):
    def model_dialog(self, name, context="", levels=""):
        closed = []
        dialog = SimpleNamespace(_original_model={"name": "gpt-9.1"}, name_var=var(name), disp_var=var(""),
                                 ctx_var=var(context), ref_var=var(""), think_var=var(levels), compat_var=var(False),
                                 fmap_var=var(False), extra_vars={}, mod_var=None, result=None,
                                 destroy=lambda: closed.append(True))
        gui.ModelDialog._ok(dialog)
        return dialog.result, bool(closed)

    def test_model_names_the_generator_refuses_never_leave_the_dialog(self):
        dialogs = Dialogs(self)
        for name in ("gpt-5 (new)", "deepseek/deepseek-r1:free", "gpt 9", "-leading-dash", "名字", "x" * 201):
            with self.subTest(name=name[:30]):
                with self.assertRaises(core.InjectorError):
                    core._validate_model_name(name, "fixture")
                del dialogs.shown[:]
                self.assertEqual(self.model_dialog(name), (None, False))
                self.assertEqual(len(dialogs.of("showwarning")), 1)

    def test_model_names_the_generator_accepts_pass_as_before(self):
        dialogs = Dialogs(self)
        for name in ("gpt-9.1", "vendor/model_1.2-preview", "9-sol"):
            with self.subTest(name=name):
                result, closed = self.model_dialog(name)
                self.assertEqual(result["name"], name)
                self.assertTrue(closed)
        self.assertEqual(dialogs.shown, [])

    def test_context_length_and_thinking_levels_follow_the_generator_too(self):
        dialogs = Dialogs(self)
        for context, levels in (("0", ""), ("-5", ""), ("", "low,ultra-fixture")):
            with self.subTest(context=context, levels=levels):
                del dialogs.shown[:]
                self.assertEqual(self.model_dialog("gpt-9.1", context, levels), (None, False))
                self.assertEqual(len(dialogs.of("showwarning")), 1)
        result, _closed = self.model_dialog("gpt-9.1", "400000", "low, HIGH")
        self.assertEqual((result["max-context-length"], result["thinking"]["levels"]), (400000, ["low", "HIGH"]))
        self.put(self.sites, SITE_HEAD + "      models:\n      - name: gpt-9.1\n        max-context-length: 400000\n"
                                         "        thinking:\n          levels: [low, HIGH]\n")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(core, "SITE_SECTIONS", copy.deepcopy(core.SITE_SECTIONS)):
            core.load_sites(self.sites, {})

    def account_dialog(self, url, types=("codex", "claude")):
        closed = []
        dialog = SimpleNamespace(url_var=var(url), key_var=var("synthetic-key-zz"),
                                 type_vars={kind: var(kind in types) for kind in ("codex", "claude", "gemini", "openai")},
                                 result=None, destroy=lambda: closed.append(True))
        gui.AccountDialog._ok(dialog)
        return dialog.result, bool(closed)

    def test_addresses_the_generator_refuses_never_leave_the_dialog(self):
        dialogs = Dialogs(self)
        for url in ("https://fixture.invalid:abc", "https://fixture.invalid/v1?x=1", "https://fix ture.invalid",
                    "ftp://fixture.invalid", "https://fixture.invalid:99999", "https://", "http://[::1",
                    "https://user:secret-in-url@fixture.invalid"):
            with self.subTest(url=url):
                del dialogs.shown[:]
                self.assertEqual(self.account_dialog(url), (None, False))
                self.assertEqual(len(dialogs.of("showwarning")), 1)
                self.assertNotIn("synthetic-key", dialogs.text())
                self.assertNotIn("secret-in-url", dialogs.text())

    def test_addresses_the_dialog_accepts_can_be_saved_and_read_back(self):
        dialogs = Dialogs(self)
        rows = []
        for url in ("https://fixture.invalid", "fixture.invalid/v1", "https://fixture.invalid:8443/v1",
                    "http://second.invalid/tenant-a", "https://[2001:db8::2]:8443"):
            result, closed = self.account_dialog(url)
            self.assertTrue(closed, url)
            rows.append(result)
        self.assertEqual(dialogs.shown, [])
        gui.save_accounts_file(rows, self.accounts)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(gui.load_accounts_file(self.accounts), rows)

    def bulk(self, text):
        closed = []
        dialog = SimpleNamespace(txt=SimpleNamespace(get=lambda *_a: text), result=None,
                                 destroy=lambda: closed.append(True))
        gui.BulkPasteDialog._ok(dialog)
        return dialog.result, bool(closed)

    def test_bulk_paste_refuses_lines_the_generator_would_refuse(self):
        dialogs = Dialogs(self)
        good = "https://fixture.invalid,synthetic-key-a,codex\n"
        for label, bad, expected in (
                ("类型不认识", "https://second.invalid,synthetic-key-b,codexx\n", "第 2 行：不认识的类型 codexx"),
                ("端口不是数字", "https://second.invalid:abc,synthetic-key-b,codex\n", "第 2 行的上游地址有问题"),
                ("密钥写在类型列", "https://second.invalid,codex,Synthetic-Key-In-Type-Column-0001\n", "内容已隐去")):
            with self.subTest(case=label):
                del dialogs.shown[:]
                self.assertEqual(self.bulk(good + bad), (None, False), "有问题的行在，一行都不加")
                self.assertIn(expected, dialogs.of("showwarning")[0][2])
                self.assertNotIn("synthetic-key", dialogs.text().lower())
        del dialogs.shown[:]
        result, closed = self.bulk(good + "https://second.invalid,synthetic-key-b\n# note\nsecond.invalid/v1,synthetic-key-c,GPT,claude\n")
        self.assertTrue(closed)
        self.assertEqual([row["types"] for row in result], [["codex"], ["codex", "claude"], ["gpt", "claude"]])
        self.assertEqual(dialogs.shown, [])
        gui.save_accounts_file(result, self.accounts)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(gui.load_accounts_file(self.accounts), result)


class StagingTests(TempCase):
    """生成前把将要写出的内容整体问一遍生成器：不通过就不动真实文件，并指出是哪一项。"""

    ROWS = [{"url": "https://fixture.invalid", "key": "synthetic-key-a", "types": ["codex"]}]

    def site(self, *models, mode="replace"):
        return [{"host": "fixture.invalid", "note": "", "probe": False, "update": False,
                 "sections": {"codex-api-key": {"mode": mode, "models": [{"name": name} for name in models],
                                                "base_path": "", "verified_on": "", "source": "", "props": {}}}}]

    def prepare(self):
        self.put(self.accounts, ACCOUNTS_FILE)
        self.put(self.sites, VALID_SITES)

    def stage(self, rows, sites, preview=False):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return gui.stage_generation_inputs(rows, {}, sites, self.accounts, self.sites, preview=preview)

    def assert_untouched(self):
        self.assertEqual(self.get(self.accounts), ACCOUNTS_FILE)
        self.assertEqual(self.get(self.sites), VALID_SITES)
        self.assertEqual(self.names(), ["accounts.txt", "custom_models.yaml"])

    def test_a_model_name_the_generator_refuses_stops_before_any_file_is_touched(self):
        self.prepare()
        for preview in (False, True):
            with self.subTest(preview=preview):
                with self.assertRaises(gui.GeneratorRefusal) as caught:
                    self.stage(self.ROWS, self.site("gpt-9.1", "gpt-5 (new)"), preview)
                reason = caught.exception.problems["站点声明 custom_models.yaml"]
                # 指出是哪个站、哪一段、第几个模型。
                self.assertIn("fixture.invalid/codex-api-key.models[1]", reason)
                self.assertIn("gpt-5 (new)", reason)
                self.assertNotIn(tempfile.gettempdir(), str(caught.exception))
                self.assert_untouched()

    def test_other_content_the_generator_refuses_is_stopped_the_same_way(self):
        self.prepare()
        cases = {
            "同一段里重复的模型": self.site("gpt-9.1", "gpt-9.1"),
            "不认识的 mode": self.site("gpt-9.1", mode="overwrite"),
            "主机名的端口不是数字": [dict(self.site("gpt-9.1")[0], host="fixture.invalid:abc")],
        }
        for label, sites in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(gui.GeneratorRefusal) as caught:
                    self.stage(self.ROWS, sites)
                self.assertIn("站点声明 custom_models.yaml", caught.exception.problems)
                self.assert_untouched()

    def test_an_account_address_the_generator_refuses_is_named_without_its_key(self):
        self.prepare()
        rows = self.ROWS + [{"url": "https://second.invalid:abc", "key": "synthetic-key-b", "types": ["codex"]},
                            {"url": "https://user:secret-in-url@third.invalid", "key": "synthetic-key-c",
                             "types": ["claude"]}]
        with self.assertRaises(gui.GeneratorRefusal) as caught:
            self.stage(rows, self.site("gpt-9.1"))
        text = str(caught.exception)
        self.assertIn("账号表里第 2 个账号（地址 https://second.invalid:abc）", text, "要认得出是哪一个账号")
        self.assertIn("上游端口不是有效数字", text)
        self.assertIn("账号表里第 3 个账号（地址 https://…@third.invalid）", text)
        self.assertNotIn("synthetic-key", text)
        self.assertNotIn("secret-in-url", text)
        self.assert_untouched()

    def test_an_address_field_that_may_hold_a_key_is_never_quoted(self):
        # 列填串了：地址一栏里是密钥。只说是第几个账号，不把那一栏的内容抄进弹窗。
        for url in ("Synthetic-Key-In-Address-Field:x1", "https://second.invalid/v1?token=synthetic-key-in-query",
                    "https://second.invalid/synthetic-key-in-path?x=1", "https://second.invalid synthetic-key-b codex"):
            with self.subTest(url=url):
                self.prepare()
                rows = self.ROWS + [{"url": url, "key": "https://second.invalid", "types": ["codex"]}]
                with self.assertRaises(gui.GeneratorRefusal) as caught:
                    self.stage(rows, self.site("gpt-9.1"))
                text = str(caught.exception)
                self.assertIn("账号表里第 2 个账号", text)
                self.assertNotIn("synthetic-key", text.lower())
                self.assert_untouched()

    def test_anything_else_the_generator_says_about_the_accounts_names_the_account(self):
        self.prepare()
        rows = self.ROWS + [{"url": "https://second.invalid", "key": "synthetic-key-b", "types": ["codexx"]}]
        with self.assertRaises(gui.GeneratorRefusal) as caught:
            self.stage(rows, self.site("gpt-9.1"))
        reason = caught.exception.problems["账号表 accounts.txt"]
        self.assertIn("账号表里第 2 个账号（地址 https://second.invalid）", reason)
        self.assertIn("codexx", reason)
        self.assertNotIn("synthetic-key", reason)
        self.assertNotIn(tempfile.gettempdir(), reason)
        self.assert_untouched()

    def test_accepted_content_is_written_and_is_exactly_what_was_checked(self):
        self.prepare()
        rows = self.ROWS + [{"url": "https://second.invalid:8443/v1", "key": "synthetic-key-b", "types": ["claude"]}]
        accounts, sites, resource = self.stage(rows, self.site("gpt-9.1", "gpt-custom-1"))
        self.assertEqual((accounts, sites, resource), (self.accounts, self.sites, None))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(core, "SITE_SECTIONS", copy.deepcopy(core.SITE_SECTIONS)):
            self.assertEqual(len(core.read_accounts(self.accounts)), 2)
            core.load_sites(self.sites, {})
            self.assertEqual(gui.load_accounts_file(self.accounts), rows)
        self.assertEqual(self.names(), ["accounts.txt", "accounts.txt.bak", "custom_models.yaml", "custom_models.yaml.bak"])
        self.assertEqual(self.get(self.sites + ".bak"), VALID_SITES)

    def test_preview_checks_too_and_never_touches_the_real_files(self):
        self.prepare()
        accounts, sites, resource = self.stage(self.ROWS, self.site("gpt-9.1", "gpt-custom-1"), preview=True)
        try:
            self.assertNotEqual(os.path.dirname(accounts), self.folder)
            self.assertIn("gpt-custom-1", self.get(sites))
        finally:
            resource.cleanup()
        self.assert_untouched()

    def test_the_check_borrows_the_generator_verdict_without_leaving_traces(self):
        self.prepare()
        before = {name: getattr(core, name) for name in gui._CORE_SITE_STATE}
        self.assertEqual(sorted(before), sorted(gui._CORE_SITE_STATE), "生成器里少了这里要保全的状态")
        for sites in (self.site("gpt-9.1", "gpt-5 (new)"), self.site("gpt-9.1")):
            try:
                self.stage(self.ROWS, sites, preview=True)[2].cleanup()
            except gui.GeneratorRefusal:
                pass
            for name, value in before.items():
                self.assertIs(getattr(core, name), value, name)
            self.assertEqual(core._KNOWN_SECRETS, set())

    def test_the_names_of_the_state_to_keep_match_what_the_generator_resets(self):
        # core.load_sites 开头用 global 声明它要改写的状态；这里保全的名单要与之一致。
        stored = {item.argval for item in dis.get_instructions(core.load_sites.__code__)
                  if item.opname == "STORE_GLOBAL"}
        self.assertEqual(stored, set(gui._CORE_SITE_STATE))


class AccountLineNumberTests(TempCase):
    def test_a_bad_address_is_reported_with_its_line_and_without_the_key(self):
        cases = {
            "https://second.invalid:abc": "上游端口不是有效数字",
            "https://second.invalid/v1?x=1": "不能包含账号、查询参数或片段",
            "ftp://second.invalid": "须为 HTTP(S) URL",
            "http://[::1": "第 4 行",
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                text = "# HEAD-NOTE\nhttps://fixture.invalid,synthetic-key-a,codex\n\n%s,synthetic-key-b,codex,claude\n" % url
                self.put(self.accounts, text)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(core.InjectorError) as caught:
                        gui.load_accounts_file(self.accounts)
                shown = gui.load_failure_text({"账号表 accounts.txt": str(caught.exception)})
                self.assertIn("第 4 行", shown)
                self.assertIn(expected, shown)
                self.assertNotIn("synthetic-key", shown)
                self.assertEqual(self.get(self.accounts), text)
                self.assertEqual(core._KNOWN_SECRETS, set())


# ---------------------------------------------------------------------------
# 4. 备份：程序开着时被别人改过的内容，改写前另存一份
# ---------------------------------------------------------------------------

class OutsideEditBackupTests(TempCase):
    def copies(self):
        return [name for name in self.names() if name not in ("custom_models.yaml", "custom_models.yaml.bak")]

    def test_content_edited_outside_is_set_aside_before_it_is_overwritten(self):
        self.put(self.sites, "ORIGINAL\n")
        gui._write_text_with_backup(self.sites, "FIRST-REWRITE\n")
        self.assertEqual(gui.take_write_notes(), [])
        self.put(self.sites, "FIRST-REWRITE\nHAND-WRITTEN-LINE\n")
        gui._write_text_with_backup(self.sites, "SECOND-REWRITE\n")
        self.assertEqual(self.get(self.sites), "SECOND-REWRITE\n")
        self.assertEqual(self.get(self.sites + ".bak"), "ORIGINAL\n", ".bak 仍是第一次改写之前的内容")
        copies = self.copies()
        self.assertEqual(len(copies), 1)
        self.assertRegex(copies[0], r"^custom_models\.yaml\.\d{8}-\d{6}\.bak$")
        self.assertEqual(self.get(os.path.join(self.folder, copies[0])), "FIRST-REWRITE\nHAND-WRITTEN-LINE\n")
        notes = gui.take_write_notes()
        self.assertEqual(len(notes), 1)
        self.assertIn(copies[0], notes[0])
        self.assertIn("custom_models.yaml", notes[0])
        self.assertNotIn("HAND-WRITTEN-LINE", notes[0], "说明里不抄文件内容")
        self.assertEqual(gui.take_write_notes(), [], "说明取走之后不再重复")
        # 之后没有人动过文件：照旧不再留备份。
        gui._write_text_with_backup(self.sites, "THIRD-REWRITE\n")
        self.assertEqual(self.copies(), copies)
        self.assertEqual(gui.take_write_notes(), [])

    def test_two_outside_edits_in_the_same_second_get_two_copies_and_nothing_is_overwritten(self):
        self.put(self.sites, "ORIGINAL\n")
        gui._write_text_with_backup(self.sites, "REWRITE-0\n")
        with patch.object(gui.time, "strftime", return_value="20260102-030405"):
            for number in (1, 2, 3):
                self.put(self.sites, "OUTSIDE-EDIT-%d\n" % number)
                gui._write_text_with_backup(self.sites, "REWRITE-%d\n" % number)
        self.assertEqual(self.copies(), ["custom_models.yaml.20260102-030405-2.bak",
                                         "custom_models.yaml.20260102-030405-3.bak",
                                         "custom_models.yaml.20260102-030405.bak"])
        kept = sorted(self.get(os.path.join(self.folder, name)) for name in self.copies())
        self.assertEqual(kept, ["OUTSIDE-EDIT-1\n", "OUTSIDE-EDIT-2\n", "OUTSIDE-EDIT-3\n"])
        self.assertEqual(self.get(self.sites + ".bak"), "ORIGINAL\n")
        self.assertEqual(len(gui.take_write_notes()), 3)

    def test_content_that_is_already_kept_is_not_copied_again(self):
        self.put(self.sites, "ORIGINAL\n")
        gui._write_text_with_backup(self.sites, "FIRST-REWRITE\n")
        cases = {
            "有人把 .bak 里的原件放了回来": "ORIGINAL\n",
            "只是换行符被改成了 CRLF": "REWRITE-A\r\n",
        }
        gui._write_text_with_backup(self.sites, "REWRITE-A\n")
        for label, outside in cases.items():
            with self.subTest(case=label):
                with open(self.sites, "w", encoding="utf-8", newline="") as handle:
                    handle.write(outside)
                gui._write_text_with_backup(self.sites, "REWRITE-B\n")
                self.assertEqual(self.copies(), [])
                self.assertEqual(gui.take_write_notes(), [])
                gui._write_text_with_backup(self.sites, "REWRITE-A\n")
        self.assertEqual(self.get(self.sites + ".bak"), "ORIGINAL\n")

    def test_a_file_that_can_no_longer_be_decoded_is_set_aside_as_it_is(self):
        self.put(self.sites, "ORIGINAL\n")
        gui._write_text_with_backup(self.sites, "FIRST-REWRITE\n")
        with open(self.sites, "wb") as handle:
            handle.write(b"\xff\xfe not utf-8 any more\n")
        gui._write_text_with_backup(self.sites, "SECOND-REWRITE\n")
        self.assertEqual(len(self.copies()), 1)
        with open(os.path.join(self.folder, self.copies()[0]), "rb") as handle:
            self.assertEqual(handle.read(), b"\xff\xfe not utf-8 any more\n")

    def test_the_file_is_left_alone_when_the_copy_cannot_be_written(self):
        self.put(self.sites, "ORIGINAL\n")
        gui._write_text_with_backup(self.sites, "FIRST-REWRITE\n")
        self.put(self.sites, "OUTSIDE-EDIT\n")
        with patch.object(gui, "_set_aside", side_effect=PermissionError(13, "denied")):
            with self.assertRaises(OSError) as caught:
                gui._write_text_with_backup(self.sites, "SECOND-REWRITE\n")
        self.assertIn("没有改动", str(caught.exception))
        self.assertEqual(self.get(self.sites), "OUTSIDE-EDIT\n")
        self.assertEqual(self.copies(), [])

    def test_the_rule_for_the_plain_backup_is_unchanged(self):
        self.put(self.sites, "ORIGINAL\n")
        for number in range(4):
            gui._write_text_with_backup(self.sites, "REWRITE-%d\n" % number)
        self.assertEqual(self.get(self.sites + ".bak"), "ORIGINAL\n")
        self.assertEqual(self.copies(), [])
        # 程序打开后、第一次改写之前被改过的内容：就是 .bak 里那一份，不另存。
        other = os.path.join(self.folder, "accounts.txt")
        self.put(other, "EDITED-BEFORE-THE-FIRST-REWRITE\n")
        gui._write_text_with_backup(other, "REWRITE\n")
        self.assertEqual(self.get(other + ".bak"), "EDITED-BEFORE-THE-FIRST-REWRITE\n")
        self.assertEqual(self.names(), ["accounts.txt", "accounts.txt.bak", "custom_models.yaml", "custom_models.yaml.bak"])


# ---------------------------------------------------------------------------
# 5. 「跟随来源目录」的未保存提示：按实际会生效的结果比较
# ---------------------------------------------------------------------------

class UnsavedPropertyNoticeTests(unittest.TestCase):
    def changed(self, props, snap_props, key_props=None, mode=None):
        data = {"mode": "replace", "models": [{"name": "gpt-9.1"}], "base_path": "", "props": dict(props)}
        if key_props:
            data["key_props"] = key_props
        box = SimpleNamespace(mode_var=var(mode or gui.MODE_AUTO), data=data, snap_models=["gpt-9.1"],
                              snap_props=dict(snap_props))
        return gui.SectionBox._unsaved_in_auto(box)

    def test_a_declared_section_without_properties_of_its_own_has_nothing_unsaved(self):
        # 声明里没写 props、配置里有 priority 和 weight：改回「跟随来源目录」后属性还是配置里那些。
        self.assertEqual(self.changed({}, {"priority": 3, "weight": 2}), [])
        self.assertEqual(self.changed({"priority": 3}, {"priority": 3, "weight": 2}), [])
        self.assertEqual(self.changed({}, {}), [])

    def test_properties_that_would_really_change_something_are_still_reported(self):
        self.assertEqual(self.changed({"priority": 9}, {"priority": 3, "weight": 2}), ["属性"])
        self.assertEqual(self.changed({"prefix": "team-a"}, {"priority": 3}), ["属性"])
        self.assertEqual(self.changed({}, {"priority": 3}, key_props={"synthetic-key-a": {"priority": 9}}), ["属性"])
        self.assertEqual(self.changed({"priority": 9}, {"priority": 3}, mode="replace"), [], "只在跟随来源目录时提示")


# ---------------------------------------------------------------------------
# 界面（真实的 App，窗口一建好就隐藏；所有对话框都是替身）
# ---------------------------------------------------------------------------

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
        gui.take_write_notes()
        self.confirm = True
        for kind in ("showinfo", "showwarning", "showerror", "askyesno"):
            self.stack.enter_context(patch.object(
                gui.messagebox, kind,
                side_effect=lambda title=None, message=None, _kind=kind, **_kw:
                self.dialogs.append((_kind, title, message)) or (self.confirm if _kind == "askyesno" else "ok")))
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

    def generate(self, app, preview=False):
        app.gen_tab.preview_var.set(preview)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            app.gen_tab.run()
        app.update()

    def saved(self):
        with open(self.sites_file, encoding="utf-8", newline="") as handle:
            return handle.read()

    def of(self, kind):
        return [dialog for dialog in self.dialogs if dialog[0] == kind]

    def generator_accepts(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(core, "SITE_SECTIONS", copy.deepcopy(core.SITE_SECTIONS)):
            try:
                core.load_sites(self.sites_file, {})
            except core.InjectorError:
                return False
        return True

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

    def choose(self, box, mode):
        next(radio for radio in self.radios(box) if str(radio.cget("value")) == mode).invoke()
        box.update_idletasks()

    def save_deny_dialog(self, app, edit=lambda text: text):
        real = gui.DenyListDialog

        class StandInDialog:
            def __init__(inner, _master, entries=None, unknown=()):
                inner.result = None
                text = edit("\n".join(real.prefill_lines(entries, unknown)))
                inner.txt = SimpleNamespace(get=lambda *_a: text)
                real._ok(inner)

            def destroy(inner):
                pass
        with patch.object(gui, "DenyListDialog", StandInDialog):
            app.site_tab.manage_deny()

    # ---- 1. 禁探名单 ----

    def test_an_unrecognised_deny_entry_is_visible_and_survives_the_dialog_and_generating(self):
        app = self.start(DENY_SITES)
        self.assertEqual((app.load_errors, app.load_refusals), ({}, {}))
        self.assertEqual(app.sites_glob["probe-deny"], [WILDCARD, "other.fixture.invalid"])
        self.select(app)
        warning = app.site_tab.deny_warn.cget("text")
        self.assertTrue(app.site_tab.deny_warn.winfo_manager(), "提示要显示出来")
        self.assertIn(WILDCARD, warning)
        self.assertIn("认不出", warning)
        self.assertIn("改写", warning)
        # 认得出的那一条照常生效；认不出的那一条在时，哪个站都不显示成可以检测。
        self.assertFalse(gui.probe.probe_allowed("api.other.fixture.invalid")[0])
        self.assertEqual(str(app.site_tab.probe_chk.cget("state")), "disabled")
        self.assertIn("暂不能检测", app.site_tab.probe_lbl.cget("text"))
        # 打开「管理黑名单」什么都不改点保存：保存不了，名单原样。
        self.save_deny_dialog(app)
        self.assertEqual(app.sites_glob["probe-deny"], [WILDCARD, "other.fixture.invalid"])
        self.assertIn(WILDCARD, self.of("showwarning")[-1][2])
        self.generate(app)
        self.assertEqual(len(self.started), 1)
        self.assertEqual(self.saved(), DENY_SITES, "文件里的条目一条都不能少")
        self.assertFalse(os.path.exists(self.sites_file + ".bak"))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            kept, problem = core.read_probe_deny(self.sites_file)
        self.assertEqual((sorted(kept), problem), ([WILDCARD, "other.fixture.invalid"], ""))

    def test_the_total_switch_cannot_be_turned_on_while_an_entry_is_unrecognised(self):
        app = self.start(DENY_SITES)
        self.select(app)
        del self.dialogs[:]
        app.site_tab.probe_all_var.set(True)
        app.site_tab._on_probe_all_toggle()
        self.assertFalse(app.site_tab.probe_all_var.get())
        self.assertNotIn("probe-all", app.sites_glob)
        self.assertEqual(self.of("askyesno"), [])
        self.assertIn(WILDCARD, self.of("showwarning")[0][2])

    def test_batch_detection_is_checked_and_active_by_default(self):
        app = self.start(VALID_SITES)
        self.assertTrue(app.site_tab.probe_all_var.get())
        self.assertTrue(app.site_tab._batch_probe_confirmed)
        self.generate(app)
        self.assertIn("--probe-all", self.started[0])

    def test_default_batch_detection_ignores_saved_probe_all_value(self):
        text = DENY_SITES.replace("global:\n", "global:\n  probe-all: false\n")
        app = self.start(text)
        self.generate(app)
        self.assertEqual(len(self.started), 1)
        self.assertIn("--probe-all", self.started[0])
        log = app.gen_tab.log.get("1.0", "end")
        self.assertNotIn("--probe-site", self.started[0])
        self.assertNotIn("已发出", log)
        self.assertEqual(self.saved(), text)
        # 名单里没有认不出的条目时不多说这句话。
        other = self.start(text.replace("  - '" + WILDCARD + "'\n", ""))
        self.generate(other)
        self.assertNotIn("认不出", other.gen_tab.log.get("1.0", "end"))

    def test_removing_the_unrecognised_entry_needs_a_yes_and_then_reaches_the_file(self):
        app = self.start(DENY_SITES)
        self.select(app)
        self.confirm = False
        self.save_deny_dialog(app, lambda text: text.replace(WILDCARD, ""))
        self.assertEqual(len(self.of("askyesno")), 1)
        self.assertEqual(app.sites_glob["probe-deny"], [WILDCARD, "other.fixture.invalid"])
        self.confirm = True
        self.save_deny_dialog(app, lambda text: text.replace(WILDCARD, "shop.fixture.invalid"))
        self.assertEqual(app.sites_glob["probe-deny"], ["other.fixture.invalid", "shop.fixture.invalid"])
        self.assertFalse(app.site_tab.deny_warn.winfo_manager(), "改写之后提示收起")
        self.assertEqual(str(app.site_tab.probe_chk.cget("state")), "normal")
        self.generate(app)
        document = yaml.safe_load(self.saved())
        self.assertEqual(document["global"]["probe-deny"], ["other.fixture.invalid", "shop.fixture.invalid"])
        self.assertIn("# DENY-NOTE never probe these", self.saved())

    # ---- 2. 界面读得出、只是生成器不接受的文件 ----

    def test_two_records_for_one_host_are_shown_merged_and_can_be_generated(self):
        app = self.start(TWO_RECORDS)
        self.assertFalse(self.generator_accepts(), "夹具：生成器应当拒绝这份文件")
        self.assertEqual(app.load_errors, {})
        self.assertIn("同一主机同一段重复声明", app.load_refusals["站点声明 custom_models.yaml"])
        self.assertEqual([site["host"] for site in app.site_tab.sites], ["fixture.invalid"])
        self.assertEqual(self.of("showerror"), [], "这不是读取失败")
        told = self.of("showwarning")
        self.assertEqual(len(told), 1, "启动时应弹窗说明")
        self.assertIn("界面读出来了", told[0][2])
        self.assertIn("并成一条", told[0][2])
        self.assertIn("fixture.invalid", told[0][2])
        self.assertNotIn("覆盖成空", told[0][2])
        self.assertNotIn("不是它的真实内容", told[0][2])
        self.assertIn("生成器不接受", app.status.cget("text"))
        self.assertNotIn("读取失败", app.status.cget("text"))
        # 预览：检查通过，真实文件不动，提示还在。
        self.generate(app, preview=True)
        self.assertEqual(len(self.started), 1)
        self.assertEqual(self.saved(), TWO_RECORDS)
        self.assertTrue(app.load_refusals)
        # 正式生成：写回合并后的内容，生成器接受；原件留在 .bak。
        self.generate(app)
        self.assertEqual(len(self.started), 2)
        self.assertEqual(self.of("showerror"), [])
        self.assertTrue(self.generator_accepts())
        document = yaml.safe_load(self.saved())
        self.assertEqual([site["host"] for site in document["sites"]], ["fixture.invalid"])
        self.assertIs(document["sites"][0]["update"], True)
        with open(self.sites_file + ".bak", encoding="utf-8", newline="") as handle:
            self.assertEqual(handle.read(), TWO_RECORDS)
        self.assertEqual(app.load_refusals, {})
        self.assertNotIn("生成器不接受", app.status.cget("text"))

    def test_a_model_name_the_generator_refuses_can_be_put_right_in_the_interface(self):
        app = self.start(BAD_MODEL_SITES)
        self.assertEqual(app.load_errors, {})
        self.assertIn("gpt-5 (new)", app.load_refusals["站点声明 custom_models.yaml"])
        models = app.site_tab.sites[0]["sections"]["codex-api-key"]["models"]
        self.assertEqual([model["name"] for model in models], ["gpt-9.1", "gpt-5 (new)"], "界面照常显示")
        # 没改正就生成：被拦下，指出是哪一项，文件一个字节都不动。
        del self.dialogs[:]
        for preview in (False, True):
            self.generate(app, preview)
        self.assertEqual(self.started, [])
        refused = self.of("showerror")
        self.assertEqual([dialog[1] for dialog in refused], ["不能生成", "不能生成"])
        self.assertIn("fixture.invalid/codex-api-key.models[1]", refused[0][2])
        self.assertIn("没有改动", refused[0][2])
        self.assertNotIn("覆盖成空", refused[0][2])
        self.assertEqual(self.saved(), BAD_MODEL_SITES)
        self.assertEqual(sorted(os.listdir(self.box)), ["accounts.txt", "config.yaml", "custom_models.yaml"])
        # 在界面里把那个模型删掉：可以生成了。
        models.pop()
        del self.dialogs[:]
        self.generate(app)
        self.assertEqual(len(self.started), 1)
        self.assertEqual(self.dialogs, [])
        self.assertTrue(self.generator_accepts())
        self.assertEqual(yaml.safe_load(self.saved())["sites"][0]["sections"]["codex-api-key"]["models"], ["gpt-9.1"])
        self.assertEqual(app.load_refusals, {})

    def test_what_the_interface_cannot_show_stays_refused_and_untouched(self):
        # 写错的段名界面里看不到、改不了：每次生成都被拦下，文件不动。
        text = VALID_SITES.replace("codex-api-key", "codexx-api-key")
        app = self.start(text)
        self.assertEqual(app.load_errors, {})
        self.assertIn("未知段名", app.load_refusals["站点声明 custom_models.yaml"])
        self.assertIn("用编辑器改好文件", self.of("showwarning")[0][2])
        del self.dialogs[:]
        for preview in (False, True, False):
            self.generate(app, preview)
        self.assertEqual(self.started, [])
        self.assertEqual(len(self.of("showerror")), 3)
        self.assertEqual(self.saved(), text)
        self.assertEqual(sorted(os.listdir(self.box)), ["accounts.txt", "config.yaml", "custom_models.yaml"])

    def test_files_that_cannot_be_read_are_still_a_read_failure(self):
        broken = {
            "YAML 解析失败": VALID_SITES.replace("      mode: replace", "     mode: replace"),
            "结构不对": "version: 1\nsites:\n  fixture.invalid:\n    update: true\n",
            "密钥下面不是映射": VALID_SITES + "      key-props:\n        synthetic-key-a: 5\n",
            "模型条目没有写名字": VALID_SITES + "      - display-name: nameless\n",
        }
        for label, text in broken.items():
            with self.subTest(case=label):
                del self.dialogs[:]
                app = self.start(text)
                self.assertIn("站点声明 custom_models.yaml", app.load_errors)
                self.assertEqual(app.load_refusals, {})
                self.assertEqual(len(self.of("showerror")), 1)
                self.assertNotIn("synthetic-key", self.of("showerror")[0][2])
                self.assertIn("读取失败", app.status.cget("text"))
                self.generate(app)
                self.assertEqual(self.started, [])
                self.assertEqual(self.saved(), text)
                self.assertFalse(os.path.exists(self.sites_file + ".bak"))
                self.destroy(app)

    def test_a_duplicate_model_cannot_be_added_through_the_dialog(self):
        app = self.start(VALID_SITES)
        self.select(app)
        box = self.section_box(app)

        class StandInModelDialog:
            def __init__(inner, _master, _section, model=None):
                inner.result = {"name": "gpt-9.1"}
        with patch.object(gui, "ModelDialog", StandInModelDialog):
            box.add_model()
        self.assertEqual([model["name"] for model in box.data["models"]], ["gpt-9.1"])
        self.assertEqual(len(self.of("showwarning")), 1)
        self.generate(app)
        self.assertEqual(self.saved(), VALID_SITES)

    def test_names_picked_from_the_library_follow_the_same_rule(self):
        app = self.start(VALID_SITES)
        self.select(app)
        box = self.section_box(app)

        class StandInPicker:
            def __init__(inner, _master, _section, existing=None):
                inner.result = ["gpt-9.2", "vendor/gpt-r1:free"]
        with patch.object(gui, "ModelPickerDialog", StandInPicker):
            box.pick_from_library()
        self.assertEqual([model["name"] for model in box.data["models"]], ["gpt-9.1", "gpt-9.2"])
        self.assertIn("vendor/gpt-r1:free", self.of("showwarning")[0][2])
        self.generate(app)
        self.assertEqual(len(self.started), 1)
        self.assertTrue(self.generator_accepts())

    def test_declaring_a_section_whose_config_models_the_generator_refuses_says_so_at_once(self):
        # 配置里的模型名不受声明文件规则的约束（带冒号的很常见）。把这一段登记成声明时当场说明，
        # 点生成时被拦下、文件不动；改回「跟随来源目录」就一切照旧。
        config = CONFIG.replace('      - name: "gpt-9.1"\n        alias: ""\n',
                                '      - name: "gpt-9.1"\n        alias: ""\n'
                                '      - name: "vendor/gpt-r1:free"\n        alias: ""\n')
        untouched = "version: 1\nsites: []\n"
        app = self.start(untouched, config=config)
        self.select(app)
        box = self.section_box(app)
        self.assertEqual(self.dialogs, [], "只是浏览不该有提示")
        self.choose(box, "replace")
        told = self.of("showwarning")
        self.assertEqual(len(told), 1)
        self.assertIn("vendor/gpt-r1:free", told[0][2])
        self.assertNotIn("gpt-9.1", told[0][2])
        del self.dialogs[:]
        self.generate(app)
        self.assertEqual(self.started, [])
        self.assertIn("fixture.invalid/codex-api-key.models[1]", self.of("showerror")[0][2])
        self.assertEqual(self.saved(), untouched)
        del self.dialogs[:]
        self.choose(box, gui.MODE_AUTO)
        self.generate(app)
        self.assertEqual(self.dialogs, [])
        self.assertEqual(len(self.started), 1)
        # 列表里的名字都合规时，登记成声明不弹任何提示。
        other = self.start(untouched)
        self.select(other)
        del self.dialogs[:]
        self.choose(self.section_box(other), "append")
        self.assertEqual(self.dialogs, [])

    def test_a_host_the_generator_cannot_read_is_not_added_as_a_site(self):
        app = self.start(VALID_SITES)
        for typed in ("second.invalid:abc", "https://"):
            with self.subTest(typed=typed):
                del self.dialogs[:]
                with patch.object(gui, "simpledialog_ask", return_value=typed):
                    app.site_tab.add_site()
                self.assertEqual([site["host"] for site in app.site_tab.sites], ["fixture.invalid"])
                self.assertEqual(len(self.of("showwarning")), 1)
        with patch.object(gui, "simpledialog_ask", return_value="https://Second.invalid:8443/v1"):
            app.site_tab.add_site()
        self.assertEqual([site["host"] for site in app.site_tab.sites], ["fixture.invalid", "second.invalid:8443"])

    # ---- 4. 程序外的改动 ----

    def test_an_outside_edit_between_two_generates_is_kept_and_mentioned_in_the_log(self):
        app = self.start(VALID_SITES)
        app.site_tab.sites[0]["update"] = True
        self.generate(app)
        first = self.saved()
        outside = first + "- host: handwritten.invalid\n  note: typed in an editor\n  sections: {}\n"
        with open(self.sites_file, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(outside)
        app.site_tab.sites[0]["probe"] = True
        self.generate(app)
        self.assertEqual(len(self.started), 2)
        self.assertNotIn("handwritten.invalid", self.saved())
        copies = [name for name in os.listdir(self.box)
                  if name.startswith("custom_models.yaml.") and name != "custom_models.yaml.bak"]
        self.assertEqual(len(copies), 1)
        with open(os.path.join(self.box, copies[0]), encoding="utf-8", newline="") as handle:
            self.assertEqual(handle.read(), outside)
        with open(self.sites_file + ".bak", encoding="utf-8", newline="") as handle:
            self.assertEqual(handle.read(), VALID_SITES)
        log = app.gen_tab.log.get("1.0", "end")
        self.assertIn("[提示]", log)
        self.assertIn(copies[0], log)
        self.assertNotIn("synthetic-key", log)
        # 再生成一次（没有人动过文件）：不再另存，运行记录里也不再提。
        app.site_tab.sites[0]["probe"] = False
        self.generate(app)
        self.assertEqual(len([name for name in os.listdir(self.box) if name.startswith("custom_models.yaml.")]), 2)
        self.assertNotIn("[提示]", app.gen_tab.log.get("1.0", "end"))

    # ---- 5. 改回「跟随来源目录」 ----

    def test_switching_a_declared_section_back_to_follow_the_catalog_reports_no_property_change(self):
        app = self.start(VALID_SITES)
        self.select(app)
        box = self.section_box(app)
        self.assertEqual(box.mode_var.get(), "replace")
        before = box.prop_lbl.cget("text")
        self.assertIn("priority=3", before)
        self.choose(box, gui.MODE_AUTO)
        app.update_idletasks()
        notice = box.unsaved.cget("text") if box.unsaved.winfo_manager() else ""
        self.assertEqual(notice, "", "没有改过任何东西")
        self.assertEqual(box.prop_lbl.cget("text"), before)
        self.assertNotIn("未保存", box.prop_lbl.cget("text"))
        self.assertEqual(self.dialogs, [])
        self.generate(app)
        self.assertEqual(yaml.safe_load(self.saved())["sites"][0]["sections"], {})


# ---------------------------------------------------------------------------
# 入口脚本
# ---------------------------------------------------------------------------

SYNC_SCRIPT = "同步模型到Codex.cmd"
TOOLBOX = "CPA工具箱.cmd"
ENTRY_SCRIPTS = ("add-accounts-official.cmd", "inject.cmd")
STUB = ('import yaml\n'
        'import json, os, sys\n'
        'print("ARGV=" + json.dumps(sys.argv[1:], ensure_ascii=True))\n'
        'sys.exit(int(os.environ.get("STUB_EXIT", "0")))\n')
RAW_ARGUMENTS = '-n --note "50% (off) ^x" plain%value'
ARGUMENTS = ["-n", "--note", "50% (off) ^x", "plain%value"]
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def hidden_cmd(line, cwd, env, timeout=180):
    """在一个看不见的新控制台里跑一行命令：其中的 chcp 只改那个控制台，不动运行测试的窗口。"""
    return subprocess.run('cmd.exe /d /v:off /c "%s"' % line, capture_output=True, stdin=subprocess.DEVNULL,
                          cwd=str(cwd), env=env, timeout=timeout, creationflags=NO_WINDOW)


@unittest.skipUnless(os.name == "nt", "批处理入口只在 Windows 上运行")
class ShimCodePageTests(unittest.TestCase):
    """python 只有批处理垫片、真正的解释器在带中文的目录下：控制台是哪个代码页都要找得到它。"""

    @classmethod
    def setUpClass(cls):
        cls.class_tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.class_tmp.cleanup)
        cls.base = Path(cls.class_tmp.name)
        cls.system = os.path.join(os.environ.get("SystemRoot", "C:" + os.sep + "Windows"), "System32")
        cls.shims = {}
        for label, parent in (("中文目录", cls.base / "用户 张三"), ("ASCII 目录", cls.base / "plain user")):
            home = parent / "python"
            subprocess.run([sys.executable, "-I", "-m", "venv", "--without-pip", str(home)], check=True,
                           capture_output=True, timeout=300)
            (home / "Lib" / "site-packages" / "yaml.py").write_text("# synthetic stand-in for PyYAML\n", encoding="utf-8")
            folder = parent / "shims"
            folder.mkdir()
            # 垫片自己只有 ASCII（用 %~dp0 指过去）：要验证的是入口脚本，不是垫片文件的编码。
            with open(folder / "python.bat", "w", encoding="ascii", newline="\r\n") as handle:
                handle.write('@echo off\n"%~dp0..\\python\\Scripts\\python.exe" %*\n')
            cls.shims[label] = (str(folder), str(home / "Scripts" / "python.exe"))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def sandbox(self):
        folder = self.root / "box"
        (folder / "tools").mkdir(parents=True)
        for script in (*ENTRY_SCRIPTS, SYNC_SCRIPT):
            shutil.copyfile(PROJECT / script, folder / script)
        (folder / "cpa_account_injector.py").write_text(STUB, encoding="utf-8")
        (folder / "tools" / "sync_ccswitch_catalog.py").write_text(STUB, encoding="utf-8")
        for filename in ("accounts.txt", "custom_models.yaml"):
            (folder / filename).write_text("\n", encoding="utf-8")
        (folder / "config.yaml").write_text("port: 8317\n", encoding="utf-8")
        return folder

    def run_script(self, script, raw, shim_dir, code_page=None, exit_code=None):
        env = dict(os.environ)
        for name in ("STUB_EXIT", "PYTHONPATH", "PYTHONHOME"):
            env.pop(name, None)
        if exit_code is not None:
            env["STUB_EXIT"] = str(exit_code)
        # PATH 只留垫片目录和 System32：没有 py 启动器，也没有别处的 python.exe。
        env["PATH"] = os.pathsep.join([shim_dir, self.system])
        prefix = "chcp %s >nul & " % code_page if code_page else ""
        done = hidden_cmd('%s"%s" %s' % (prefix, script, raw), self.root, env)
        output = done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace")
        argv = None
        for line in done.stdout.decode("utf-8", "replace").splitlines():
            if line.startswith("ARGV="):
                argv = json.loads(line[5:])
        return done.returncode, argv, output

    def expected(self, folder, script):
        base = str(folder) + "\\"
        if script == "inject.cmd":
            return ARGUMENTS
        if script == SYNC_SCRIPT:
            return ["--config", base + "config.yaml", "--sync-db", "--all-providers", "--refresh-models", "--repair-config", "--pause"]
        return ["--target", "official", "--config", base + "config.yaml",
                "--accounts", base + "accounts.txt", "--sites", base + "custom_models.yaml",
                "--out", base + "out\\config.official.yaml", *ARGUMENTS]

    def code_pages(self, interpreter):
        """要试的控制台代码页：65001 一定试；本机的 OEM 代码页写得出这个路径时也试（不切换）。"""
        pages = ["65001"]
        try:
            interpreter.encode("oem")
            pages.append(None)
        except (UnicodeEncodeError, LookupError):
            pass
        return pages

    def test_the_interpreter_is_found_whatever_the_console_code_page_is(self):
        folder = self.sandbox()
        for label, (shim_dir, interpreter) in self.shims.items():
            for page in self.code_pages(interpreter):
                for script in (*ENTRY_SCRIPTS, SYNC_SCRIPT):
                    with self.subTest(interpreter=label, code_page=page or "不切换", script=script):
                        raw = "" if script == SYNC_SCRIPT else RAW_ARGUMENTS
                        code, argv, output = self.run_script(folder / script, raw, shim_dir, page, exit_code=4)
                        self.assertEqual(argv, self.expected(folder, script), output[-600:])
                        self.assertEqual(code, 4, "程序的退出码要原样带出来")
                        self.assertNotIn("batch wrapper", output)

    def test_a_second_run_after_the_console_was_switched_to_utf8_still_works(self):
        # 真实程序一启动就把控制台切到 65001 且不恢复：同一个窗口里的第二次运行就处在这个状态。
        folder = self.sandbox()
        shim_dir, _interpreter = self.shims["中文目录"]
        env = dict(os.environ, PATH=os.pathsep.join([shim_dir, self.system]))
        for name in ("STUB_EXIT", "PYTHONPATH", "PYTHONHOME"):
            env.pop(name, None)
        script = folder / "inject.cmd"
        done = hidden_cmd('chcp 65001 >nul & call "%s" first & call "%s" second' % (script, script), self.root, env)
        output = done.stdout.decode("utf-8", "replace")
        self.assertEqual([line for line in output.splitlines() if line.startswith("ARGV=")],
                         ['ARGV=["first"]', 'ARGV=["second"]'], output[-600:])
        self.assertEqual(done.returncode, 0)

    def test_a_path_the_console_code_page_cannot_represent_is_reported_as_such(self):
        # 437 写不出中文：这时不能拿一个「差不多」的路径去启动，要如实说明原因。
        folder = self.sandbox()
        shim_dir, interpreter = self.shims["中文目录"]
        with self.assertRaises(UnicodeEncodeError):
            interpreter.encode("cp437")
        for script, code_expected in ((ENTRY_SCRIPTS[0], 3), (ENTRY_SCRIPTS[1], 3), (SYNC_SCRIPT, 1)):
            with self.subTest(script=script):
                code, argv, output = self.run_script(folder / script, "", shim_dir, "437")
                self.assertIsNone(argv, "程序不该被启动")
                self.assertEqual(code, code_expected, output[-600:])
                self.assertIn("code page cannot represent", output)
        # 同一个代码页下，路径只有 ASCII 的解释器照常找得到。
        code, argv, output = self.run_script(folder / "inject.cmd", RAW_ARGUMENTS, self.shims["ASCII 目录"][0], "437")
        self.assertEqual((code, argv), (0, ARGUMENTS), output[-600:])

    def test_a_wrapper_that_cannot_reach_python_still_says_so_in_every_script(self):
        broken = self.root / "broken"
        broken.mkdir()
        with open(broken / "python.bat", "w", encoding="ascii", newline="\r\n") as handle:
            handle.write("@echo off\necho this is not a path\n")
        folder = self.sandbox()
        for script, code_expected in ((ENTRY_SCRIPTS[0], 3), (ENTRY_SCRIPTS[1], 3), (SYNC_SCRIPT, 1)):
            with self.subTest(script=script):
                code, argv, output = self.run_script(folder / script, "", str(broken), "65001")
                self.assertIsNone(argv, "程序不该被启动")
                self.assertEqual(code, code_expected, output[-600:])
                self.assertIn("batch wrapper", output)
                # 报错不能只说「python.exe 无法启动」：路径在这个代码页里写不出来也是这个结果。
                self.assertIn("code page", output)

    def test_no_script_writes_the_path_in_a_fixed_code_page(self):
        for script in (*ENTRY_SCRIPTS, SYNC_SCRIPT):
            text = (PROJECT / script).read_text(encoding="ascii")
            with self.subTest(script=script):
                self.assertNotIn("encode('oem')", text)
                asking = [line for line in text.splitlines() if line.lower().startswith(("for /f", "if not defined pyexe for /f"))]
                self.assertEqual(len(asking), 2)
                for line in asking:
                    self.assertIn("GetConsoleOutputCP", line)
                    self.assertNotIn("%", line.replace("%%P", ""), "批处理里的 % 会被吃掉")


@unittest.skipUnless(os.name == "nt", "批处理入口只在 Windows 上运行")
class ToolboxEntryTests(unittest.TestCase):
    FOLDERS = ("plain", "with space", "中文目录", "paren (1)", "amp&dir", "bang!dir", "100%done", "caret^dir", "a%b%c", "50%")
    # 替身：只说明自己被启动了、收到了什么，然后以固定的退出码结束。不启动 PowerShell。
    STUB_LAUNCHER = ("@echo off\r\n"
                     "echo STUB-LAUNCHER-RAN\r\n"
                     'if exist "%~4" echo SCRIPT-FOUND\r\n'
                     "echo SWITCHES=%1 %2 %3\r\n"
                     "exit /b 5\r\n")
    STUB_TOOLBOX = 'Write-Output "STUB-TOOLBOX-RAN"\nexit 6\n'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def sandbox(self, name, real_launcher=False):
        folder = self.root / name
        launcher = folder / "tools" / "launcher"
        launcher.mkdir(parents=True)
        shutil.copyfile(PROJECT / TOOLBOX, folder / TOOLBOX)
        if real_launcher:
            shutil.copyfile(PROJECT / "tools" / "launcher" / "ps-run.cmd", launcher / "ps-run.cmd")
        else:
            with open(launcher / "ps-run.cmd", "w", encoding="ascii", newline="") as handle:
                handle.write(self.STUB_LAUNCHER)
        (launcher / "cpa-toolbox.ps1").write_text(self.STUB_TOOLBOX, encoding="utf-8-sig")
        return folder

    def run_toolbox(self, folder):
        env = dict(os.environ)
        env.pop("CPA_PS", None)
        done = subprocess.run('cmd.exe /d /v:off /c ""%s""' % (folder / TOOLBOX), capture_output=True,
                              stdin=subprocess.DEVNULL, cwd=str(self.root), env=env, timeout=180)
        return done.returncode, done.stdout.decode("mbcs", "replace") + done.stderr.decode("mbcs", "replace")

    def test_the_toolbox_starts_from_any_folder_name(self):
        for name in self.FOLDERS:
            with self.subTest(folder=name):
                code, output = self.run_toolbox(self.sandbox(name))
                self.assertIn("STUB-LAUNCHER-RAN", output, output[-400:])
                self.assertIn("SCRIPT-FOUND", output, "脚本路径要原样交到启动器手里")
                self.assertIn("SWITCHES=-ExecutionPolicy Bypass -File", output)
                self.assertEqual(code, 5, "启动器的退出码要原样带出来")

    def test_the_real_launcher_gets_a_usable_path_from_awkward_folders(self):
        # 真实的 ps-run.cmd 加替身脚本：先在普通目录里跑一次作对照。对照都跑不起来
        # （没有 PowerShell、组策略不许运行脚本）说明不了入口脚本的问题，跳过。
        plain = self.run_toolbox(self.sandbox("plain", real_launcher=True))
        if plain[0] != 6 or "STUB-TOOLBOX-RAN" not in plain[1]:
            self.skipTest("本机的 PowerShell 运行不了替身脚本")
        for name in ("100%done", "caret^dir", "a%b%c"):
            with self.subTest(folder=name):
                code, output = self.run_toolbox(self.sandbox(name, real_launcher=True))
                self.assertIn("STUB-TOOLBOX-RAN", output, output[-400:])
                self.assertEqual(code, 6)

    def test_a_missing_launcher_is_an_error_not_a_silent_success(self):
        folder = self.sandbox("no launcher")
        (folder / "tools" / "launcher" / "ps-run.cmd").unlink()
        code, output = self.run_toolbox(folder)
        self.assertNotEqual(code, 0)
        self.assertNotIn("STUB-LAUNCHER-RAN", output)

    def test_the_entry_is_ascii_with_windows_line_endings_and_does_not_use_call(self):
        raw = (PROJECT / TOOLBOX).read_bytes()
        raw.decode("ascii")
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))
        code = [line.strip() for line in raw.decode("ascii").splitlines()
                if line.strip() and not line.strip().lower().startswith("rem")]
        self.assertEqual([line for line in code if line.lower().startswith("call ")], [])
        self.assertTrue(any(line.startswith('"%~dp0tools\\launcher\\ps-run.cmd" ') for line in code))


if __name__ == "__main__":
    unittest.main()
