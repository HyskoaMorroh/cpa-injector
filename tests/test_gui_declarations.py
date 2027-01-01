"""界面读写站点声明不丢东西；读不出文件时不把它覆盖成空的。

对应独立审查用合成数据复现出的问题：
  1. custom_models.yaml 有一处笔误时界面读不出来却不提示，点「生成配置文件」后整份声明被覆盖成空；
  2. 先勾站级开关再改该站的某一段，同一个站被登记成两条声明；
  3. 保存时显式写的 probe: false / update: false 连同上方注释被删，注释串到别的站；
  4. global.derive-fields 每次启动都被复选框的默认值静默关掉。
全部为合成数据；不联网，不弹出任何对话框。
"""
import contextlib
import copy
import io
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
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
    models:
      - name: "gpt-9.1"
        alias: ""
  - api-key: "synthetic-key-b"
    base-url: "https://second.invalid/v1"
    models:
      - name: "gpt-9.1"
        alias: ""
claude-api-key:
  - api-key: "synthetic-key-c"
    base-url: "https://third.invalid"
    models:
      - name: "claude-opus-9-1"
        alias: ""
"""
ACCOUNTS = "https://fixture.invalid,synthetic-key-a,codex\n"
DECLARED = """version: 1
global:
  probe-all: false
sites:
  # site-a: vendor publishes exactly these models
  - host: fixture.invalid
    update: {UPDATE}
    sections:
      codex-api-key:
        mode: replace
        models:
          - name: gpt-9.1
            required: true
  - host: second.invalid
    update: true
    sections: {{}}
"""


class RoundTripTests(unittest.TestCase):
    """读入再保存：文件层面的往返，不需要界面。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "custom_models.yaml")

    def write(self, text):
        with open(self.path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def read(self):
        with open(self.path, encoding="utf-8") as handle:
            return handle.read()

    def roundtrip(self, mutate=None):
        glob, sites = gui.load_sites_file(self.path)
        if mutate:
            mutate(glob, sites)
        gui.save_sites_file(glob, sites, self.path)
        return self.read()

    @staticmethod
    def stripped(text):
        """去掉缩进后的文本：断言「注释紧挨在哪一行上面」时不依赖保存时的缩进风格。"""
        return "\n".join(line.strip() for line in text.splitlines()) + "\n"

    @classmethod
    def per_site(cls, text):
        """{host: 该站那一段去掉缩进后的文本}。"""
        parts = cls.stripped(text).split("- host: ")
        return {part.split("\n")[0]: part for part in parts[1:]}

    def test_explicit_false_switches_and_their_notes_survive(self):
        self.write("version: 1\nsites:\n  - host: fixture.invalid\n    # keep off until vendor confirms\n"
                   "    update: false\n    # 403 on repeated requests\n    probe: false\n    sections: {}\n")
        text = self.roundtrip()
        document = yaml.safe_load(text)
        self.assertIs(document["sites"][0]["update"], False)
        self.assertIs(document["sites"][0]["probe"], False)
        flat = self.stripped(text)
        self.assertIn("# keep off until vendor confirms\nupdate: false\n", flat)
        self.assertIn("# 403 on repeated requests\nprobe: false\n", flat)
        self.assertEqual(self.roundtrip(), text)

    def test_switches_never_written_stay_absent(self):
        self.write("version: 1\nsites:\n  - host: fixture.invalid\n    sections: {}\n")
        document = yaml.safe_load(self.roundtrip())
        self.assertNotIn("probe", document["sites"][0])
        self.assertNotIn("update", document["sites"][0])

    def test_notes_stay_with_their_own_site_when_another_site_changes(self):
        self.write("version: 1\nsites:\n"
                   "  - host: first.invalid\n    # SITE-A-ONLY\n    update: true\n    sections: {}\n"
                   "  - host: second.invalid\n    # SITE-B-ONLY\n    update: true\n    sections: {}\n"
                   "  - host: third.invalid\n    # SITE-C-ONLY\n    update: true\n    sections: {}\n")

        def untick_first(_glob, sites):
            sites[0]["update"] = False
            sites[0].pop("update_explicit", None)
        text = self.roundtrip(untick_first)
        sites = self.per_site(text)
        self.assertEqual(list(sites), ["first.invalid", "second.invalid", "third.invalid"])
        # 第一站的开关行没了，它的说明留在本站（挂到 sections 前面），不跑到别的站。
        self.assertIn("# SITE-A-ONLY", sites["first.invalid"])
        self.assertNotIn("update:", sites["first.invalid"])
        self.assertIn("# SITE-B-ONLY\nupdate: true\n", sites["second.invalid"])
        self.assertIn("# SITE-C-ONLY\nupdate: true\n", sites["third.invalid"])
        for marker in ("SITE-A-ONLY", "SITE-B-ONLY", "SITE-C-ONLY"):
            self.assertEqual(text.count(marker), 1, marker)
        self.assertEqual(self.roundtrip(), text, "再保存一次不该再变")

    def test_ticking_a_switch_on_an_earlier_site_does_not_move_other_notes(self):
        self.write("version: 1\nsites:\n"
                   "  - host: first.invalid\n    sections: {}\n"
                   "  - host: second.invalid\n    # SITE-B-ONLY\n    probe: true\n    sections: {}\n"
                   "  - host: third.invalid\n    # SITE-C-ONLY\n    probe: false\n    sections: {}\n")

        def tick_first(_glob, sites):
            sites[0]["probe"] = True
        text = self.roundtrip(tick_first)
        sites = self.per_site(text)
        self.assertNotIn("SITE-", sites["first.invalid"])
        self.assertIn("probe: true", sites["first.invalid"])
        self.assertIn("# SITE-B-ONLY\nprobe: true\n", sites["second.invalid"])
        self.assertIn("# SITE-C-ONLY\nprobe: false\n", sites["third.invalid"])

    def test_unknown_keys_at_every_level_survive(self):
        self.write("version: 1\nx-owner: team-a\nglobal:\n  probe-all: false\n  x-flag: 7\nsites:\n"
                   "  - host: fixture.invalid\n    x-ticket: OPS-1\n    sections:\n      codex-api-key:\n"
                   "        mode: append\n        note: vendor confirmed 2026-11\n        models:\n          - gpt-9.1\n")
        document = yaml.safe_load(self.roundtrip())
        self.assertEqual(document["x-owner"], "team-a")
        self.assertEqual(document["global"], {"probe-all": False, "x-flag": 7})
        self.assertEqual(document["sites"][0]["x-ticket"], "OPS-1")
        self.assertEqual(document["sites"][0]["sections"]["codex-api-key"]["note"], "vendor confirmed 2026-11")
        self.assertNotIn("__extra__", str(document))
        self.assertEqual(yaml.safe_load(self.roundtrip()), document)

    def test_two_records_for_one_host_are_merged_on_load(self):
        self.write("version: 1\nsites:\n  - host: second.invalid\n    update: true\n    sections: {}\n"
                   "  - host: second.invalid\n    sections:\n      codex-api-key:\n        mode: replace\n        models:\n          - gpt-9.1\n")
        _glob, sites = gui.load_sites_file(self.path)
        self.assertEqual([site["host"] for site in sites], ["second.invalid"])
        self.assertIs(sites[0]["update"], True)
        self.assertEqual(sorted(sites[0]["sections"]), ["codex-api-key"])
        document = yaml.safe_load(self.roundtrip())
        self.assertEqual(len(document["sites"]), 1)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(core, "SITE_SECTIONS", copy.deepcopy(core.SITE_SECTIONS)):
            core.load_sites(self.path, {})

    def test_overwriting_keeps_a_backup_and_identical_content_is_left_alone(self):
        original = "version: 1\nsites:\n  - host: fixture.invalid\n    # note\n    update: true\n    sections: {}\n"
        self.write(original)
        first = self.roundtrip()
        stamp = os.stat(self.path).st_mtime_ns
        self.assertEqual(self.roundtrip(), first)
        self.assertEqual(os.stat(self.path).st_mtime_ns, stamp, "内容没变时不该重写文件")

        def change(_glob, sites):
            sites[0]["update"] = False
        changed = self.roundtrip(change)
        self.assertNotEqual(changed, first)
        # 备份是本次运行第一次改写之前的内容（原件），之后的改写不再顶掉它。
        with open(self.path + ".bak", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), original)
        self.assertEqual([name for name in os.listdir(self.tmp.name) if name.endswith(".tmp")], [])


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
        for name in ("SITE_SECTIONS", "SECTION_FIELDS", "ACTIVE_CATALOG"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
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
                             (core.urllib.request, "urlopen")):
            self.stack.enter_context(patch.object(target, name, side_effect=AssertionError("network forbidden")))

    def start(self, sites_text, config=CONFIG, accounts=ACCOUNTS):
        for name, text in (("config.yaml", config), ("accounts.txt", accounts), ("custom_models.yaml", sites_text)):
            if text is not None:
                with open(os.path.join(self.box, name), "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(text)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            app = gui.App()
        app.withdraw()
        app.update()
        self.addCleanup(self.destroy, app)
        self.started = []
        app.gen_tab._start_job = lambda argv, cfg, **_kwargs: self.started.append(argv)
        return app

    @staticmethod
    def destroy(app):
        try:
            app.destroy()
        except Exception:  # noqa: BLE001
            pass

    def saved(self):
        with open(self.sites_file, encoding="utf-8") as handle:
            return handle.read()

    @staticmethod
    def radios(widget):
        for child in widget.winfo_children():
            if isinstance(child, ttk.Radiobutton):
                yield child
            yield from GuiSandboxTests.radios(child)

    def section_box(self, app, section):
        return next(widget for widget in app.site_tab.body.winfo_children()
                    if isinstance(widget, gui.SectionBox) and widget.section == section)

    def choose_mode(self, app, section, mode):
        next(radio for radio in self.radios(self.section_box(app, section)) if str(radio.cget("value")) == mode).invoke()

    def select(self, app, host):
        app.site_tab.host_var.set(host)
        app.site_tab.refresh_sections()
        app.update_idletasks()

    # ---- 1. 读不出来就不覆盖 ----

    def test_unreadable_declarations_are_reported_and_never_overwritten(self):
        broken = {
            "quoted boolean": DECLARED.format(UPDATE='"true"'),
            "yaml syntax error": DECLARED.format(UPDATE="true").replace("        mode: replace", "       mode: replace"),
        }
        for label, text in broken.items():
            with self.subTest(case=label):
                del self.dialogs[:]
                app = self.start(text)
                self.assertTrue(app.load_errors)
                self.assertTrue([d for d in self.dialogs if d[0] == "showerror"], "启动时应弹窗说明")
                self.assertIn("读取失败", app.status.cget("text"))
                del self.dialogs[:]
                for preview in (False, True):
                    app.gen_tab.preview_var.set(preview)
                    app.gen_tab.run()
                self.assertEqual(self.started, [], "读取失败时不该启动生成")
                self.assertEqual(len([d for d in self.dialogs if d[0] == "showerror"]), 2)
                self.assertEqual(self.saved(), text, "文件被改动了")
                self.assertFalse(os.path.exists(self.sites_file + ".bak"))
                self.destroy(app)

    def test_valid_declarations_generate_and_keep_sites_and_notes(self):
        text = DECLARED.format(UPDATE="true")
        app = self.start(text)
        self.assertEqual(app.load_errors, {})
        self.assertEqual(self.dialogs, [])
        app.gen_tab.run()
        self.assertEqual(len(self.started), 1)
        document = yaml.safe_load(self.saved())
        self.assertEqual([site["host"] for site in document["sites"]], ["fixture.invalid", "second.invalid"])
        self.assertIn("# site-a: vendor publishes exactly these models", self.saved())

    def test_unreadable_accounts_file_blocks_generation_too(self):
        app = self.start(DECLARED.format(UPDATE="true"), accounts=None)
        with open(os.path.join(self.box, "accounts.txt"), "wb") as handle:
            handle.write(b"https://fixture.invalid,synthetic-key-a,codex\n\xff\xfe broken bytes\n")
        self.destroy(app)
        app = self.start(DECLARED.format(UPDATE="true"), accounts=None)
        if app.load_errors:
            before = open(os.path.join(self.box, "accounts.txt"), "rb").read()
            app.gen_tab.run()
            self.assertEqual(self.started, [])
            self.assertEqual(open(os.path.join(self.box, "accounts.txt"), "rb").read(), before)

    # ---- 2. 同一个站只登记一条 ----

    def test_switch_then_section_edit_registers_one_record_per_host(self):
        for switch in ("update_chk", "probe_chk"):
            with self.subTest(switch=switch):
                app = self.start("version: 1\nsites: []\n")
                self.select(app, "second.invalid")
                self.assertEqual(app.site_tab.sites, [])
                getattr(app.site_tab, switch).invoke()
                self.choose_mode(app, "codex-api-key", "replace")
                hosts = [site["host"] for site in app.site_tab.sites]
                self.assertEqual(hosts, ["second.invalid"])
                flag = "update" if switch == "update_chk" else "probe"
                self.assertIs(app.site_tab.sites[0][flag], True)
                self.assertIn("codex-api-key", app.site_tab.sites[0]["sections"])
                app.gen_tab.run()
                document = yaml.safe_load(self.saved())
                self.assertEqual([site["host"] for site in document["sites"]], ["second.invalid"])
                self.assertIs(document["sites"][0][flag], True)
                self.assertIn("codex-api-key", document["sites"][0]["sections"])
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    core.load_sites(self.sites_file, {})
                self.destroy(app)

    def test_section_edit_then_switch_still_registers_one_record(self):
        app = self.start("version: 1\nsites: []\n")
        self.select(app, "third.invalid")
        self.choose_mode(app, "claude-api-key", "replace")
        app.site_tab.update_chk.invoke()
        self.assertEqual([site["host"] for site in app.site_tab.sites], ["third.invalid"])
        self.assertIs(app.site_tab.sites[0]["update"], True)

    def test_browsing_sites_registers_nothing(self):
        app = self.start("version: 1\nsites: []\n")
        for host in ("second.invalid", "third.invalid", "fixture.invalid"):
            self.select(app, host)
        self.assertEqual(app.site_tab.sites, [])
        app.site_tab.update_chk.invoke()
        app.site_tab.update_chk.invoke()
        self.assertEqual([site.get("update") for site in app.site_tab.sites], [False])

    # ---- 4. derive-fields 跟着文件走 ----

    def test_derive_fields_setting_survives_a_generate(self):
        text = ("version: 1\nglobal:\n  # 让工具推算上下文长度\n  derive-fields: true\nsites:\n"
                "  - host: fixture.invalid\n    sections: {}\n")
        app = self.start(text)
        self.assertIs(app.gen_tab.derive_var.get(), True)
        app.gen_tab.run()
        self.assertIs(yaml.safe_load(self.saved())["global"]["derive-fields"], True)
        self.assertIn("# 让工具推算上下文长度", self.saved())
        app.gen_tab.derive_var.set(False)
        app.gen_tab.run()
        self.assertNotIn("derive-fields", yaml.safe_load(self.saved()).get("global") or {})

    def test_derive_fields_stays_off_when_the_file_does_not_enable_it(self):
        app = self.start("version: 1\nsites: []\n")
        self.assertIs(app.gen_tab.derive_var.get(), False)


if __name__ == "__main__":
    unittest.main()
