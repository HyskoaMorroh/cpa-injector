"""界面与一键脚本这一侧的四件事：读不准就不写、备份留得住、注释不丢、启动器不静默失败。

每一组对应独立审查用合成数据复现出的一类问题：
  1. 站点声明能解析但结构不对（漏写 sites:、sites 写成映射、models 写成标量）时，界面不报读取
     失败，点一次生成整份声明被覆盖成空的；再点一次连 .bak 也被顶掉；
  2. 账号表保存既不留备份也不是整体替换，读入时静默丢掉生成器会拒绝的行和文件中部的注释；
  3. 注释块后面不是紧跟数据行（文件头多段、文件末尾、整份都是注释、带 BOM）时保存即丢；
  4. 注释归属按「- host:」行的原文切分，host 行带行尾注释或 host 不是第一个键时挂错、丢失；
  5. 字符串值内部以 # 开头的行被当成注释回填；
  6. python / py 是批处理垫片时一键脚本静默结束、退出码 0。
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
"""
ACCOUNTS = "https://fixture.invalid,synthetic-key-a,codex\n"
VALID_SITES = """version: 1
sites:
  # site-a: vendor publishes exactly these models
  - host: fixture.invalid
    update: true
    sections:
      codex-api-key:
        mode: replace
        models:
          - gpt-9.1
"""
SECTION = "    sections:\n      codex-api-key:\n        mode: replace\n        models:\n          - gpt-9.1\n"
# 都能被 YAML 解析，但结构不是生成器接受的那一种。
WRONG_SHAPES = {
    "顶层是列表（漏写 sites:）": "# NOTE-X hand written\n- host: fixture.invalid\n  update: true\n"
                         "  sections:\n    codex-api-key:\n      mode: replace\n      models:\n        - gpt-9.1\n",
    "sites 写成映射": "version: 1\nsites:\n  fixture.invalid:\n    update: true\n" + SECTION,
    "models 写成标量": "version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n      codex-api-key:\n"
                  "        mode: replace\n        models: gpt-9.1\n",
    "站点项不是映射": "version: 1\nsites:\n  - fixture.invalid\n",
    "站点缺 host": "version: 1\nsites:\n  - update: true\n" + SECTION,
    "sections 写成列表": "version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n      - codex-api-key\n",
    "段体不是映射": "version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n      codex-api-key: replace\n",
    "模型项不是名字也不是映射": "version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n      codex-api-key:\n"
                      "        mode: replace\n        models:\n          - [gpt-9.1]\n",
}
# 界面自己读得出来、但生成器明确拒绝的写法：界面照常显示，生成前以生成器的判断为准。
GENERATOR_ONLY_REFUSALS = {
    "不认识的段名": "version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n      codexx-api-key:\n"
              "        mode: replace\n        models:\n          - gpt-9.1\n",
    "不认识的 mode": "version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n      codex-api-key:\n"
                 "        mode: overwrite\n        models:\n          - gpt-9.1\n",
}


class TempFileCase(unittest.TestCase):
    filename = "custom_models.yaml"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, self.filename)
        # 读账号表会把密钥登记进生成器的打码名单；用完即还，不影响同一进程里的其它测试。
        keeper = patch.object(core, "_KNOWN_SECRETS", set())
        keeper.start()
        self.addCleanup(keeper.stop)

    def write(self, text):
        mode, extra = ("wb", {}) if isinstance(text, bytes) else ("w", {"encoding": "utf-8", "newline": "\n"})
        with open(self.path, mode, **extra) as handle:
            handle.write(text)

    def read(self):
        with open(self.path, encoding="utf-8", newline="") as handle:
            return handle.read()

    def raw(self):
        with open(self.path, "rb") as handle:
            return handle.read()

    def leftovers(self):
        return sorted(name for name in os.listdir(self.tmp.name) if name != self.filename)


# ---------------------------------------------------------------------------
# 1. 站点声明：结构不对就是读取失败
# ---------------------------------------------------------------------------

class SiteStructureTests(TempFileCase):
    def test_parsable_but_wrongly_shaped_declarations_are_refused(self):
        for label, text in WRONG_SHAPES.items():
            with self.subTest(case=label):
                self.write(text)
                with self.assertRaises(core.InjectorError):
                    gui.load_sites_file(self.path)

    def test_empty_and_comment_only_files_are_an_empty_declaration_not_a_failure(self):
        for text in ("", "\n\n", "# TEMPLATE-LINE-1\n# sites:\n#   - host: example.invalid\n", "version: 1\n"):
            with self.subTest(text=text):
                self.write(text)
                self.assertEqual(gui.load_sites_file(self.path), ({}, []))

    def test_numeric_host_is_read_as_text(self):
        self.write("version: 1\nsites:\n  - host: 12345\n    sections: {}\n  - host: fixture.invalid\n    sections: {}\n")
        _glob, sites = gui.load_sites_file(self.path)
        self.assertEqual([site["host"] for site in sites], ["12345", "fixture.invalid"])
        self.assertEqual(sorted(site["host"] for site in sites), ["12345", "fixture.invalid"])


# ---------------------------------------------------------------------------
# 2. 备份规则
# ---------------------------------------------------------------------------

class BackupRuleTests(TempFileCase):
    def backup(self):
        with open(self.path + ".bak", encoding="utf-8", newline="") as handle:
            return handle.read()

    def test_backup_keeps_the_content_from_before_the_first_rewrite(self):
        self.write("ORIGINAL\n")
        gui._write_text_with_backup(self.path, "FIRST-REWRITE\n")
        self.assertEqual(self.backup(), "ORIGINAL\n")
        gui._write_text_with_backup(self.path, "SECOND-REWRITE\n")
        gui._write_text_with_backup(self.path, "THIRD-REWRITE\n")
        self.assertEqual(self.read(), "THIRD-REWRITE\n")
        self.assertEqual(self.backup(), "ORIGINAL\n", "同一次运行里后面的改写不该顶掉最初那份备份")
        self.assertEqual(self.leftovers(), [self.filename + ".bak"])
        # 备份被人拿走了：下一次改写前按当时的内容重新留一份，不能无备份覆盖。
        os.unlink(self.path + ".bak")
        gui._write_text_with_backup(self.path, "FOURTH-REWRITE\n")
        self.assertEqual(self.backup(), "THIRD-REWRITE\n")

    def test_original_is_left_alone_when_the_backup_cannot_be_written(self):
        self.write("ORIGINAL\n")
        with patch.object(gui.shutil, "copyfile", side_effect=PermissionError(13, "denied")):
            with self.assertRaises(OSError):
                gui._write_text_with_backup(self.path, "REWRITE\n")
        self.assertEqual(self.read(), "ORIGINAL\n")
        self.assertEqual(self.leftovers(), [])

    def test_differences_in_bom_and_line_endings_only_are_not_a_change(self):
        for label, original in (("BOM", b"\xef\xbb\xbfa: 1\nb: 2\n"), ("CRLF", b"a: 1\r\nb: 2\r\n"),
                                ("BOM+CRLF", b"\xef\xbb\xbfa: 1\r\nb: 2\r\n"), ("末尾无换行", b"a: 1\nb: 2")):
            with self.subTest(case=label):
                self.write(original)
                gui._write_text_with_backup(self.path, "a: 1\nb: 2\n")
                self.assertEqual(self.raw(), original)
                self.assertEqual(self.leftovers(), [])

    def test_a_real_change_to_a_bom_file_keeps_the_bom(self):
        self.write(b"\xef\xbb\xbfa: 1\n")
        gui._write_text_with_backup(self.path, "a: 2\n")
        self.assertEqual(self.raw(), b"\xef\xbb\xbfa: 2\n")
        with open(self.path + ".bak", "rb") as handle:
            self.assertEqual(handle.read(), b"\xef\xbb\xbfa: 1\n")

    def test_a_file_without_comments_is_stable_from_the_first_save(self):
        # 没有任何注释的声明文件第一次保存会加默认说明头；第二次保存不该再变。
        self.write("version: 1\nsites:\n  - host: fixture.invalid\n    sections: {}\n")
        original = self.read()
        gui.save_sites_file(*gui.load_sites_file(self.path), self.path)
        first = self.read()
        self.assertIn("站点自定义模型声明", first)
        stamp = os.stat(self.path).st_mtime_ns
        gui.save_sites_file(*gui.load_sites_file(self.path), self.path)
        self.assertEqual(self.read(), first)
        self.assertEqual(os.stat(self.path).st_mtime_ns, stamp, "第二次保存不该重写文件")
        self.assertEqual(self.backup(), original)


# ---------------------------------------------------------------------------
# 3. 账号表
# ---------------------------------------------------------------------------

HAND_WRITTEN_ACCOUNTS = ("# HEAD-NOTE my accounts\n"
                         "\n"
                         "# HEAD-NOTE second paragraph\n"
                         "https://fixture.invalid,synthetic-key-a,codex\n"
                         "\n"
                         "# GROUP-NOTE second site, key expires 2026-12\n"
                         "https://second.invalid, synthetic-key-b , Codex,claude\n"
                         "# https://third.invalid,synthetic-key-c,codex  (temporarily disabled)\n")


class AccountFileTests(TempFileCase):
    filename = "accounts.txt"

    def test_rows_the_generator_rejects_are_a_read_failure_not_a_dropped_row(self):
        good = "https://fixture.invalid,synthetic-key-a,codex\n"
        cases = {
            "空格分隔": good + "https://second.invalid synthetic-key-b codex\n",
            "制表符分隔": good + "https://second.invalid\tsynthetic-key-b\tcodex\n",
            "只有一个字段": good + "https://second.invalid\n",
            "缺类型列": good + "https://second.invalid,synthetic-key-b\n",
            "密钥为空": good + "https://second.invalid,,codex\n",
            "类型不认识": good + "https://second.invalid,synthetic-key-b,codexx\n",
            "类型列全空": good + "https://second.invalid,synthetic-key-b,\n",
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                self.write(text)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(Exception) as caught:
                        gui.load_accounts_file(self.path)
                self.assertNotIn("synthetic-key", str(caught.exception))
                self.assertEqual(self.read(), text)

    def test_read_failure_text_never_shows_a_key_written_in_the_wrong_column(self):
        self.write("https://fixture.invalid,codex,Synthetic-Key-In-Type-Column-0001\n")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Exception) as caught:
                gui.load_accounts_file(self.path)
        self.assertNotIn("in-type-column", str(caught.exception).lower())
        self.assertNotIn("codex", core._KNOWN_SECRETS, "写在密钥列的类型名不该被登记成密钥")

    def test_read_failure_text_says_what_to_fix(self):
        good = "https://fixture.invalid,synthetic-key-a,codex\n"
        cases = {
            "写错的类型名照常显示": (good + "https://second.invalid,synthetic-key-b,codexx\n", "codexx"),
            "引号不成对": (good + 'https://second.invalid,"synthetic-key-b,codex\n', "第 2 行引号不成对"),
            "不是 UTF-8": ((good + "# 备注\nhttps://second.invalid,synthetic-key-b,codex\n").encode("gbk"), "不是 UTF-8 编码"),
        }
        for label, (text, expected) in cases.items():
            with self.subTest(case=label):
                self.write(text)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(core.InjectorError) as caught:
                        gui.load_accounts_file(self.path)
                shown = gui.load_failure_text({"账号表 accounts.txt": str(caught.exception)})
                self.assertIn(expected, shown)
                self.assertNotIn("synthetic-key", shown)

    def test_missing_empty_and_comment_only_files_read_as_no_accounts(self):
        self.assertEqual(gui.load_accounts_file(self.path), [])
        for text in ("", "\n", "# only a note\n\n# https://third.invalid,synthetic-key-c,codex\n"):
            with self.subTest(text=text):
                self.write(text)
                self.assertEqual(gui.load_accounts_file(self.path), [])

    def test_saving_an_untouched_hand_written_file_changes_nothing(self):
        self.write(HAND_WRITTEN_ACCOUNTS)
        rows = gui.load_accounts_file(self.path)
        self.assertEqual([row["key"] for row in rows], ["synthetic-key-a", "synthetic-key-b"])
        self.assertEqual(rows[1]["types"], ["codex", "claude"])
        stamp = os.stat(self.path).st_mtime_ns
        gui.save_accounts_file(rows, self.path)
        self.assertEqual(self.read(), HAND_WRITTEN_ACCOUNTS)
        self.assertEqual(os.stat(self.path).st_mtime_ns, stamp)
        self.assertEqual(self.leftovers(), [])

    def test_a_change_keeps_every_note_in_place_and_leaves_a_backup(self):
        self.write(HAND_WRITTEN_ACCOUNTS)
        rows = gui.load_accounts_file(self.path)
        rows[1]["types"] = ["claude"]
        rows.append({"url": "https://fourth.invalid", "key": "synthetic-key-d", "types": ["gemini"]})
        gui.save_accounts_file(rows, self.path)
        self.assertEqual(self.read(), (
            "# HEAD-NOTE my accounts\n"
            "\n"
            "# HEAD-NOTE second paragraph\n"
            "https://fixture.invalid,synthetic-key-a,codex\n"
            "\n"
            "# GROUP-NOTE second site, key expires 2026-12\n"
            "https://second.invalid,synthetic-key-b,claude\n"
            "https://fourth.invalid,synthetic-key-d,gemini\n"
            "# https://third.invalid,synthetic-key-c,codex  (temporarily disabled)\n"))
        self.assertEqual(self.leftovers(), ["accounts.txt.bak"])
        with open(self.path + ".bak", encoding="utf-8", newline="") as handle:
            self.assertEqual(handle.read(), HAND_WRITTEN_ACCOUNTS)
        self.assertEqual(gui.load_accounts_file(self.path), rows)
        stamp = os.stat(self.path).st_mtime_ns
        gui.save_accounts_file(rows, self.path)
        self.assertEqual(os.stat(self.path).st_mtime_ns, stamp, "再保存一次不该再写")

    def test_deleting_an_account_does_not_delete_the_note_above_it(self):
        self.write(HAND_WRITTEN_ACCOUNTS)
        rows = gui.load_accounts_file(self.path)
        for doomed in (1, 0):
            del rows[doomed]
            gui.save_accounts_file(rows, self.path)
            text = self.read()
            for marker in ("HEAD-NOTE my accounts", "HEAD-NOTE second paragraph", "GROUP-NOTE", "temporarily disabled"):
                self.assertEqual(text.count(marker), 1, (doomed, marker))
            self.assertTrue(text.startswith("# HEAD-NOTE my accounts\n"))
            self.assertEqual(gui.load_accounts_file(self.path), rows)
            stamp = os.stat(self.path).st_mtime_ns
            gui.save_accounts_file(gui.load_accounts_file(self.path), self.path)
            self.assertEqual(os.stat(self.path).st_mtime_ns, stamp, "再保存一次不该再写")

    def test_editing_an_account_in_place_keeps_the_note_above_it(self):
        self.write(HAND_WRITTEN_ACCOUNTS)
        rows = gui.load_accounts_file(self.path)
        rows[1]["key"] = "synthetic-key-b-rotated"
        gui.save_accounts_file(rows, self.path)
        self.assertIn("# GROUP-NOTE second site, key expires 2026-12\n"
                      "https://second.invalid,synthetic-key-b-rotated,codex,claude\n"
                      "# https://third.invalid,synthetic-key-c,codex  (temporarily disabled)\n", self.read())

    def test_a_bom_file_keeps_its_own_header(self):
        self.write(b"\xef\xbb\xbf# MY-OWN-HEAD\nhttps://fixture.invalid,synthetic-key-a,codex\n")
        rows = gui.load_accounts_file(self.path)
        rows.append({"url": "https://second.invalid", "key": "synthetic-key-b", "types": ["claude"]})
        gui.save_accounts_file(rows, self.path)
        text = self.raw().decode("utf-8-sig")
        self.assertEqual(text, "# MY-OWN-HEAD\nhttps://fixture.invalid,synthetic-key-a,codex\n"
                               "https://second.invalid,synthetic-key-b,claude\n")

    def test_files_written_by_the_interface_keep_their_layout(self):
        rows = [{"url": "https://fixture.invalid", "key": "key,with-comma", "types": ["codex", "claude"]}]
        for label, current in (("没有账号", []), ("有账号", rows)):
            with self.subTest(case=label):
                if os.path.exists(self.path):
                    os.unlink(self.path)
                gui.save_accounts_file(current, self.path)
                first = self.read()
                self.assertTrue(first.startswith("# 上游账号表（由图形界面维护）\n"))
                self.assertEqual(first.count("\n\n"), 1, "说明头与账号行之间留一个空行")
                self.assertEqual(gui.load_accounts_file(self.path), current)
                stamp = os.stat(self.path).st_mtime_ns
                gui.save_accounts_file(gui.load_accounts_file(self.path), self.path)
                self.assertEqual(self.read(), first)
                self.assertEqual(os.stat(self.path).st_mtime_ns, stamp)

    def test_preview_copy_mirrors_the_real_file_line_for_line(self):
        self.write(HAND_WRITTEN_ACCOUNTS)
        rows = gui.load_accounts_file(self.path)
        sites = os.path.join(self.tmp.name, "custom_models.yaml")
        with open(sites, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("version: 1\nsites: []\n")
        staged, _sites, resource = gui.stage_generation_inputs(rows, {}, [], self.path, sites, preview=True)
        try:
            with open(staged, encoding="utf-8", newline="") as handle:
                self.assertEqual(handle.read(), HAND_WRITTEN_ACCOUNTS, "预览用的副本行号要与真实文件一致")
        finally:
            resource.cleanup()
        self.assertEqual(self.read(), HAND_WRITTEN_ACCOUNTS)


# ---------------------------------------------------------------------------
# 4. 站点声明里的注释
# ---------------------------------------------------------------------------

class CommentRoundTripTests(TempFileCase):
    def roundtrip(self, mutate=None):
        glob, sites = gui.load_sites_file(self.path)
        if mutate:
            mutate(glob, sites)
        gui.save_sites_file(glob, sites, self.path)
        return self.raw().decode("utf-8-sig")

    def settled(self, mutate=None):
        """保存一次，并确认再保存两次都不再变（对自己的产物是不动点）。"""
        text = self.roundtrip(mutate)
        self.assertEqual(self.roundtrip(), text, "第二次保存不该再变")
        self.assertEqual(self.roundtrip(), text, "第三次保存不该再变")
        return text

    @staticmethod
    def stripped(text):
        return "\n".join(line.strip() for line in text.splitlines()) + "\n"

    @classmethod
    def per_site(cls, text):
        parts = cls.stripped(text).split("- host: ")
        return {part.split("\n")[0].split("  #")[0]: part for part in parts[1:]}

    def test_every_header_paragraph_and_the_trailing_notes_survive(self):
        self.write("# HEADER-PARA-1 what this file is\n\n# HEADER-PARA-2 how to edit\nversion: 1\nsites:\n"
                   "  - host: fixture.invalid\n    sections: {}\n\n"
                   "# TRAILING-NOTE disabled site, re-enable in december\n#  - host: old.invalid\n")
        text = self.settled()
        self.assertTrue(text.startswith("# HEADER-PARA-1 what this file is\n\n# HEADER-PARA-2 how to edit\nversion: 1\n"), text)
        self.assertTrue(text.endswith("\n# TRAILING-NOTE disabled site, re-enable in december\n#  - host: old.invalid\n"), text)
        self.assertEqual(yaml.safe_load(text), {"version": 1, "sites": [{"host": "fixture.invalid", "sections": {}}]})

    def test_trailing_notes_stay_last_when_a_site_is_added(self):
        self.write("version: 1\nsites:\n  - host: fixture.invalid\n    sections: {}\n# TRAILING-NOTE\n")

        def add(_glob, sites):
            sites.append({"host": "second.invalid", "note": "", "probe": False, "update": True, "sections": {}})
        text = self.settled(add)
        self.assertTrue(text.endswith("- host: second.invalid\n  update: true\n  sections: {}\n# TRAILING-NOTE\n"), text)

    def test_a_template_that_is_all_comments_keeps_them(self):
        template = "# TEMPLATE-LINE-1\n# sites:\n#   - host: example.invalid\n\n#     sections: {}\n"
        self.write(template)
        text = self.settled()
        self.assertTrue(text.startswith(template), text)
        self.assertNotIn("站点自定义模型声明", text)
        self.assertEqual(yaml.safe_load(text), {"version": 1, "sites": []})

    def test_first_line_note_of_a_bom_file_survives(self):
        self.write(b"\xef\xbb\xbf# BOM-HEADER-1\n# BOM-HEADER-2\nversion: 1\nsites:\n  - host: fixture.invalid\n    sections: {}\n")
        text = self.settled()
        self.assertTrue(text.startswith("# BOM-HEADER-1\n# BOM-HEADER-2\nversion: 1\n"), text)
        self.assertTrue(self.raw().startswith(b"\xef\xbb\xbf# BOM-HEADER-1"))

    def test_trailing_note_on_the_host_line_does_not_cost_the_site_its_notes(self):
        self.write("sites:\n  - host: first.invalid  # main site\n    # FIRST-UPDATE-NOTE\n    update: true\n"
                   "    sections:\n      # FIRST-CODEX-NOTE\n      codex-api-key:\n        mode: replace\n"
                   "        models:\n          # FIRST-MODEL-NOTE\n          - gpt-9.1\n"
                   "  - host: \"second.invalid\"\n    # SECOND-NOTE\n    update: true\n    sections: {}\n")
        text = self.settled()
        flat = self.stripped(text)
        self.assertIn("- host: first.invalid  # main site\n# FIRST-UPDATE-NOTE\nupdate: true\n", flat)
        self.assertIn("# FIRST-CODEX-NOTE\ncodex-api-key:\n", flat)
        self.assertIn("# FIRST-MODEL-NOTE\n- gpt-9.1\n", flat)
        self.assertIn("# SECOND-NOTE\nupdate: true\n", self.per_site(text)["second.invalid"])
        for marker in ("main site", "FIRST-UPDATE-NOTE", "FIRST-CODEX-NOTE", "FIRST-MODEL-NOTE", "SECOND-NOTE"):
            self.assertEqual(text.count(marker), 1, marker)

    def test_notes_stay_in_their_site_when_host_is_not_the_first_key(self):
        self.write("version: 1\nsites:\n  - host: first.invalid\n    sections: {}\n"
                   "  - x-ticket: second site\n    host: second.invalid\n    # SECOND-ONLY-NOTE\n    update: true\n    sections: {}\n"
                   "  -\n    # THIRD-ONLY-NOTE\n    update: true\n    host: third.invalid\n    sections: {}\n")
        text = self.settled()
        sites = self.per_site(text)
        self.assertNotIn("NOTE", sites["first.invalid"])
        self.assertIn("# SECOND-ONLY-NOTE\nupdate: true\n", sites["second.invalid"])
        self.assertIn("# THIRD-ONLY-NOTE\nupdate: true\n", sites["third.invalid"])
        self.assertEqual(yaml.safe_load(text)["sites"][1]["x-ticket"], "second site")

    def test_note_above_a_quoted_host_stays_above_that_host(self):
        self.write("version: 1\nsites:\n  - host: first.invalid\n    sections: {}\n"
                   "  # ABOVE-SECOND\n  - host: \"second.invalid\"\n    sections: {}\n")
        self.assertIn("sections: {}\n# ABOVE-SECOND\n- host: second.invalid\n", self.settled())

    def test_note_above_a_record_follows_the_record_however_its_first_line_is_written(self):
        self.write("version: 1\nsites:\n  - host: first.invalid\n    sections: {}\n"
                   "  # ABOVE-SECOND\n  - x-ticket: T-2\n    host: second.invalid\n    sections: {}\n"
                   "  # ABOVE-THIRD\n  -\n    host: third.invalid\n    sections: {}\n")
        text = self.settled()
        self.assertIn("# ABOVE-SECOND\n- host: second.invalid\n", text)
        self.assertIn("# ABOVE-THIRD\n- host: third.invalid\n", text)

    def test_file_header_stays_on_top_when_its_first_data_line_is_not_kept(self):
        self.write("# FILE-HEADER\n---\nversion: 1\nsites:\n  - host: fixture.invalid\n    sections: {}\n")
        self.assertTrue(self.settled().startswith("# FILE-HEADER\nversion: 1\nsites:\n"))

    def test_notes_follow_a_key_that_was_written_on_one_line(self):
        # 原文件把列表、映射写在一行里，保存后展开成多行：键名没变，注释跟着键走。
        self.write("version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n      codex-api-key:\n"
                   "        mode: replace\n        # ABOVE-MODELS\n        models: [gpt-9.1, gpt-9.2]  # AFTER-MODELS\n")
        flat = self.stripped(self.settled())
        self.assertIn("# ABOVE-MODELS\nmodels:  # AFTER-MODELS\n- gpt-9.1\n- gpt-9.2\n", flat)

    def test_same_key_in_two_sections_keeps_each_note_in_its_own_section(self):
        self.write("version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n"
                   "      codex-api-key:\n        # CODEX-MODE-NOTE\n        mode: append\n        models:\n          - gpt-9.1\n"
                   "      claude-api-key:\n        # CLAUDE-MODE-NOTE\n        mode: append\n        models:\n          - claude-opus-9-1\n")

        def switch(_glob, sites):
            sites[0]["sections"]["codex-api-key"]["mode"] = "replace"
        flat = self.stripped(self.settled(switch))
        self.assertIn("codex-api-key:\n# CODEX-MODE-NOTE\nmode: replace\n", flat)
        self.assertIn("claude-api-key:\n# CLAUDE-MODE-NOTE\nmode: append\n", flat)

    def test_hash_lines_inside_a_block_string_are_content_not_notes(self):
        value = "# heading inside note\ntext\n"
        self.write("sites:\n  - host: fixture.invalid\n    note: |\n      # heading inside note\n      text\n"
                   "    # REAL-NOTE\n    sections: {}\n")
        self.assertEqual(gui.load_sites_file(self.path)[1][0]["note"], value)
        text = self.settled()
        self.assertEqual(yaml.safe_load(text)["sites"][0]["note"], value)
        self.assertEqual(text.count("heading inside note"), 1)
        self.assertIn("# REAL-NOTE\nsections: {}\n", self.stripped(text))

    def test_a_long_string_folded_in_front_of_a_hash_stays_one_string(self):
        # 逐个试填充长度，直到保存出来的字符串恰好在 # 前面折行（折行位置由 YAML 库决定）。
        for padding in range(1, 80):
            note = "ticket " + "w" * padding + " word" * 12 + " #456 end" + " tail" * 20
            sites = [{"host": "fixture.invalid", "note": note, "probe": False, "update": False, "sections": {}}]
            if os.path.exists(self.path):
                os.unlink(self.path)
            gui.save_sites_file({}, sites, self.path)
            first = self.raw().decode("utf-8")
            if any(line.lstrip().startswith("#456") for line in first.splitlines()):
                break
        else:
            self.fail("夹具失效：字符串没有在 # 前折行")
        for _ in range(3):
            self.assertEqual(self.roundtrip(), first)
        self.assertEqual(yaml.safe_load(first)["sites"][0]["note"], note)

    def test_trailing_notes_on_data_lines_survive(self):
        self.write("version: 1  # SCHEMA-NOTE\nglobal:\n  probe-all: false  # GLOBAL-NOTE\nsites:\n"
                   "  - host: fixture.invalid\n    update: true  # UPDATE-NOTE\n    sections:\n"
                   "      codex-api-key:  # SECTION-NOTE\n        mode: replace  # MODE-NOTE\n        models:\n"
                   "          - gpt-9.1  # MODEL-NOTE one\n          - gpt-9.2 # MODEL-NOTE two\n")
        text = self.settled()
        for line in ("version: 1  # SCHEMA-NOTE", "probe-all: false  # GLOBAL-NOTE", "update: true  # UPDATE-NOTE",
                     "codex-api-key:  # SECTION-NOTE", "mode: replace  # MODE-NOTE", "- gpt-9.1  # MODEL-NOTE one",
                     "- gpt-9.2 # MODEL-NOTE two"):
            self.assertIn(line + "\n", self.stripped(text))
        document = yaml.safe_load(text)
        self.assertEqual(document["sites"][0]["sections"]["codex-api-key"]["models"], ["gpt-9.1", "gpt-9.2"])
        self.assertIs(document["sites"][0]["update"], True)

    def test_trailing_note_follows_its_key_when_the_value_changes(self):
        self.write("version: 1\nsites:\n  - host: fixture.invalid\n    sections:\n      codex-api-key:\n"
                   "        mode: append  # MODE-NOTE\n        models:\n          - gpt-9.1\n")

        def switch(_glob, sites):
            sites[0]["sections"]["codex-api-key"]["mode"] = "replace"
        self.assertIn("mode: replace  # MODE-NOTE\n", self.settled(switch))

    def test_trailing_note_of_a_line_that_went_away_stays_in_its_site(self):
        self.write("version: 1\nsites:\n  - host: first.invalid\n    update: true  # WHY-FIRST-UPDATES\n    sections: {}\n"
                   "  - host: second.invalid\n    update: true\n    sections: {}\n")

        def untick(_glob, sites):
            sites[0]["update"] = False
            sites[0].pop("update_explicit", None)
        text = self.settled(untick)
        sites = self.per_site(text)
        self.assertIn("# WHY-FIRST-UPDATES", sites["first.invalid"])
        self.assertNotIn("update:", sites["first.invalid"])
        self.assertNotIn("WHY-FIRST-UPDATES", sites["second.invalid"])
        self.assertEqual(text.count("WHY-FIRST-UPDATES"), 1)

    def test_a_note_can_never_change_the_saved_data(self):
        # 行尾注释遇到会被拆成多行的长字符串：注释不能写进字符串里，数据必须原样。
        note = "long " * 40 + "end"
        self.write("version: 1\nsites:\n  - host: fixture.invalid\n    note: short  # NOTE-ON-NOTE\n    sections: {}\n")

        def lengthen(_glob, sites):
            sites[0]["note"] = note
        text = self.settled(lengthen)
        self.assertEqual(yaml.safe_load(text)["sites"][0]["note"], note)
        self.assertEqual(text.count("NOTE-ON-NOTE"), 1)


# ---------------------------------------------------------------------------
# 5. 界面：读取失败时不生成、不改文件
# ---------------------------------------------------------------------------

@unittest.skipUnless(HAS_DISPLAY, "没有可用的图形环境")
class GuiSandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.box = self.tmp.name
        self.sites_file = os.path.join(self.box, "custom_models.yaml")
        self.accounts_file = os.path.join(self.box, "accounts.txt")
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.dialogs = []
        self.stack.enter_context(patch.object(core, "_KNOWN_SECRETS", set()))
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

    def generate(self, app, preview=False):
        app.gen_tab.preview_var.set(preview)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            app.gen_tab.run()
        app.update()

    @staticmethod
    def content(path):
        with open(path, encoding="utf-8", newline="") as handle:
            return handle.read()

    def errors(self):
        return [dialog for dialog in self.dialogs if dialog[0] == "showerror"]

    def assert_refused_and_untouched(self, app, path, original):
        self.assertTrue(app.load_errors)
        self.assertTrue(self.errors(), "启动时应弹窗说明")
        self.assertIn("读取失败", app.status.cget("text"))
        del self.dialogs[:]
        for preview in (False, True, False):
            self.generate(app, preview)
        self.assertEqual(self.started, [], "读取失败时不该启动生成")
        self.assertEqual(len(self.errors()), 3)
        self.assertEqual(self.content(path), original, "文件被改动了")
        self.assertEqual(sorted(os.listdir(self.box)), ["accounts.txt", "config.yaml", "custom_models.yaml"])

    def test_wrongly_shaped_declarations_are_reported_and_never_overwritten(self):
        for label, text in WRONG_SHAPES.items():
            with self.subTest(case=label):
                del self.dialogs[:]
                app = self.start(text)
                self.assertIn("站点声明 custom_models.yaml", app.load_errors)
                self.assert_refused_and_untouched(app, self.sites_file, text)
                self.destroy(app)

    def test_declarations_only_the_generator_refuses_are_reported_and_never_overwritten(self):
        # 界面读得出、生成器不接受的文件不算读取失败（界面里显示的就是它的内容，见下一条），
        # 但同样不会被改写：每次点生成，将要写出的内容先问生成器，不通过就不动文件。
        for label, text in GENERATOR_ONLY_REFUSALS.items():
            with self.subTest(case=label):
                del self.dialogs[:]
                app = self.start(text)
                self.assertEqual(app.load_errors, {})
                self.assertIn("站点声明 custom_models.yaml", app.load_refusals)
                self.assertEqual(self.errors(), [])
                told = [dialog for dialog in self.dialogs if dialog[0] == "showwarning"]
                self.assertEqual(len(told), 1, "启动时应弹窗说明")
                self.assertNotIn("覆盖成空", told[0][2])
                self.assertIn("生成器不接受", app.status.cget("text"))
                del self.dialogs[:]
                for preview in (False, True, False):
                    self.generate(app, preview)
                self.assertEqual(self.started, [], "生成器不接受的内容不该交给它")
                self.assertEqual(len(self.errors()), 3)
                self.assertEqual(self.content(self.sites_file), text, "文件被改动了")
                self.assertEqual(sorted(os.listdir(self.box)), ["accounts.txt", "config.yaml", "custom_models.yaml"])
                self.destroy(app)

    def test_a_declaration_only_the_generator_refuses_is_still_shown(self):
        # 界面读得出来的内容照常显示（禁探名单也照常生效），可以在界面里改正。
        text = "version: 1\nglobal:\n  probe-deny:\n    - denied.invalid\n" + GENERATOR_ONLY_REFUSALS["不认识的 mode"].split("\n", 1)[1]
        app = self.start(text)
        self.assertIn("站点声明 custom_models.yaml", app.load_refusals)
        self.assertEqual(app.load_errors, {})
        self.assertEqual([site["host"] for site in app.site_tab.sites], ["fixture.invalid"])
        self.assertEqual(app.sites_glob.get("probe-deny"), ["denied.invalid"])

    def test_account_rows_the_generator_rejects_block_generation(self):
        text = ("# HEAD-NOTE my accounts\nhttps://fixture.invalid synthetic-key-a codex\n"
                "# GROUP-NOTE second site, key expires 2026-12\nhttps://second.invalid\tsynthetic-key-b\tcodex\n"
                "# https://third.invalid,synthetic-key-c,codex  (temporarily disabled)\n")
        app = self.start(VALID_SITES, accounts=text)
        self.assertIn("账号表 accounts.txt", app.load_errors)
        for _kind, _title, message in self.errors():
            self.assertNotIn("synthetic-key", message)
        self.assert_refused_and_untouched(app, self.accounts_file, text)

    def test_generating_without_changes_leaves_a_hand_written_accounts_file_alone(self):
        app = self.start(VALID_SITES, accounts=HAND_WRITTEN_ACCOUNTS)
        self.assertEqual(app.load_errors, {})
        self.assertEqual(self.dialogs, [])
        for preview in (True, False, False):
            self.generate(app, preview)
        self.assertEqual(len(self.started), 3)
        self.assertEqual(self.content(self.accounts_file), HAND_WRITTEN_ACCOUNTS)
        self.assertFalse(os.path.exists(self.accounts_file + ".bak"))

    def test_changed_accounts_are_replaced_with_a_backup_and_keep_their_notes(self):
        app = self.start(VALID_SITES, accounts=HAND_WRITTEN_ACCOUNTS)
        app.account_tab.rows.append({"url": "https://fourth.invalid", "key": "synthetic-key-d", "types": ["codex"]})
        self.generate(app)
        saved = self.content(self.accounts_file)
        self.assertIn("# GROUP-NOTE second site, key expires 2026-12\nhttps://second.invalid, synthetic-key-b , Codex,claude\n", saved)
        self.assertIn("https://fourth.invalid,synthetic-key-d,codex\n", saved)
        self.assertEqual(self.content(self.accounts_file + ".bak"), HAND_WRITTEN_ACCOUNTS)
        self.assertEqual([name for name in os.listdir(self.box) if name.endswith(".tmp")], [])

    def test_two_changing_generates_keep_the_backup_of_the_original(self):
        app = self.start(VALID_SITES)
        self.generate(app)
        app.site_tab.sites[0]["update"] = False
        self.generate(app)
        app.site_tab.sites[0]["probe"] = True
        self.generate(app)
        self.assertEqual(len(self.started), 3)
        self.assertIs(yaml.safe_load(self.content(self.sites_file))["sites"][0]["probe"], True)
        self.assertEqual(self.content(self.sites_file + ".bak"), VALID_SITES)

    def test_explicit_derive_fields_false_and_its_note_survive_a_generate(self):
        text = ("version: 1\nglobal:\n  # DERIVE-NOTE keep off: vendor numbers are wrong\n  derive-fields: false\nsites:\n"
                "  - host: fixture.invalid\n    sections: {}\n")
        app = self.start(text)
        self.assertEqual(app.load_errors, {})
        self.assertIs(app.gen_tab.derive_var.get(), False)
        self.generate(app)
        saved = self.content(self.sites_file)
        self.assertIs(yaml.safe_load(saved)["global"]["derive-fields"], False)
        self.assertIn("# DERIVE-NOTE keep off: vendor numbers are wrong\n  derive-fields: false\n", saved)
        app.gen_tab.derive_var.set(True)
        self.generate(app)
        self.assertIs(yaml.safe_load(self.content(self.sites_file))["global"]["derive-fields"], True)

    def test_a_numeric_host_does_not_stop_the_interface_from_starting(self):
        text = "version: 1\nsites:\n  - host: 12345\n    update: true\n    sections: {}\n  - host: fixture.invalid\n    sections: {}\n"
        app = self.start(text)
        self.assertEqual(app.load_errors, {})
        self.assertIn("12345", app.site_tab._all_hosts())
        self.generate(app)
        self.assertEqual(len(self.started), 1)
        document = yaml.safe_load(self.content(self.sites_file))
        self.assertEqual([str(site["host"]) for site in document["sites"]], ["12345", "fixture.invalid"])
        self.assertIs(document["sites"][0]["update"], True)


# ---------------------------------------------------------------------------
# 6. 一键脚本：python / py 是批处理垫片
# ---------------------------------------------------------------------------

STUB = ('import json, os, sys\n'
        'print("ARGV=" + json.dumps(sys.argv[1:], ensure_ascii=True))\n'
        'print("ISOLATED=%d" % sys.flags.isolated)\n'
        'sys.exit(int(os.environ.get("STUB_EXIT", "0")))\n')
FOLDERS = ("plain", "with space", "中文目录", "100%done", "bang!dir", "paren (1)", "amp&dir", "caret^dir")
RAW_ARGUMENTS = '--out "D:\\100%done\\a^b (1)\\中文 名.yaml" -n --note "50% (off) ^x" plain%value'
ARGUMENTS = ["--out", "D:\\100%done\\a^b (1)\\中文 名.yaml", "-n", "--note", "50% (off) ^x", "plain%value"]


@unittest.skipUnless(os.name == "nt", "批处理入口只在 Windows 上运行")
class EntryScriptLauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")

    def sandbox(self, name):
        folder = self.root / name
        folder.mkdir()
        for script in ("add-accounts-official.cmd", "inject.cmd"):
            shutil.copyfile(PROJECT / script, folder / script)
        (folder / "cpa_account_injector.py").write_text(STUB, encoding="utf-8")
        for filename in ("accounts.txt", "custom_models.yaml"):
            (folder / filename).write_text("\n", encoding="utf-8")
        (folder / "config.yaml").write_text("port: 8317\n", encoding="utf-8")
        return folder

    def shim_dir(self, name, body, launcher="python.bat"):
        folder = self.root / name
        folder.mkdir()
        with open(folder / launcher, "w", encoding="ascii", newline="\r\n") as handle:
            handle.write(body)
        return str(folder)

    def run_script(self, script, raw="", path_dirs=(), exit_code=None):
        env = dict(os.environ)
        env.pop("STUB_EXIT", None)
        if exit_code is not None:
            env["STUB_EXIT"] = str(exit_code)
        # PATH 只留指定目录和 System32：没有 py 启动器，也没有别处的 python.exe。
        env["PATH"] = os.pathsep.join([*path_dirs, self.system])
        done = subprocess.run('cmd.exe /d /v:off /c ""%s" %s"' % (script, raw), capture_output=True,
                              cwd=str(self.root), env=env, timeout=120)
        output = done.stdout.decode("mbcs", "replace") + done.stderr.decode("mbcs", "replace")
        argv = isolated = None
        for line in done.stdout.decode("utf-8", "replace").splitlines():
            if line.startswith("ARGV="):
                argv = json.loads(line[5:])
            if line.startswith("ISOLATED="):
                isolated = line[9:].strip()
        return done.returncode, argv, isolated, output

    @staticmethod
    def official(folder, extra=()):
        base = str(folder) + "\\"
        return ["--target", "official", "--config", base + "config.yaml",
                "--accounts", base + "accounts.txt", "--sites", base + "custom_models.yaml",
                "--out", base + "out\\config.official.yaml", *extra]

    def forwarding_shim(self, launcher="python.bat"):
        return self.shim_dir("shims-" + launcher.replace(".", "-"), '@echo off\n"%s" %%*\n' % sys.executable, launcher)

    def test_batch_shim_python_still_runs_the_program_with_exact_arguments(self):
        shims = self.forwarding_shim()
        for name in FOLDERS:
            with self.subTest(folder=name):
                folder = self.sandbox(name)
                code, argv, isolated, output = self.run_script(folder / "add-accounts-official.cmd", RAW_ARGUMENTS, [shims])
                self.assertEqual(argv, self.official(folder, ARGUMENTS), output[-600:])
                self.assertEqual(code, 0, output[-600:])
                self.assertEqual(isolated, "1")
                self.assertIn("[2/2] DONE", output)
                code, argv, isolated, output = self.run_script(folder / "inject.cmd", RAW_ARGUMENTS, [shims])
                self.assertEqual(argv, ARGUMENTS, output[-600:])
                self.assertEqual(code, 0, output[-600:])
                self.assertEqual(isolated, "1")

    def test_batch_shim_named_py_or_written_as_cmd_works_too(self):
        for launcher in ("py.bat", "python.cmd", "py.cmd"):
            with self.subTest(launcher=launcher):
                shims = self.forwarding_shim(launcher)
                folder = self.sandbox("via " + launcher)
                code, argv, _isolated, output = self.run_script(folder / "inject.cmd", RAW_ARGUMENTS, [shims])
                self.assertEqual(argv, ARGUMENTS, output[-600:])
                self.assertEqual(code, 0)
                code, argv, _isolated, output = self.run_script(folder / "add-accounts-official.cmd", "", [shims])
                self.assertEqual(argv, self.official(folder), output[-600:])
                self.assertIn("[2/2] DONE", output)

    def test_batch_shim_run_reports_the_program_exit_code(self):
        shims = self.forwarding_shim()
        folder = self.sandbox("failing (1)")
        code, argv, _isolated, output = self.run_script(folder / "add-accounts-official.cmd", "", [shims], exit_code=7)
        self.assertIsNotNone(argv)
        self.assertEqual(code, 7)
        self.assertIn("FAILED, exit code 7", output)
        code, argv, _isolated, _output = self.run_script(folder / "inject.cmd", "", [shims], exit_code=7)
        self.assertIsNotNone(argv)
        self.assertEqual(code, 7)

    def test_a_shim_that_cannot_reach_python_is_reported_not_silently_skipped(self):
        broken = {
            "垫片自己报错": "@echo off\necho pyenv: no python version is set 1>&2\nexit /b 1\n",
            "垫片打印了别的东西": "@echo off\necho this is not a path\n",
        }
        for label, body in broken.items():
            with self.subTest(case=label):
                shims = self.shim_dir("broken-%d" % len(os.listdir(self.root)), body)
                folder = self.sandbox("broken shim %d" % len(os.listdir(self.root)))
                for script in ("add-accounts-official.cmd", "inject.cmd"):
                    code, argv, _isolated, output = self.run_script(folder / script, "-n", [shims])
                    self.assertIsNone(argv, "程序不该被启动")
                    self.assertEqual(code, 3, output[-600:])
                    self.assertIn("[error]", output)
                    self.assertIn("batch wrapper", output)
                    self.assertNotIn("DONE", output)

    def test_interpreter_behind_the_shim_may_live_in_an_awkward_folder(self):
        # 垫片背后真正的 python.exe 所在目录带空格、%、^、&、括号、! 时照样原样启动它。
        home = self.root / "py 100%done (1) ^x&y!z"
        subprocess.run([sys.executable, "-I", "-m", "venv", "--without-pip", str(home)], check=True,
                       capture_output=True, timeout=300)
        interpreter = str(home / "Scripts" / "python.exe")
        # 入口脚本先确认解释器在 -I 下能 import yaml（程序需要它）才启动；新建的虚拟环境里
        # 没有 PyYAML，放一个合成的替身进它自己的 site-packages。
        (home / "Lib" / "site-packages" / "yaml.py").write_text("# synthetic stand-in for PyYAML\n", encoding="utf-8")
        shims = self.shim_dir("shims-awkward", '@echo off\n"%s" %%*\n' % interpreter.replace("%", "%%"))
        folder = self.sandbox("awkward interpreter")
        (folder / "cpa_account_injector.py").write_text(
            'import json, sys\n'
            'print("ARGV=" + json.dumps(sys.argv[1:], ensure_ascii=True))\n'
            'print("EXE=" + json.dumps(sys.executable, ensure_ascii=True))\n', encoding="utf-8")
        for script, expected in (("add-accounts-official.cmd", self.official(folder, ARGUMENTS)), ("inject.cmd", ARGUMENTS)):
            with self.subTest(script=script):
                env = dict(os.environ, PATH=os.pathsep.join([shims, self.system]))
                done = subprocess.run('cmd.exe /d /v:off /c ""%s" %s"' % (folder / script, RAW_ARGUMENTS),
                                      capture_output=True, cwd=str(self.root), env=env, timeout=120)
                lines = done.stdout.decode("utf-8", "replace").splitlines()
                argv = [json.loads(line[5:]) for line in lines if line.startswith("ARGV=")]
                used = [json.loads(line[4:]) for line in lines if line.startswith("EXE=")]
                self.assertEqual(argv, [expected], done.stderr.decode("mbcs", "replace")[-600:])
                self.assertEqual([os.path.normcase(path) for path in used], [os.path.normcase(interpreter)])
                self.assertEqual(done.returncode, 0)

    def test_real_python_exe_and_no_python_at_all_behave_as_before(self):
        folder = self.sandbox("control")
        python_dir = os.path.dirname(sys.executable)
        for script, expected in (("add-accounts-official.cmd", self.official(folder, ARGUMENTS)), ("inject.cmd", ARGUMENTS)):
            with self.subTest(script=script):
                code, argv, isolated, output = self.run_script(folder / script, RAW_ARGUMENTS, [python_dir])
                self.assertEqual(argv, expected, output[-600:])
                self.assertEqual(code, 0)
                self.assertEqual(isolated, "1")
                code, argv, _isolated, output = self.run_script(folder / script, "-n")
                self.assertIsNone(argv)
                self.assertEqual(code, 3)
                self.assertIn("[error]", output)
                self.assertNotIn("batch wrapper", output)


if __name__ == "__main__":
    unittest.main()
