"""V8 group priority reading and lossless normalization."""
from pathlib import Path
import tempfile
import textwrap
import unittest
from unittest.mock import patch

import yaml

import cpa_account_injector as core

try:
    import cpa_gui as gui
except Exception:  # noqa: BLE001 - headless machines skip GUI tests
    gui = None


V8_PRIORITY_FIXTURE = textwrap.dedent("""\
    # header comment
    config-version: 8
    port: 8317
    api-keys:
      claude:
        - name: a1  # first group
          base-url: https://a.example.invalid
          priority: 99  # keep me
          keys:
            - api-key: k-a1
              weight: 2.5
            - api-key: k-a2
              priority: 7
        - name: a2
          base-url: https://a.example.invalid
          priority: 90
          keys:
            - api-key: k-a3
        - name: b1
          base-url: https://b.example.invalid
          priority: null
          keys:
            - api-key: k-b1
      codex:
        - name: c1
          base-url: https://c.example.invalid/v1
          keys:
            - api-key: k-c1
              priority: 1290
      gemini:
        - name: g1
          base-url: https://g.example.invalid
          priority: 60
          keys:
            - api-key: k-g1
      openai-compatibility:
        - name: o1
          base-url: https://o.example.invalid/v1
          priority: 40
          models:
            - name: compat-model
              alias: cm
          keys:
            - api-key: k-o1
              weight: 1
            - api-key: k-o2
              weight: 3
    oauth:
      providers:
        codex:
          header-defaults: {}
    """)


FLOW_FIXTURE = textwrap.dedent("""\
    config-version: 8
    api-keys:
      claude:
        - {name: a, base-url: https://a.example.invalid, priority: 50, keys: [{api-key: ka}]}
        - {name: b, base-url: https://b.example.invalid, keys: [{api-key: kb, priority: 20}]}
      openai-compatibility:
        - {name: o, base-url: https://o.example.invalid/v1, keys: [{api-key: ko}]}
    """)


ALIAS_FIXTURE = textwrap.dedent("""\
    config-version: 8
    api-keys:
      claude:
        - name: a
          base-url: https://a.example.invalid
          priority: &shared 50
          keys:
            - api-key: ka
        - name: b
          base-url: https://b.example.invalid
          priority: *shared
          keys:
            - api-key: kb
    """)


class V8PriorityCoreTests(unittest.TestCase):
    def test_summary_uses_group_priority_and_key_overrides(self):
        doc = yaml.safe_load(V8_PRIORITY_FIXTURE)
        summary = core.v8_priority_hosts(doc)

        self.assertEqual(summary[core.SECTION_CLAUDE], {
            "a.example.invalid": {"priority": 99, "priorities": [7, 90, 99], "keys": 3},
            "b.example.invalid": {"priority": None, "priorities": [], "keys": 1},
        })
        self.assertEqual(summary[core.SECTION_CODEX], {
            "c.example.invalid": {"priority": 1290, "priorities": [1290], "keys": 1},
        })
        self.assertEqual(summary[core.SECTION_GEMINI], {
            "g.example.invalid": {"priority": 60, "priorities": [60], "keys": 1},
        })
        self.assertEqual(summary[core.SECTION_OPENAI], {
            "o.example.invalid": {"priority": 40, "priorities": [40], "keys": 2},
        })

    def test_normalizes_groups_and_explicit_key_overrides_without_reformatting(self):
        lines = V8_PRIORITY_FIXTURE.splitlines()
        normalized, report = core.normalize_priorities_in_lines(lines)

        rows = {(r["section"], r["host"]): r for r in report}
        self.assertEqual(rows[(core.SECTION_CLAUDE, "a.example.invalid")]["old"], [7, 90, 99])
        self.assertEqual(rows[(core.SECTION_CLAUDE, "a.example.invalid")]["keys"], 3)
        self.assertEqual(rows[(core.SECTION_CLAUDE, "a.example.invalid")]["new"], 8)
        self.assertEqual(rows[(core.SECTION_CLAUDE, "b.example.invalid")]["old"], [])
        self.assertEqual(rows[(core.SECTION_CLAUDE, "b.example.invalid")]["new"], 2)
        self.assertEqual(rows[(core.SECTION_CODEX, "c.example.invalid")]["old"], [1290])
        self.assertEqual(rows[(core.SECTION_CODEX, "c.example.invalid")]["new"], 2)
        self.assertEqual(rows[(core.SECTION_OPENAI, "o.example.invalid")]["keys"], 2)

        self.assertEqual(len(normalized), len(lines) + 1)  # one missing group priority inserted
        text = "\n".join(normalized)
        doc = yaml.safe_load(text)
        summary = core.v8_priority_hosts(doc)
        for section, new in ((core.SECTION_CLAUDE, {"a.example.invalid": 8, "b.example.invalid": 2}),
                             (core.SECTION_CODEX, {"c.example.invalid": 2}),
                             (core.SECTION_GEMINI, {"g.example.invalid": 2}),
                             (core.SECTION_OPENAI, {"o.example.invalid": 2})):
            for host, expected in new.items():
                self.assertEqual(summary[section][host]["priorities"], [expected])

        claude = doc["api-keys"]["claude"]
        self.assertEqual([group["priority"] for group in claude[:3]], [8, 8, 2])
        self.assertEqual(claude[0]["keys"][1]["priority"], 8)
        self.assertEqual(claude[0]["keys"][0]["weight"], 2.5)
        self.assertEqual(doc["api-keys"]["codex"][0]["priority"], 2)
        self.assertEqual(doc["api-keys"]["codex"][0]["keys"][0]["priority"], 2)
        self.assertEqual(doc["api-keys"]["openai-compatibility"][0]["keys"][1]["weight"], 3)

        # Comments, YAML formatting and every non-priority line survive too.
        self.assertIn("# header comment", text)
        self.assertIn("priority: 8  # keep me", text)
        self.assertIn("name: a1  # first group", text)
        self.assertEqual([line for line in lines if "priority:" not in line],
                         [line for line in normalized if "priority:" not in line])
        self.assertEqual(doc["port"], 8317)
        self.assertEqual(doc["oauth"], yaml.safe_load(V8_PRIORITY_FIXTURE)["oauth"])

    def test_respects_explicit_host_order_for_v8(self):
        lines = V8_PRIORITY_FIXTURE.splitlines()
        normalized, report = core.normalize_priorities_in_lines(
            lines, {core.SECTION_CLAUDE: ["b.example.invalid", "a.example.invalid"]})
        claude = [r for r in report if r["section"] == core.SECTION_CLAUDE]
        self.assertEqual([(r["host"], r["new"]) for r in claude],
                         [("b.example.invalid", 8), ("a.example.invalid", 2)])
        doc = yaml.safe_load("\n".join(normalized))
        self.assertEqual(doc["api-keys"]["claude"][0]["priority"], 2)
        self.assertEqual(doc["api-keys"]["claude"][2]["priority"], 8)

    def test_flow_style_groups_receive_priority_without_rewriting(self):
        normalized, _report = core.normalize_priorities_in_lines(FLOW_FIXTURE.splitlines())
        doc = yaml.safe_load("\n".join(normalized))
        self.assertEqual(doc["api-keys"]["claude"][0]["priority"], 8)
        self.assertEqual(doc["api-keys"]["claude"][1]["priority"], 2)
        self.assertEqual(doc["api-keys"]["claude"][1]["keys"][0]["priority"], 2)
        self.assertEqual(doc["api-keys"]["openai-compatibility"][0]["priority"], 2)
        self.assertTrue(any("{name: b," in line and "], priority: 2}" in line
                            for line in normalized))

    def test_anchor_or_alias_priority_fails_closed(self):
        with self.assertRaises(core.InjectorError) as caught:
            core.normalize_priorities_in_lines(ALIAS_FIXTURE.splitlines())
        self.assertIn("锚点或别名", str(caught.exception))

    def test_non_integer_priority_fails_closed(self):
        lines = textwrap.dedent("""\
            config-version: 8
            api-keys:
              claude:
                - name: a
                  base-url: https://a.example.invalid
                  priority: "50"
                  keys:
                    - api-key: ka
            """).splitlines()
        with self.assertRaises(core.InjectorError) as caught:
            core.normalize_priorities_in_lines(lines)
        self.assertIn("不是整数", str(caught.exception))


class _Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value


class _Tree:
    def __init__(self):
        self.rows = []

    def get_children(self):
        return tuple(row[0] for row in self.rows)

    def delete(self, *items):
        if not items:
            self.rows.clear()
        else:
            self.rows = [row for row in self.rows if row[0] not in items]

    def insert(self, _parent, _index, iid=None, values=None):
        self.rows.append((iid, tuple(values)))


class _Note:
    def __init__(self):
        self.text = ""

    def configure(self, **kwargs):
        self.text = kwargs.get("text", self.text)


@unittest.skipIf(gui is None, "cpa_gui 无法导入")
class GuiV8PriorityTabTests(unittest.TestCase):
    def write(self, text):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "config.yaml"
        path.write_text(text, encoding="utf-8")
        return str(path)

    def tab(self, path, type_name):
        tab = object.__new__(gui.PriorityTab)
        tab.orders = {}
        tab.type_var = _Var(type_name)
        tab.tree = _Tree()
        tab.note = _Note()
        with patch.object(gui, "config_path", return_value=path):
            gui.PriorityTab._load(tab)
        return tab

    def test_tab_lists_v8_hosts_for_all_four_types(self):
        path = self.write(V8_PRIORITY_FIXTURE)
        expected = {
            "Claude": (core.SECTION_CLAUDE, ["a.example.invalid", "b.example.invalid"], [3, 1]),
            "Codex": (core.SECTION_CODEX, ["c.example.invalid"], [1]),
            "Gemini": (core.SECTION_GEMINI, ["g.example.invalid"], [1]),
            "OpenAI 兼容": (core.SECTION_OPENAI, ["o.example.invalid"], [2]),
        }
        for label, (section, hosts, keys) in expected.items():
            tab = self.tab(path, label)
            self.assertEqual(tab.orders[section], hosts)
            self.assertEqual([row[1][1] for row in tab.tree.rows], keys)
            self.assertIn("%s：%d 个上游" % (label, len(hosts)), tab.note.text)

    def test_apply_writes_v8_group_priorities_and_keeps_comments(self):
        path = self.write(V8_PRIORITY_FIXTURE)
        tab = self.tab(path, "Claude")
        with patch.object(gui, "config_path", return_value=path), \
                patch.object(gui.messagebox, "askyesno", return_value=True), \
                patch.object(gui.messagebox, "showinfo") as info, \
                patch.object(gui.messagebox, "showerror") as error:
            gui.PriorityTab._apply(tab)
        error.assert_not_called()
        info.assert_called_once()
        text = Path(path).read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
        self.assertEqual([group["priority"] for group in doc["api-keys"]["claude"][:3]], [8, 8, 2])
        self.assertIn("# header comment", text)
        self.assertIn("priority: 8  # keep me", text)
        self.assertTrue(Path(path + ".bak-priority").is_file())
        self.assertEqual(tab.orders[core.SECTION_CLAUDE],
                         ["a.example.invalid", "b.example.invalid"])

    def test_preview_reports_v8_rows(self):
        path = self.write(V8_PRIORITY_FIXTURE)
        tab = self.tab(path, "Claude")
        with patch.object(gui, "config_path", return_value=path), \
                patch.object(gui.messagebox, "showinfo") as info, \
                patch.object(gui.messagebox, "showerror") as error:
            gui.PriorityTab._preview(tab)
        error.assert_not_called()
        message = info.call_args.args[1]
        self.assertIn("a.example.invalid", message)
        self.assertIn("[7, 90, 99]", message)
        self.assertNotIn("没有可调整的上游", message)


if __name__ == "__main__":
    unittest.main()
