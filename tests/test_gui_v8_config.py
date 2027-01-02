"""GUI read-only helpers and output naming for CLIProxyAPI V8 configs."""
from pathlib import Path
import os
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import patch

try:
    import cpa_gui as gui
except Exception:  # noqa: BLE001 - headless machines skip GUI tests
    gui = None


class _Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _Hint(_Var):
    def __init__(self):
        super().__init__("")


V8_FIXTURE = textwrap.dedent("""\
    config-version: 8
    api-keys:
      claude:
        - name: claude-fixture
          base-url: https://claude.fixture.invalid
          priority: 100
          excluded-models:
            - claude-old
          models:
            - name: claude-opus-9
            - name: claude-sonnet-9
          keys:
            - api-key: fixture-claude-a
              weight: 2.5
              fingerprint-profile: fixture-profile
            - api-key: fixture-claude-b
              weight: 1
      codex:
        - name: codex-fixture
          base-url: https://codex.fixture.invalid
          priority: 80
          models:
            - name: gpt-9
          keys:
            - api-key: fixture-codex-a
              weight: 1
      gemini:
        - name: gemini-fixture
          base-url: https://gemini.fixture.invalid
          priority: 60
          models:
            - name: gemini-9-pro
          keys:
            - api-key: fixture-gemini-a
              weight: 1
      openai-compatibility:
        - name: openai-fixture
          base-url: https://openai.fixture.invalid
          priority: 40
          models:
            - name: gpt-compat-9
          keys:
            - api-key: fixture-openai-a
              weight: 1
    oauth:
      auth-dir: ./auth
      providers:
        codex:
          header-defaults: {}
    upstream:
      codex:
        disable-codex-cloaking: true
""")

LEGACY_FIXTURE = textwrap.dedent("""\
    port: 8317
    codex-api-key:
      - api-key: fixture-legacy-codex
        base-url: https://legacy.fixture.invalid
        models:
          - name: gpt-legacy-9
""")


@unittest.skipIf(gui is None, "cpa_gui 无法导入")
class GuiV8ConfigTests(unittest.TestCase):
    def write(self, text):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "config.yaml"
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_config_is_v8_uses_cli_detection_for_both_layouts(self):
        self.assertTrue(gui.config_is_v8(self.write(V8_FIXTURE)))
        self.assertFalse(gui.config_is_v8(self.write(LEGACY_FIXTURE)))

    def test_v8_snapshot_expands_groups_to_hosts_models_and_entries(self):
        snap = gui.load_config_hosts(self.write(V8_FIXTURE))
        self.assertEqual(set(snap), {"claude.fixture.invalid", "codex.fixture.invalid",
                                    "gemini.fixture.invalid", "openai.fixture.invalid"})
        claude = snap["claude.fixture.invalid"]["claude-api-key"]
        self.assertEqual(claude["models"], ["claude-opus-9", "claude-sonnet-9"])
        self.assertEqual(claude["props"], {"priority": 100, "weight": 2.5,
                                           "excluded-models": ["claude-old"]})
        self.assertEqual([entry["weight"] for entry in claude["entries"]], [2.5, 1])
        self.assertEqual([entry["key"] for entry in claude["entries"]],
                         ["fixture-claude-a", "fixture-claude-b"])
        self.assertEqual(snap["openai.fixture.invalid"]["openai-compatibility"]["models"],
                         ["gpt-compat-9"])
        self.assertEqual(snap["openai.fixture.invalid"]["openai-compatibility"]
                         ["entries"][0]["key"], "fixture-openai-a")
        # V8-only OAuth/upstream settings are not mistaken for legacy provider sections.
        self.assertEqual(set(snap["codex.fixture.invalid"]), {"codex-api-key"})

    def test_legacy_snapshot_still_works(self):
        snap = gui.load_config_hosts(self.write(LEGACY_FIXTURE))
        self.assertEqual(snap["legacy.fixture.invalid"]["codex-api-key"]["models"], ["gpt-legacy-9"])

    def test_output_name_matches_cli_auto_layout(self):
        v8 = gui.output_config_name(official=True, v8_export=False, input_v8=True)
        self.assertEqual(v8, "config.official.v8.yaml")
        self.assertEqual(gui.output_config_name(official=True, v8_export=True, input_v8=False),
                         "config.official.v8.yaml")
        self.assertEqual(gui.output_config_name(official=True, v8_export=False, input_v8=False),
                         "config.official.yaml")
        self.assertEqual(gui.output_config_name(official=False, v8_export=True, input_v8=True),
                         "config.new.yaml")
        self.assertEqual(gui.output_config_name(official=True, v8_export=False, input_v8=True,
                                                add_only=True),
                         "config.official.add-only.v8.yaml")

    def test_v8_input_auto_checks_checkbox_and_updates_output_hint(self):
        tab = SimpleNamespace(
            inplace_var=_Var(False),
            official_var=_Var(True),
            v8_export_var=_Var(False),
            out_hint_var=_Hint(),
        )
        tab._refresh_output_hint = lambda: gui.GenerateTab._refresh_output_hint(tab)
        with patch.object(gui, "config_is_v8", return_value=True):
            self.assertTrue(gui.GenerateTab._prepare_layout_choice(tab, "fixture.yaml"))
            self.assertTrue(tab.v8_export_var.get())
            self.assertEqual(tab.out_hint_var.get(),
                             "留空 = " + os.path.join("out", "config.official.v8.yaml"))
            tab.inplace_var.set(True)
            gui.GenerateTab._refresh_output_hint(tab)
            self.assertIn("V8 输出必须写到独立文件", tab.out_hint_var.get())


if __name__ == "__main__":
    unittest.main()
