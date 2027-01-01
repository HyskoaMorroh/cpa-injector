"""补全身份头时不得造出「旧 UA + 新版本号」的矛盾组合。

2026-11-05 实测缺陷：force 补全一律用当前基线值，于是
  UA codex-tui/0.146.0 ...        + version: 0.154.0                 （16 条）
  UA claude-cli/2.1.220 ...       + x-stainless-package-version: 0.112.1（8 条）
写进了 out/config.new.yaml。真实客户端的 UA 内嵌版本与 Version / 包版本同源，
不会这样发。本文件守住「补全结果与条目自身 UA 的构建版本一致」这一不变式。
"""
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_file_location('identity_build_core', ROOT / 'cpa_account_injector.py')
core = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = core
spec.loader.exec_module(core)

LEGACY_CODEX_UA = "codex-tui/0.146.0 (Mac OS 26.5.0; arm64) iTerm.app/3.6.10 (codex-tui; 0.146.0)"
LEGACY_CLAUDE_UA = "claude-cli/2.1.220 (external, cli)"
CURRENT_CODEX_UA = dict(core.CODEX_HEADERS)["user-agent"]


class IdentityBuildConsistencyTests(unittest.TestCase):
    def complete(self, section, headers):
        return core._force_official_identity(section, headers, {}, complete=True)

    def test_codex_legacy_build_gets_matching_version_header(self):
        out = self.complete(core.SECTION_CODEX, {"user-agent": LEGACY_CODEX_UA, "originator": "codex-tui"})
        self.assertEqual(out["version"], "0.146.0")
        self.assertEqual(out["accept"], "text/event-stream")

    def test_codex_legacy_build_invariant_holds(self):
        out = self.complete(core.SECTION_CODEX, {"user-agent": LEGACY_CODEX_UA})
        self.assertIn(f"codex-tui/{out['version']}", out["user-agent"])

    def test_codex_current_build_keeps_current_version(self):
        out = self.complete(core.SECTION_CODEX, {"user-agent": CURRENT_CODEX_UA})
        self.assertEqual(out["version"], "0.154.0")
        self.assertIn(f"codex-tui/{out['version']}", out["user-agent"])

    def test_unknown_build_keeps_the_recorded_baseline_fill_behaviour(self):
        """表中没有记录的构建，仍按本段基线补全 —— 既有口径，本用例把它记录下来。

        这是已知残留：条目被钉在 _LEGACY_IDENTITY_VALUES 里没有的构建上时，
        补出的版本号会与 UA 内嵌版本不一致。遇到新构建，把该构建自洽的
        既有头取值加进 _LEGACY_IDENTITY_VALUES 即可消除。
        """
        headers = {"user-agent": "codex-tui/0.150.0 (Mac OS 26.5.0; arm64) iTerm.app/3.6.10"}
        out = self.complete(core.SECTION_CODEX, headers)
        self.assertEqual(out["version"], "0.154.0")
        self.assertEqual(out["originator"], "codex-tui")

    def test_sections_without_a_legacy_table_keep_baseline_fill(self):
        out = self.complete(core.SECTION_GEMINI, {"user-agent": "GeminiCLI/0.3.0 (linux; x64)"})
        self.assertEqual(out["x-goog-api-client"], "gl-node/22.14.0 gccl/0.4.0")

    def test_claude_legacy_build_gets_matching_package_version(self):
        out = self.complete(core.SECTION_CLAUDE, {"user-agent": LEGACY_CLAUDE_UA})
        self.assertEqual(out["x-stainless-package-version"], "0.94.0")
        self.assertNotIn("0.112.1", out["anthropic-beta"])
        self.assertEqual(out["anthropic-version"], "2023-06-01")

    def test_entry_without_user_agent_is_still_filled_from_baseline(self):
        out = self.complete(core.SECTION_CODEX, {})
        self.assertEqual(out["user-agent"], CURRENT_CODEX_UA)
        self.assertEqual(out["version"], "0.154.0")

    def test_declared_headers_stay_authoritative(self):
        original = {"user-agent": LEGACY_CODEX_UA, "X-Custom": "keep"}
        out = core._force_official_identity(core.SECTION_CODEX, dict(original), {"headers": {}}, complete=True)
        self.assertEqual(out, original)

    def test_client_build_of_reads_each_section(self):
        self.assertEqual(core.client_build_of(core.SECTION_CODEX, {"user-agent": LEGACY_CODEX_UA}), "0.146.0")
        self.assertEqual(core.client_build_of(core.SECTION_CLAUDE, {"user-agent": LEGACY_CLAUDE_UA}), "2.1.220")
        self.assertIsNone(core.client_build_of(core.SECTION_CODEX, {"user-agent": "codex_vscode/0.150.0"}))
        self.assertIsNone(core.client_build_of(core.SECTION_CODEX, {}))


if __name__ == '__main__':
    unittest.main()
