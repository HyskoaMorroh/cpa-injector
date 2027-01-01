"""2.9.2: official-image target, runtime policy and prefix-free model names.

All credentials, hosts and runtime bytes are synthetic. Nothing is executed and
no network access is allowed (inherited from NativeGenerationDefaultsTests).
"""
from fixture_generation import generate_fixture
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cpa_account_injector as core
# Bind the module, not the TestCase class: a class imported into this module
# would be collected and run a second time by unittest discovery.
import test_native_generation_defaults as native_defaults

MODELS = native_defaults.MODELS


LEGACY = """\
port: 8317
debug: true # 排错时才打开
save-cooldown-status: false
routing:
  strategy: "weighted-round-robin"
# 列 0 注释夹在块里（真实配置就是这种写法）
  session-affinity: false # 默认：false
  session-affinity-ttl: "12h"
streaming:
  keepalive-seconds: 30
  bootstrap-retries: 1
# 上游段说明
codex-api-key:
  - api-key: "synthetic-key"
    base-url: "https://fixture.invalid/v1"
""".splitlines()


def policy(lines, **kwargs):
    return core.apply_runtime_policy(list(lines), **kwargs)


class RuntimePolicyTextTests(unittest.TestCase):
    def test_enforces_values_and_keeps_comments_and_custom_values(self):
        out, changes, replaced, notes = policy(LEGACY)
        doc = yaml.safe_load("\n".join(out))
        self.assertIs(doc["debug"], False)
        self.assertIs(doc["save-cooldown-status"], True)
        self.assertEqual(doc["transient-error-cooldown-seconds"], 300)
        # 会话粘性默认开启（Codex 加密推理必须同一账号解密）；rebind-on 写 any、子代理继承父绑定；
        # 已有的自定义 TTL 保留不动。
        self.assertEqual(doc["routing"], {"strategy": "weighted-round-robin", "session-affinity": True,
                                          "session-affinity-ttl": "12h", "session-affinity-rebind-on": "any",
                                          "session-affinity-subagents": True})
        self.assertEqual(doc["streaming"], {"keepalive-seconds": 30, "bootstrap-retries": 1,
                                            "send-keepalive-before-ft": True})
        self.assertIn("debug: false # 排错时才打开", out)
        self.assertIn("  session-affinity: true # 默认：false", out)
        self.assertIn("# 列 0 注释夹在块里（真实配置就是这种写法）", out)
        self.assertEqual(sorted(replaced), sorted(["debug: true # 排错时才打开", "save-cooldown-status: false",
                                                   "  session-affinity: false # 默认：false"]))
        self.assertEqual(notes, [])
        self.assertEqual(len(changes), 9)
        self.assertIs(doc["codex"]["model-level-cooling"], True)
        self.assertIs(doc["claude"]["model-level-cooling"], True)
        # The new child lands inside its block, before the upstream comment.
        self.assertLess(out.index("  send-keepalive-before-ft: true"), out.index("# 上游段说明"))
        self.assertLess(out.index('  session-affinity-rebind-on: "any"'), out.index("streaming:"))

    def test_session_affinity_opt_out_keeps_comment(self):
        out, changes, replaced, _ = policy(LEGACY, session_affinity=False)
        routing = yaml.safe_load("\n".join(out))["routing"]
        self.assertIs(routing["session-affinity"], False)
        self.assertNotIn("session-affinity-rebind-on", routing)
        self.assertNotIn("session-affinity-subagents", routing)
        self.assertIn("  session-affinity: false # 默认：false", out)
        self.assertNotIn("  session-affinity: false # 默认：false", replaced)
        self.assertFalse(any("session-affinity" in text for text in changes))

    def test_explicit_true_with_opt_out_is_turned_off(self):
        lines = [line.replace("session-affinity: false", "session-affinity: true") for line in LEGACY]
        out, changes, replaced, _ = policy(lines, session_affinity=False)
        self.assertIs(yaml.safe_load("\n".join(out))["routing"]["session-affinity"], False)
        self.assertIn("  session-affinity: true # 默认：false", replaced)
        self.assertTrue(any("session-affinity" in text for text in changes))

    def test_quota_rebind_is_upgraded_to_any_and_comment_kept(self):
        lines = list(LEGACY)
        lines.insert(lines.index('  session-affinity-ttl: "12h"') + 1,
                     '  session-affinity-rebind-on: "quota" # 旧值')
        out, changes, replaced, _ = policy(lines)
        self.assertEqual(yaml.safe_load("\n".join(out))["routing"]["session-affinity-rebind-on"], "any")
        self.assertIn('  session-affinity-rebind-on: "any" # 旧值', out)
        self.assertIn('  session-affinity-rebind-on: "quota" # 旧值', replaced)
        self.assertIn('routing.session-affinity-rebind-on: "quota" -> "any"', changes)

    def test_is_idempotent(self):
        out, _, _, _ = policy(LEGACY)
        again, changes, replaced, notes = policy(out)
        self.assertEqual(again, out)
        self.assertEqual((changes, replaced, notes), ([], [], []))

    def test_cooldown_persistence_switch_only_touches_its_own_key(self):
        on, _, replaced_on, _ = policy(LEGACY)
        off, _, replaced_off, _ = policy(LEGACY, save_cooldown_status=False)
        self.assertIn("save-cooldown-status: true", on)
        self.assertIn("save-cooldown-status: false", off)
        self.assertIn("save-cooldown-status: false", replaced_on)
        self.assertNotIn("save-cooldown-status: false", replaced_off)
        self.assertEqual([a for a, b in zip(on, off) if a != b], ["save-cooldown-status: true"])
        noted = [line.replace("false", "true # 运维备注") if line.startswith("save-cooldown-status") else line
                 for line in LEGACY]
        out, _, replaced, _ = policy(noted, save_cooldown_status=False)
        self.assertIn("save-cooldown-status: false # 运维备注", out)
        self.assertIn("save-cooldown-status: true # 运维备注", replaced)

    def test_keep_debug_preserves_debug(self):
        out, _, replaced, _ = policy(LEGACY, keep_debug=True)
        self.assertIs(yaml.safe_load("\n".join(out))["debug"], True)
        self.assertNotIn("debug: true # 排错时才打开", replaced)

    def test_out_of_range_keepalive_is_reset(self):
        for value in ("0", "-1", "120", "600", '"abc"'):
            lines = ["port: 8317", "streaming:", f"  keepalive-seconds: {value}", "codex-api-key:"]
            out, _, replaced, _ = policy(lines)
            self.assertEqual(yaml.safe_load("\n".join(out))["streaming"]["keepalive-seconds"],
                             core.STREAMING_KEEPALIVE_SECONDS, value)
            self.assertIn(f"  keepalive-seconds: {value}", replaced)

    def test_missing_blocks_are_inserted_before_upstream_sections(self):
        lines = ["port: 8317", "debug: false", "", "# 上游段。", "codex-api-key:", "", "claude-api-key:"]
        out, changes, replaced, _ = policy(lines)
        doc = yaml.safe_load("\n".join(out))
        self.assertEqual(doc["streaming"], {"keepalive-seconds": 15, "send-keepalive-before-ft": True})
        self.assertEqual(doc["routing"], {"session-affinity": True, "session-affinity-rebind-on": "any",
                                          "session-affinity-subagents": True,
                                          "session-affinity-ttl": core.SESSION_AFFINITY_TTL_DEFAULT})
        self.assertIs(doc["save-cooldown-status"], True)
        self.assertEqual(replaced, [])
        self.assertTrue(all(text.startswith("新增") for text in changes))
        # The comment that introduces the upstream sections stays attached to them.
        self.assertEqual(out[out.index("codex-api-key:") - 1], "# 上游段。")
        self.assertLess(out.index("streaming:"), out.index("# 上游段。"))

    def test_v8_layout_is_reported_not_rewritten(self):
        lines = ["requests:", "  streaming:", "    keepalive-seconds: 15", "observability:", "  logs:",
                 "    debug: true", "routing:", "  cooldown:", "    save-cooldown-status: false"]
        out, _, replaced, notes = policy(lines)
        doc = yaml.safe_load("\n".join(out))
        self.assertNotIn("streaming", doc)
        self.assertNotIn("save-cooldown-status", doc)
        self.assertNotIn("debug", doc)
        self.assertEqual(len(notes), 3)
        self.assertEqual(replaced, [])

    def test_explicit_ttl_overrides_existing_value_and_keeps_comment(self):
        lines = [line.replace('session-affinity-ttl: "12h"', 'session-affinity-ttl: "12h" # 旧值')
                 for line in LEGACY]
        out, changes, replaced, _ = policy(lines, session_affinity_ttl="2h")
        self.assertEqual(yaml.safe_load("\n".join(out))["routing"]["session-affinity-ttl"], "2h")
        self.assertIn('  session-affinity-ttl: "2h" # 旧值', out)
        self.assertIn('  session-affinity-ttl: "12h" # 旧值', replaced)
        self.assertIn('routing.session-affinity-ttl: "12h" -> "2h"', changes)
        again, changes2, replaced2, _ = policy(out, session_affinity_ttl="2h")
        self.assertEqual((again, changes2, replaced2), (out, [], []))

    def test_explicit_ttl_is_inserted_once_when_missing(self):
        lines = ["port: 8317", "routing:", '  strategy: "weighted-round-robin"', "codex-api-key:"]
        out, changes, _, _ = policy(lines, session_affinity_ttl="45m")
        self.assertEqual(yaml.safe_load("\n".join(out))["routing"]["session-affinity-ttl"], "45m")
        self.assertEqual(sum("session-affinity-ttl" in text for text in changes), 1)

    def test_ttl_argument_validation(self):
        for good in ("30m", "1h", "1h30m", "90s"):
            self.assertEqual(core.affinity_ttl_arg(good), good)
        for bad in ("1 hour", "0h", "h", "-1h", "1d"):
            with self.assertRaises(Exception):
                core.affinity_ttl_arg(bad)

    def test_legacy_default_ttl_is_upgraded_and_comment_kept(self):
        # 2.9.2 及以前写入的旧默认 1h 升级为 24h（合并版第 44 章），行尾说明保留，再跑一遍不再改动。
        self.assertEqual(core.SESSION_AFFINITY_TTL_DEFAULT, "24h")
        lines = [line.replace('session-affinity-ttl: "12h"', 'session-affinity-ttl: "1h" # 旧默认')
                 for line in LEGACY]
        out, changes, replaced, _ = policy(lines)
        self.assertEqual(yaml.safe_load("\n".join(out))["routing"]["session-affinity-ttl"], "24h")
        self.assertIn('  session-affinity-ttl: "24h" # 旧默认', out)
        self.assertIn('  session-affinity-ttl: "1h" # 旧默认', replaced)
        self.assertIn('routing.session-affinity-ttl: "1h" -> "24h"', changes)
        again, changes2, replaced2, _ = policy(out)
        self.assertEqual((again, changes2, replaced2), (out, [], []))

    def test_custom_and_invalid_ttl_without_explicit_value(self):
        # 合法自定义值（含与 1h 等长但写法不同的 60m）保留；官方会静默回到 1h 的无效写法升级为 24h。
        for value, expected in (("12h", "12h"), ("60m", "60m"), ("2h30m", "2h30m"),
                                ("1d", "24h"), ("0s", "24h"), ("abc", "24h")):
            lines = ["port: 8317", "routing:", f'  session-affinity-ttl: "{value}"', "codex-api-key:"]
            out, changes, replaced, _ = policy(lines)
            self.assertEqual(yaml.safe_load("\n".join(out))["routing"]["session-affinity-ttl"], expected, value)
            ttl_changed = any("session-affinity-ttl" in text for text in changes)
            self.assertEqual(ttl_changed, expected != value, value)
            self.assertEqual(f'  session-affinity-ttl: "{value}"' in replaced, expected != value, value)

    def test_inline_block_refuses_to_guess(self):
        with self.assertRaises(core.InjectorError):
            policy(["streaming: {keepalive-seconds: 5}", "codex-api-key:"])

    def test_fresh_skeleton_matches_policy(self):
        lines = core.build_fresh_config("fixture-stamp")
        doc = yaml.safe_load("\n".join(lines))
        self.assertEqual(doc["routing"]["session-affinity-rebind-on"], "any")
        self.assertIs(doc["routing"]["session-affinity-subagents"], True)
        self.assertIs(doc["routing"]["session-affinity"], True)
        self.assertEqual(doc["routing"]["session-affinity-ttl"], core.SESSION_AFFINITY_TTL_DEFAULT)
        self.assertIs(doc["save-cooldown-status"], True)
        self.assertIs(doc["debug"], False)
        # official 目标在骨架上再跑一遍策略时，routing / streaming / save-cooldown-status 都不再改动。
        _, changes, _, notes = policy(lines)
        self.assertEqual(notes, [])
        self.assertFalse(any("routing." in text or "streaming." in text or "save-cooldown-status" in text
                             for text in changes), changes)


class StripPrefixTests(unittest.TestCase):
    def test_removes_entry_prefix_in_every_upstream_section_only(self):
        lines = [
            "prefix-note: keep",
            "codex:",
            "    prefix: not-an-entry",
            "codex-api-key:",
            "  - api-key: a",
            '    prefix: "ANT"',
            "    base-url: https://a.invalid/v1",
            "claude-api-key:",
            "  - api-key: b",
            "    prefix: ANT # note",
            "gemini-api-key:",
            "  - api-key: c",
            "    prefix: G",
            "openai-compatibility:",
            "  - name: o",
            "    prefix: O",
            "    api-key-entries:",
            "      - api-key: d",
        ]
        out, removed = core._strip_entry_prefixes(lines)
        self.assertEqual(removed, [(core.SECTION_CODEX, "ANT"), (core.SECTION_CLAUDE, "ANT"),
                                   (core.SECTION_GEMINI, "G"), (core.SECTION_OPENAI, "O")])
        self.assertIn("    prefix: not-an-entry", out)
        self.assertIn("prefix-note: keep", out)
        doc = yaml.safe_load("\n".join(out))
        for section in (core.SECTION_CODEX, core.SECTION_CLAUDE, core.SECTION_GEMINI, core.SECTION_OPENAI):
            self.assertNotIn("prefix", doc[section][0])

    def test_prefix_on_item_first_line_is_rejected(self):
        with self.assertRaises(core.InjectorError):
            core._strip_entry_prefixes(["codex-api-key:", "  - prefix: ANT", "    api-key: a"])

    def test_declared_prefix_is_ignored_with_warning(self):
        warned = []
        original = core.warn
        core.warn = warned.append
        try:
            props = core._parse_props({"prefix": "ANT", "priority": 5}, core.SECTION_CODEX, "sites.x")
        finally:
            core.warn = original
        self.assertEqual(props, {"priority": 5})
        self.assertTrue(any("prefix" in message for message in warned))


class OfficialTargetGenerationTests(unittest.TestCase):
    """Runs main() with the synthetic verified runtime present next to the program."""

    _base = native_defaults.NativeGenerationDefaultsTests  # class attribute: not collected again
    setUp = _base.setUp
    run_main = _base.run_main
    generated = _base.generated
    write_existing = _base.write_existing
    write_sites = _base.write_sites

    def run_official_default_path(self, *extra):
        args = ["--config", str(self.config), "--accounts", str(self.accounts), "--offline",
                "--no-vendor-sources", "--no-contracts", "--no-sites", "--target", "official", *extra]
        return generate_fixture(core, args)

    def test_official_target_ignores_runtime_and_applies_policy(self):
        self.assertEqual(self.run_official_default_path(), 0)
        target = self.base / "out" / "config.official.yaml"
        self.assertTrue(target.is_file())
        self.assertFalse((self.base / "out" / "config.new.yaml").exists())
        doc = yaml.safe_load(target.read_text(encoding="utf-8"))
        entries = doc[core.SECTION_CODEX]
        self.assertEqual(len(entries), 1)
        self.assertFalse(any(name.startswith("native-") for entry in entries for name in entry))
        self.assertEqual(list((self.base / "out").glob("CPA-native-*.exe")), [])
        self.assertEqual(list((self.base / "out").glob("start-CPA-*.cmd")), [])
        self.assertIs(doc["streaming"]["send-keepalive-before-ft"], True)
        self.assertEqual(doc["streaming"]["keepalive-seconds"], core.STREAMING_KEEPALIVE_SECONDS)
        self.assertIs(doc["routing"]["session-affinity"], True)
        self.assertEqual(doc["routing"]["session-affinity-rebind-on"], "any")
        self.assertIs(doc["routing"]["session-affinity-subagents"], True)
        self.assertIs(doc["save-cooldown-status"], True)

    def test_official_target_can_turn_cooldown_persistence_off(self):
        # 默认落盘；显式关闭时写 false，且不影响其余策略。
        self.assertEqual(self.run_official_default_path("--no-save-cooldown-status"), 0)
        doc = yaml.safe_load((self.base / "out" / "config.official.yaml").read_text(encoding="utf-8"))
        self.assertIs(doc["save-cooldown-status"], False)
        self.assertIs(doc["routing"]["session-affinity"], True)
        self.assertIs(doc["streaming"]["send-keepalive-before-ft"], True)

    def test_official_target_session_affinity_flag(self):
        self.assertEqual(self.run_official_default_path("--session-affinity"), 0)
        doc = yaml.safe_load((self.base / "out" / "config.official.yaml").read_text(encoding="utf-8"))
        self.assertIs(doc["routing"]["session-affinity"], True)

    def test_official_target_no_session_affinity_flag(self):
        self.assertEqual(self.run_official_default_path("--no-session-affinity"), 0)
        doc = yaml.safe_load((self.base / "out" / "config.official.yaml").read_text(encoding="utf-8"))
        self.assertIs(doc["routing"]["session-affinity"], False)
        self.assertNotIn("session-affinity-rebind-on", doc["routing"])

    def test_no_runtime_policy_leaves_globals_untouched(self):
        self.assertEqual(self.run_official_default_path("--no-runtime-policy"), 0)
        doc = yaml.safe_load((self.base / "out" / "config.official.yaml").read_text(encoding="utf-8"))
        self.assertNotIn("streaming", doc)
        self.assertNotIn("routing", doc)

    def test_native_target_keeps_previous_behavior(self):
        self.assertEqual(self.run_main(), 0)
        doc = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertTrue(all(entry.get("native-responses") is True for entry in doc[core.SECTION_CODEX]))
        self.assertNotIn("streaming", doc)
        self.assertNotIn("routing", doc)

    def test_official_target_rejects_fork_runtime_flags(self):
        with self.assertRaises(core.InjectorError):
            self.run_official_default_path("--runtime-contract", str(self.descriptor))
        self.assertFalse((self.base / "out").exists())

    def test_official_target_strips_fork_fields_from_source(self):
        # 源配置被 native 目标写过后带有 fork 专有字段。官方目标过去直接拒绝写出，
        # 配置从此转不回官方格式；现在改为清除这些字段后正常生成。
        self.write_existing(flag=True)
        self.assertEqual(self.run_official_default_path(), 0)
        target = self.base / "out" / "config.official.yaml"
        self.assertTrue(target.is_file())
        entries = yaml.safe_load(target.read_text(encoding="utf-8"))[core.SECTION_CODEX]
        self.assertTrue(entries)
        self.assertFalse(any(name.startswith("native-") for entry in entries for name in entry))
        self.assertTrue(all(entry.get("api-key") and entry.get("base-url") for entry in entries))

    def test_strip_fork_only_fields_removes_nested_blocks_only(self):
        lines = [
            "codex-api-key:",
            '  - api-key: "synthetic-key"',
            '    base-url: "https://fixture.invalid/v1"',
            "    native-websockets: true",
            "    native-websocket-route:",
            "      # marker comment inside the block",
            '      id: "synthetic-route"',
            "      grants:",
            '        - provider: "config-inline"',
            "    weight: 1",
            "    models:",
            '      - name: "gpt-9.1"',
            '        alias: ""',
        ]
        result, removed = core.strip_fork_only_fields(lines)
        self.assertEqual(removed, {"native-websockets": 1, "native-websocket-route": 1})
        self.assertEqual(result, lines[:3] + lines[9:])

    def test_prefix_is_removed_for_every_target(self):
        body = core.render_entry(core.SECTION_CODEX, "synthetic-old-key", "https://fixture.invalid/team/v1", 0,
                                 MODELS["codex"], "fixture-stamp", "fixture")
        body.insert(1, '    prefix: "ANT"')
        self.config.write_text("port: 8317\ncodex-api-key:\n" + "\n".join(body) + "\n", encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        native_entries = yaml.safe_load(self.output.read_text(encoding="utf-8"))[core.SECTION_CODEX]
        self.assertTrue(native_entries)
        self.assertFalse(any("prefix" in entry for entry in native_entries))
        self.assertEqual(self.run_official_default_path(), 0)
        official = yaml.safe_load((self.base / "out" / "config.official.yaml").read_text(encoding="utf-8"))
        self.assertFalse(any("prefix" in entry for entry in official[core.SECTION_CODEX]))

    def test_declared_prefix_does_not_reach_output(self):
        self.write_sites(props={"prefix": "ANT"})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertFalse(any("prefix" in entry for entry in self.generated()))


class DeclaredEmptySectionTests(unittest.TestCase):
    """「只提供这些模型」且清单为空 = 该站不提供这一类型（界面里把模型全删掉的状态）。"""

    _base = native_defaults.NativeGenerationDefaultsTests  # class attribute: not collected again
    setUp = _base.setUp
    run_main = _base.run_main
    write_existing = _base.write_existing

    def write_empty_declaration(self):
        self.sites.write_text(yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
            core.SECTION_CODEX: {"mode": "replace", "models": []}}}]}), encoding="utf-8")

    def test_type_without_models_is_skipped_and_other_sites_still_generate(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-new-key,codex\n"
                                 "https://second.invalid/tenant,synthetic-other-key,codex\n", encoding="utf-8")
        self.write_empty_declaration()
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertTrue(core.declares_no_models("fixture.invalid", core.SECTION_CODEX))
        entries = yaml.safe_load(self.output.read_text(encoding="utf-8"))[core.SECTION_CODEX] or []
        self.assertEqual([entry["api-key"] for entry in entries], ["synthetic-other-key"])
        self.assertTrue(all(entry.get("models") for entry in entries))

    def test_existing_entries_of_that_type_are_reported_not_emptied(self):
        self.write_existing()
        self.write_empty_declaration()
        with self.assertRaises(core.InjectorError) as caught:
            self.run_main(sites=True)
        message = str(caught.exception)
        self.assertIn("fixture.invalid", message)
        self.assertIn("config.yaml", message)
        self.assertFalse(self.output.exists())


class EquivalentKeySpellingTests(unittest.TestCase):
    """带引号的键名、冒号前有空格：与常见写法等价，不能被当成「没有这个键」再插一个同名键。"""

    def test_quoted_or_spaced_top_level_keys_are_updated_in_place(self):
        spellings = {
            "double quoted": ['"debug": true # 排错', '"save-cooldown-status": false', '"transient-error-cooldown-seconds": 30'],
            "single quoted": ["'debug': true # 排错", "'save-cooldown-status': false", "'transient-error-cooldown-seconds': 30"],
            "space before colon": ["debug : true # 排错", "save-cooldown-status : false", "transient-error-cooldown-seconds : 30"],
        }
        for label, keys in spellings.items():
            with self.subTest(spelling=label):
                source = ["port: 8317", *keys, "codex-api-key:", '  - api-key: "synthetic-key"',
                          '    base-url: "https://fixture.invalid/v1"']
                out, _changes, _replaced, _notes = policy(source)
                text = "\n".join(out)
                doc = yaml.safe_load(text)          # 重复键在这里会被后者覆盖，所以下面再逐行数一遍
                self.assertIs(doc["debug"], False)
                self.assertIs(doc["save-cooldown-status"], True)
                self.assertEqual(doc["transient-error-cooldown-seconds"], 300)
                for name in ("debug", "save-cooldown-status", "transient-error-cooldown-seconds"):
                    hits = [line for line in out if core._TOP_KEY_RE.match(line)
                            and core._TOP_KEY_RE.match(line).group(1) == name]
                    self.assertEqual(len(hits), 1, (name, hits))
                self.assertIn("# 排错", text)
                again, changes, _replaced, _notes = policy(out)
                self.assertEqual((again, changes), (out, []))

    def test_quoted_or_spaced_child_keys_are_updated_in_place(self):
        for label, child in (("double quoted", '  "session-affinity": false # 备注'),
                             ("single quoted", "  'session-affinity': false # 备注"),
                             ("space before colon", "  session-affinity : false # 备注")):
            with self.subTest(spelling=label):
                source = ["port: 8317", "routing:", '  strategy: "weighted-round-robin"', child,
                          "codex-api-key:", '  - api-key: "synthetic-key"', '    base-url: "https://fixture.invalid/v1"']
                out, _changes, _replaced, _notes = policy(source)
                routing = yaml.safe_load("\n".join(out))["routing"]
                self.assertIs(routing["session-affinity"], True)
                self.assertEqual(sum("session-affinity" in line and "rebind" not in line and "subagents" not in line
                                     and "ttl" not in line for line in out), 1, out)
                self.assertIn("# 备注", "\n".join(out))

    def test_plain_keys_still_match_and_values_with_colons_are_not_keys(self):
        self.assertEqual(core._TOP_KEY_RE.match("debug: true").group(1), "debug")
        self.assertEqual(core._TOP_KEY_RE.match("debug: true").group(2), " true")
        self.assertEqual(core._TOP_KEY_RE.match('"a.b-c": 1').group(1), "a.b-c")
        for line in ("  debug: true", "# debug: true", "- debug: true", "", '"unterminated: 1', "debug"):
            self.assertIsNone(core._TOP_KEY_RE.match(line), line)

    def test_nested_key_named_cooldown_is_not_mistaken_for_the_v8_layout(self):
        legacy = ["port: 8317", "routing:", '  strategy: "weighted-round-robin"', "  custom:", "    cooldown: 5",
                  "codex-api-key:", '  - api-key: "synthetic-key"', '    base-url: "https://fixture.invalid/v1"']
        out, _changes, _replaced, notes = policy(legacy)
        self.assertIs(yaml.safe_load("\n".join(out))["save-cooldown-status"], True)
        self.assertFalse(any("routing.cooldown" in note for note in notes), notes)
        v8 = ["port: 8317", "routing:", "  cooldown:", "    save-cooldown-status: false",
              "codex-api-key:", '  - api-key: "synthetic-key"', '    base-url: "https://fixture.invalid/v1"']
        out, _changes, _replaced, notes = policy(v8)
        self.assertNotIn("save-cooldown-status", yaml.safe_load("\n".join(out)))
        self.assertTrue(any("routing.cooldown" in note for note in notes), notes)


class ProbeKeysPerSiteArgumentTests(unittest.TestCase):
    def parse(self, *argv):
        return core.build_parser().parse_args(list(argv))

    def test_default_and_explicit_values(self):
        self.assertIsNone(self.parse().probe_keys_per_site)
        self.assertEqual(self.parse("--probe-keys-per-site", "1").probe_keys_per_site, 1)
        self.assertEqual(self.parse("--probe-keys-per-site", "5").probe_keys_per_site, 5)

    def test_zero_negative_and_non_numeric_values_are_rejected(self):
        # 回归：0 被当成「没给」而用了 2 把，-1 反而被抬成 1 把。
        import contextlib
        import io
        for bad in ("0", "-1", "two", "1.5"):
            with self.subTest(value=bad), contextlib.redirect_stderr(io.StringIO()) as stderr:
                with self.assertRaises(SystemExit) as caught:
                    self.parse("--probe-keys-per-site", bad)
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("不小于 1 的整数", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
