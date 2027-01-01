"""Claude native defaults require the exact declared runtime capability."""
import json

import test_native_generation_defaults as common


class NativeMessagesGenerationTests(common.NativeGenerationDefaultsTests):
    def read_output(self):
        return common.yaml.safe_load(self.output.read_text(encoding="utf-8"))

    def setUp(self):
        super().setUp()
        description = json.loads(self.descriptor.read_text(encoding="utf-8"))
        description["capabilities"]["native-messages"] = {"section": "claude-api-key", "type": "bool"}
        schema = description["server_schema"]
        schema["config_structs"]["ClaudeKey"]["native-header-defaults"] = "map[string]string"
        schema["section_fields"]["claude-api-key"].append("native-header-defaults")
        schema["section_field_types"]["claude-api-key"]["native-header-defaults"] = "map[string]string"
        self.descriptor.write_text(json.dumps(description), encoding="utf-8")

    def test_new_claude_entry_uses_verified_messages_capability_and_delivers_runtime(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-claude-key,claude\n", encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        document = self.read_output()
        self.assertIs(document["claude-api-key"][0]["native-messages"], True)
        self.assertEqual(len(list(self.output.parent.glob("CPA-native-*.exe"))), 1)
        self.assertEqual(len(list(self.output.parent.glob("start-CPA-*.cmd"))), 1)

    def test_explicit_false_and_preview_are_preserved(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-claude-key,claude\n", encoding="utf-8")
        self.config.write_text("claude-api-key:\n  - api-key: synthetic-claude-key\n"
                               "    base-url: https://fixture.invalid/team\n"
                               "    native-messages: false\n    models: [{name: claude-opus-9-1}]\n", encoding="utf-8")
        self.assertEqual(self.run_main("--dry-run"), 0)
        self.assertFalse(self.output.parent.exists())
        self.assertEqual(self.run_main(), 0)
        self.assertIs(self.read_output()["claude-api-key"][0]["native-messages"], False)

    def test_old_responses_only_capability_does_not_enable_messages(self):
        description = json.loads(self.descriptor.read_text(encoding="utf-8"))
        del description["capabilities"]["native-messages"]
        self.descriptor.write_text(json.dumps(description), encoding="utf-8")
        self.accounts.write_text("https://fixture.invalid/team,synthetic-claude-key,claude\n", encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        self.assertNotIn("native-messages", self.read_output()["claude-api-key"][0])

    def test_site_and_per_key_declarations_override_messages_defaults(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-claude-key,claude\n"
                                 "https://fixture.invalid/team,synthetic-claude-key-2,claude\n", encoding="utf-8")
        section = {"mode": "append", "props": {"native-messages": False},
                   "key-props": {"synthetic-claude-key": {"native-messages": True}}}
        self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
            "claude-api-key": section}}]}), encoding="utf-8")
        self.assertEqual(self.run_main(sites=True), 0)
        flags = {entry["api-key"]: entry["native-messages"] for entry in self.generated("claude-api-key")}
        self.assertEqual(flags, {"synthetic-claude-key": True, "synthetic-claude-key-2": False})

    def test_messages_default_does_not_leak_after_main(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-claude-key,claude\n", encoding="utf-8")
        self.assertEqual(self.run_main("--dry-run"), 0)
        self.assertFalse(common.core._NATIVE_MESSAGES_DEFAULT)
        values = common.core._generation_props(common.core.SECTION_CLAUDE)
        self.assertNotIn("native-messages", values)

    def test_generated_identity_headers_inherit_official_baseline(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-claude-key,claude\n", encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        entry = self.generated("claude-api-key")[0]
        # 新凭证没有既有值可继承，落回本段官方客户端基线（上游按客户端头准入）。
        self.assertEqual(entry["headers"], dict(common.core.SECTION_HEADERS["claude-api-key"]))
        self.assertEqual(entry["native-header-defaults"], {})
        self.assertNotIn("accept", entry["native-header-defaults"])
        self.assertNotIn("accept-encoding", entry["native-header-defaults"])

    def test_unmarked_baseline_identity_and_custom_value_survive(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-claude-key,claude\n", encoding="utf-8")
        known_baseline = dict(common.core.CLAUDE_HEADERS)["user-agent"]
        self.config.write_text("claude-api-key:\n  - api-key: synthetic-claude-key\n"
                               "    base-url: https://fixture.invalid/team\n    native-messages: true\n"
                               "    headers:\n      # retain this header note\n"
                               "      user-agent: " + common.core.yaml_dq(known_baseline) + "\n"
                               "      X-Custom: retain-custom\n"
                               "    models: [{name: claude-opus-9-1}]\n", encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        entry = self.generated("claude-api-key")[0]
        # 2026-11-05 起 force 默认补全身份头：显式给出的 user-agent 与自定义头原样
        # 保留，条目里缺的其余官方身份头（anthropic-beta / x-app / 画像头等）按本段
        # 基线补齐 —— 只认特定客户端的站缺这些头会 401（agentrouter 实测）。
        expected = dict(common.core.SECTION_HEADERS[common.core.SECTION_CLAUDE])
        expected["X-Custom"] = "retain-custom"
        self.assertEqual(entry["headers"], expected)
        self.assertEqual(entry["native-header-defaults"], {})
        self.assertIn("# retain this header note", self.output.read_text(encoding="utf-8"))

    def test_explicit_headers_still_override_and_explicit_empty_defaults_stays_empty(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-claude-key,claude\n", encoding="utf-8")
        section = {"mode": "append", "props": {"native-messages": True,
                   "headers": {"User-Agent": "synthetic-explicit-client"}, "native-header-defaults": {}}}
        self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
            "claude-api-key": section}}]}), encoding="utf-8")
        self.assertEqual(self.run_main(sites=True), 0)
        entry = self.generated("claude-api-key")[0]
        self.assertEqual(entry["headers"], {"User-Agent": "synthetic-explicit-client"})
        self.assertEqual(entry["native-header-defaults"], {})
