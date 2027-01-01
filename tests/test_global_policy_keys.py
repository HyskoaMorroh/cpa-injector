"""全局配置键以线上 CLIProxyAPI 源码为准：上游改名或移除的键不再被写入。

全部为合成数据；不访问网络。
"""
from pathlib import Path
import json
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import contracts
import cpa_account_injector as core

CONFIG_TYPES = """package config

type ClaudeKey struct {
\tAPIKey string `yaml:"api-key" json:"api-key"`
}
type CodexKey struct {
\tAPIKey string `yaml:"api-key" json:"api-key"`
}
type GeminiKey struct {
\tAPIKey string `yaml:"api-key" json:"api-key"`
}
type OpenAICompatibility struct {
\tName string `yaml:"name" json:"name"`
}
type RoutingConfig struct {
\tStrategy string `yaml:"strategy,omitempty" json:"strategy,omitempty"`
\tSessionAffinity bool `yaml:"session-affinity,omitempty" json:"session-affinity,omitempty"`
\tSessionAffinityTTL string `yaml:"session-affinity-ttl,omitempty"`
\tSessionAffinityRebindOn string `yaml:"session-affinity-rebind-on,omitempty"`
\tSessionAffinitySubagents bool `yaml:"session-affinity-subagents,omitempty"`
}
type CodexConfig struct {
\tModelLevelCooling bool `yaml:"model-level-cooling,omitempty"`
}
"""
CONFIG_ROOT = """package config

type Config struct {
\tSDKConfig `yaml:",inline"`
\tDebug bool `yaml:"debug" json:"debug"`
\tSaveCooldownStatus bool `yaml:"save-cooldown-status" json:"save-cooldown-status"`
\tTransientErrorCooldownSeconds int `yaml:"transient-error-cooldown-seconds"`
\tRouting RoutingConfig `yaml:"routing,omitempty"`
\tCodex CodexConfig `yaml:"codex,omitempty"`
\tClaude CodexConfig `yaml:"claude,omitempty"`
\tServerID string `yaml:"-" json:"-"`
}
"""
SDK_CONFIG = """package config

type SDKConfig struct {
\tStreaming StreamingConfig `yaml:"streaming" json:"streaming"`
}
type StreamingConfig struct {
\tKeepAliveSeconds int `yaml:"keepalive-seconds,omitempty"`
\tSendKeepAliveBeforeFT bool `yaml:"send-keepalive-before-ft,omitempty"`
}
"""
FILES = {"config_types": CONFIG_TYPES, "config_root": CONFIG_ROOT, "sdk_config": SDK_CONFIG}
SOURCE = ["port: 8317", "codex-api-key:", '  - api-key: "synthetic-key"',
          '    base-url: "https://fixture.invalid/v1"']


def tags(**replace):
    files = dict(FILES)
    files.update(replace)
    return frozenset(contracts.parse_contracts(files)["global_yaml_tags"])


class GlobalKeyContractTests(unittest.TestCase):
    def test_parser_collects_every_yaml_tag_from_the_three_definition_files(self):
        found = tags()
        for name in ("debug", "save-cooldown-status", "transient-error-cooldown-seconds", "routing", "codex",
                     "claude", "streaming", "keepalive-seconds", "send-keepalive-before-ft", "session-affinity",
                     "session-affinity-ttl", "session-affinity-rebind-on", "session-affinity-subagents",
                     "model-level-cooling", "strategy"):
            self.assertIn(name, found)
        # yaml:"-" 与 yaml:",inline" 不是键名。
        self.assertNotIn("-", found)
        self.assertNotIn("", found)

    def test_an_incomplete_source_set_yields_no_list_instead_of_a_partial_one(self):
        for missing in contracts.GLOBAL_KEY_SOURCES:
            with self.subTest(missing=missing):
                files = {alias: text for alias, text in FILES.items() if alias != missing}
                self.assertNotIn("global_yaml_tags", contracts.parse_contracts(files))

    def test_apply_contracts_sets_and_clears_the_list(self):
        with patch.object(core, "GLOBAL_YAML_TAGS", None):
            core.apply_contracts({"global_yaml_tags": sorted(tags())})
            self.assertEqual(core.GLOBAL_YAML_TAGS, tags())
            # 下一次契约里没有清单：回到「不核对」，不沿用旧清单。
            core.apply_contracts({})
            self.assertIsNone(core.GLOBAL_YAML_TAGS)

    def test_the_two_new_source_files_are_requested_like_the_other_go_sources(self):
        for alias in ("config_root", "sdk_config"):
            self.assertIn(alias, contracts.CPA_FILES)
            self.assertTrue(contracts.CPA_FILES[alias].startswith("internal/config/"))
            self.assertIsNone(contracts._parameter_source_error(alias, FILES[alias]))
            self.assertIsNotNone(contracts._parameter_source_error(alias, "<html><body>404</body></html>"))

    def test_an_older_cache_without_the_new_files_still_works_offline(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder) / "contracts-cache.json"
            old = {alias: "package fixture\nconst synthetic = 1\n" for alias in contracts.CPA_FILES
                   if alias not in ("config_root", "sdk_config")}
            old.update({alias: "export const synthetic = 1\n" for alias in contracts.CPAMP_FILES})
            cache.write_text(json.dumps({"fetched_at": time.time() - 60, "source": "synthetic", "ref": "main",
                                         "files": old}), encoding="utf-8")
            files, note = contracts.fetch_sources(str(cache), offline=True)
        self.assertNotIn("config_root", files)
        self.assertIn("缺 2 个源文件", note)
        # 缺了定义文件就没有清单，生成器按原行为写。
        self.assertNotIn("global_yaml_tags", contracts.parse_contracts(files))


class RuntimePolicyFollowsUpstreamTests(unittest.TestCase):
    def policy(self, known, **kwargs):
        with patch.object(core, "GLOBAL_YAML_TAGS", known):
            return core.apply_runtime_policy(list(SOURCE), **kwargs)

    def test_with_the_full_online_list_the_output_is_identical_to_the_unchecked_one(self):
        self.assertEqual(self.policy(tags()), self.policy(None))
        self.assertEqual(self.policy(tags())[3], [])

    def test_a_key_removed_upstream_is_not_written_and_is_reported_once(self):
        without = tags(sdk_config=SDK_CONFIG.replace(
            '\tSendKeepAliveBeforeFT bool `yaml:"send-keepalive-before-ft,omitempty"`\n', ""))
        self.assertNotIn("send-keepalive-before-ft", without)
        out, changes, _replaced, notes = self.policy(without)
        document = yaml.safe_load("\n".join(out))
        self.assertNotIn("send-keepalive-before-ft", document["streaming"])
        self.assertIn("keepalive-seconds", document["streaming"])
        # 其余全局键照常写。
        self.assertIs(document["routing"]["session-affinity"], True)
        self.assertIs(document["save-cooldown-status"], True)
        self.assertFalse(any("send-keepalive-before-ft" in text for text in changes))
        hits = [text for text in notes if "send-keepalive-before-ft" in text]
        self.assertEqual(len(hits), 1)
        self.assertIn("线上 CLIProxyAPI 源码里已经没有配置键", hits[0])

    def test_a_removed_top_level_key_keeps_the_existing_line_untouched(self):
        without = tags(config_root=CONFIG_ROOT.replace(
            '\tSaveCooldownStatus bool `yaml:"save-cooldown-status" json:"save-cooldown-status"`\n', ""))
        source = SOURCE[:1] + ["save-cooldown-status: false # 运维备注"] + SOURCE[1:]
        with patch.object(core, "GLOBAL_YAML_TAGS", without):
            out, _changes, replaced, notes = core.apply_runtime_policy(list(source))
        self.assertIn("save-cooldown-status: false # 运维备注", out)
        self.assertNotIn("save-cooldown-status: false # 运维备注", replaced)
        self.assertTrue(any("save-cooldown-status" in text for text in notes))

    def test_a_renamed_parent_block_stops_the_whole_block(self):
        without = tags(config_root=CONFIG_ROOT.replace('`yaml:"routing,omitempty"`', '`yaml:"scheduler,omitempty"`'))
        out, _changes, _replaced, notes = self.policy(without)
        self.assertNotIn("routing", yaml.safe_load("\n".join(out)))
        self.assertTrue(any("routing" in text for text in notes))

    def test_a_key_that_returns_upstream_is_no_longer_commented_out(self):
        source = ["port: 8317", "codex:", "  identity-confuse: true", "  model-level-cooling: true"]
        with patch.object(core, "GLOBAL_YAML_TAGS", None):
            dropped, changes, replaced = core.drop_official_removed_keys(list(source))
        self.assertEqual(replaced, ["  identity-confuse: true"])
        self.assertTrue(changes)
        with patch.object(core, "GLOBAL_YAML_TAGS", tags() | {"identity-confuse"}):
            kept, changes, replaced = core.drop_official_removed_keys(list(source))
            self.assertEqual(core._official_removed_keys_present(yaml.safe_load("\n".join(source))), [])
        self.assertEqual(kept, source)
        self.assertEqual((changes, replaced), ([], []))
        with patch.object(core, "GLOBAL_YAML_TAGS", tags()):
            still, _changes, replaced = core.drop_official_removed_keys(list(source))
        self.assertEqual(replaced, ["  identity-confuse: true"])
        self.assertNotEqual(still, source)


if __name__ == "__main__":
    unittest.main()
