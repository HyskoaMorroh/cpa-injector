"""Native defaults preserve header absence; source metadata is not user policy."""
import hashlib
import unittest
from unittest.mock import patch

import test_native_four_provider_generation as four

core = four.core
common = four.common
MARKER = "# cpa-injector-native-default v1 "


class NativeHeaderNeutralDefaultsTests(unittest.TestCase):
    setUp = four.NativeFourProviderGenerationTests.setUp
    run_main = four.NativeFourProviderGenerationTests.run_main
    account = four.NativeFourProviderGenerationTests.account
    source = four.NativeFourProviderGenerationTests.source
    output_entries = four.NativeFourProviderGenerationTests.output_entries

    def test_all_new_native_types_inherit_official_baseline_headers(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                entry = self.output_entries(section)[0]
                self.assertTrue(entry[flag])
                # 新凭证没有可继承的既有值，落回本段官方客户端基线；
                # 否则上游只认特定客户端时会 401（agentrouter 实测）。
                self.assertEqual(entry["headers"], dict(core.SECTION_HEADERS[section]))
                self.assertEqual(entry["native-header-defaults"], {})
                self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))
                # 缺省头映射仍不被写入：基线只走显式 headers，不塞进缺省映射。
                for name in ("originator", "version", "x-stainless-lang", "accept", "accept-encoding"):
                    self.assertNotIn(name, entry["native-header-defaults"])

    def test_unmarked_matching_static_headers_and_map_values_are_operator_policy(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                headers = dict(core.SECTION_HEADERS[section])
                defaults = {"User-Agent": headers["user-agent"], "X-Manual": "kept"}
                self.source(kind, section, **{flag: True, "headers": headers, "native-header-defaults": defaults})
                with patch.dict(core.SECTION_HEADERS, {section: (("user-agent", "new-public-client"),)}):
                    self.assertEqual(self.run_main(), 0)
                entry = self.output_entries(section)[0]
                self.assertEqual(entry["headers"], headers)
                self.assertEqual(entry["native-header-defaults"], defaults)
                self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))

    def test_matching_owned_legacy_map_entries_are_removed_without_adding_new_defaults(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                legacy = {"user-agent": "legacy-generated-client", "originator": "legacy-generated-origin",
                          "X-Manual": "keep"}
                self.source(kind, section, **{flag: True, "headers": {}, "native-header-defaults": legacy})
                text = self.config.read_text(encoding="utf-8")
                for name in ("user-agent", "originator"):
                    value = legacy[name]
                    marker = "      " + MARKER + name + " sha256=" + hashlib.sha256(value.encode()).hexdigest()
                    text = text.replace("      " + name + ":", marker + "\n      " + name + ":")
                text = text.replace("    native-header-defaults:",
                    "    # operator note on legacy migration\n    native-header-defaults:")
                self.config.write_text(text, encoding="utf-8")
                self.assertEqual(self.run_main(), 0)
                entry = self.output_entries(section)[0]
                self.assertEqual(entry["native-header-defaults"], {"X-Manual": "keep"})
                # 2026-11-05 起 force 默认补全身份头：条目里缺的名字按本段官方
                # 基线补齐（此前只在站点显式声明 identity-mode 时才补）。
                # 空表因此不再是终态 —— 这正是不再被 WAF/401 拦下的前提。
                self.assertEqual(entry["headers"], dict(core.SECTION_HEADERS[section]))
                self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))
                self.assertIn("# operator note on legacy migration", self.output.read_text(encoding="utf-8"))
                before = self.output.read_bytes()
                self.config.write_bytes(before)
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output.read_bytes(), before)

    def test_empty_explicit_static_headers_do_not_erase_unmarked_manual_defaults(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.source(kind, section, **{flag: True, "headers": {"X-Old": "old"},
                    "native-header-defaults": {"X-Manual": "keep"}})
                self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
                    section: {"mode": "append", "props": {"headers": {}}}}}]}), encoding="utf-8")
                self.assertEqual(self.run_main(sites=True), 0)
                entry = self.output_entries(section)[0]
                self.assertEqual(entry["headers"], {})
                self.assertEqual(entry["native-header-defaults"], {"X-Manual": "keep"})

    def test_native_schema_without_default_map_still_has_baseline_static_headers(self):
        for kind, section, flag, root in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                description = common.json.loads(self.descriptor.read_text(encoding="utf-8"))
                description["server_schema"]["config_structs"][root].pop("native-header-defaults")
                description["server_schema"]["section_fields"][section].remove("native-header-defaults")
                description["server_schema"]["section_field_types"][section].pop("native-header-defaults")
                self.descriptor.write_text(common.json.dumps(description), encoding="utf-8")
                self.assertEqual(self.run_main(), 0)
                entry = self.output_entries(section)[0]
                self.assertTrue(entry[flag])
                self.assertEqual(entry["headers"], dict(core.SECTION_HEADERS[section]))
                self.assertNotIn("native-header-defaults", entry)


if __name__ == "__main__":
    unittest.main()
