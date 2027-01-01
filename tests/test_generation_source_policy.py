"""入口处的「源配置策略」必须幂等：对自己的产物再跑一遍不能再长出新行。

全部为合成数据，不含任何真实站点或密钥。
"""
from pathlib import Path
import sys
import unittest
import unittest.mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core


def policy(text):
    return "\n".join(core.apply_generation_source_policy(text.split("\n")))


PAIRED = """codex-api-key:
  - api-key: "synthetic-key-a"
    base-url: "https://fixture.invalid/v1"
    models:
      - name: "gpt-9.1-sol"
        alias: ""
      - name: "gpt-9.1-sol"
        alias: "gpt-9.1-sol-fix"
        force-mapping: true
      - name: "gpt-9.0-sol"
        alias: ""
      - name: "gpt-9.0-sol"
        alias: "gpt-9.0-sol-fix"
        force-mapping: true
    weight: 1"""


class GenerationSourcePolicyTests(unittest.TestCase):
    def test_existing_plain_and_alias_pair_is_left_alone(self):
        # 回归：空别名 `alias: ""` 曾被当成「有别名」，每次运行都再插一条裸名。
        self.assertEqual(policy(PAIRED), PAIRED)
        self.assertEqual(policy(policy(PAIRED)), PAIRED)

    def test_alias_only_gets_one_plain_registration_and_stays_stable(self):
        source = PAIRED.replace('      - name: "gpt-9.1-sol"\n        alias: ""\n', "", 1)
        self.assertNotEqual(source, PAIRED)
        once = policy(source)
        self.assertEqual(once, PAIRED)
        self.assertEqual(policy(once), once)

    def test_duplicated_plain_registrations_collapse_to_one(self):
        doubled = PAIRED.replace('      - name: "gpt-9.1-sol"\n        alias: ""\n',
                                 '      - name: "gpt-9.1-sol"\n        alias: ""\n' * 3, 1)
        self.assertEqual(doubled.count('- name: "gpt-9.1-sol"'), 4)
        self.assertEqual(policy(doubled), PAIRED)

    def test_plain_entry_with_other_fields_is_never_truncated(self):
        source = PAIRED.replace(
            '      - name: "gpt-9.0-sol"\n        alias: ""\n',
            '      - name: "gpt-9.0-sol"\n        alias: ""\n'
            '      - name: "gpt-9.0-sol"\n        alias: ""\n        display-name: "kept"\n', 1)
        result = policy(source)
        self.assertIn('        alias: ""\n        display-name: "kept"\n', result)
        self.assertEqual(policy(result), result)

    def test_plain_names_never_leak_into_the_next_credential(self):
        for header in ("    models:", "    models: # operator note"):
            with self.subTest(header=header):
                second = ('  - api-key: "synthetic-key-b"\n'
                          '    base-url: "https://fixture.invalid/v1"\n'
                          + header + "\n"
                          '      - name: "gpt-9.1-sol"\n        alias: ""\n'
                          '      - name: "gpt-9.0-sol"\n        alias: "gpt-9.0-sol-fix"\n'
                          '        force-mapping: true')
                result = policy(PAIRED + "\n" + second)
                tail = result.split('  - api-key: "synthetic-key-b"\n', 1)[1]
                # 第二把 Key 自己的裸名保留；缺的那条裸名照常补上。
                self.assertEqual(tail.count('- name: "gpt-9.1-sol"'), 1)
                self.assertEqual(tail.count('- name: "gpt-9.0-sol"'), 2)
                self.assertEqual(policy(result), result)

    def test_alias_equal_to_name_and_unforced_alias_add_nothing(self):
        source = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n    models:\n'
                  '      - name: "gpt-9.1-sol"\n        alias: "gpt-9.1-sol"\n        force-mapping: true\n'
                  '      - name: "gpt-9.0-sol"\n        alias: "other"\n')
        self.assertEqual(policy(source), source)

    def test_only_the_wildcard_exclusion_block_is_dropped(self):
        source = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n'
                  "    excluded-models:\n      - '*'\n"
                  '  - api-key: "synthetic-key-b"\n'
                  "    excluded-models:\n      - 'gpt-9.0-sol'\n")
        result = policy(source)
        self.assertNotIn("- '*'", result)
        self.assertEqual(result.count("excluded-models:"), 1)
        self.assertIn("- 'gpt-9.0-sol'", result)

    def test_every_spelling_of_the_disable_switch_is_recognised(self):
        # 管理面板的「停用」写出来就是 excluded-models 里的 *；三种写法都要认。
        for spelling in ("    excluded-models:\n      - '*'\n",
                         '    excluded-models:\n      - "*"\n',
                         "    excluded-models:\n    - '*'\n",
                         "    excluded-models: ['*']\n",
                         '    excluded-models: [ "*" ]\n'):
            with self.subTest(spelling=spelling):
                source = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n' + spelling
                          + '    weight: 1\n  - api-key: "synthetic-key-b"\n')
                stats = {}
                result = "\n".join(core.apply_generation_source_policy(source.split("\n"), stats=stats))
                self.assertNotIn("excluded-models", result)
                self.assertIn('    weight: 1\n  - api-key: "synthetic-key-b"', result)
                self.assertEqual((stats["disabled"], stats["reopened"], stats["declared"]), (1, 1, 0))

    def test_other_exclusions_survive_when_the_wildcard_is_removed(self):
        block = ("codex-api-key:\n  - api-key: \"synthetic-key-a\"\n    excluded-models:\n"
                 "      - 'gpt-9.0-sol'\n      # 这条备注要留下\n      - '*'\n      - \"gpt-8.0-old\"\n    weight: 1\n")
        result = policy(block)
        self.assertNotIn("'*'", result)
        self.assertIn("    excluded-models:\n      - 'gpt-9.0-sol'\n      # 这条备注要留下\n      - \"gpt-8.0-old\"\n    weight: 1", result)
        flow = 'codex-api-key:\n  - api-key: "synthetic-key-a"\n    excluded-models: ["gpt-9.0-sol", "*"]\n'
        self.assertIn('    excluded-models: ["gpt-9.0-sol"]\n', policy(flow))

    def test_keep_disabled_leaves_the_switch_exactly_as_written(self):
        source = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n'
                  "    excluded-models:\n      - '*'\n"
                  '  - api-key: "synthetic-key-b"\n    excluded-models: ["*"]\n'
                  '  - api-key: "synthetic-key-c"\n')
        stats = {}
        kept = core.apply_generation_source_policy(source.split("\n"), keep_disabled=True, stats=stats)
        self.assertEqual("\n".join(kept), source)
        self.assertEqual((stats["disabled"], stats["reopened"], stats["declared"]), (2, 0, 0))

    def test_probe_authorization_reopens_only_the_exact_disabled_credential_scope(self):
        import yaml
        source = ('codex-api-key:\n'
                  '  - api-key: "synthetic-key-a"\n    base-url: "https://fixture.invalid/v1"\n'
                  '    excluded-models: ["*"]\n    weight: 0\n'
                  '  - api-key: "synthetic-key-b"\n    base-url: "https://fixture.invalid/v1"\n'
                  '    excluded-models: ["*"]\n    weight: 0\n')
        scope = (core.SECTION_CODEX, core.normalize_base_url("https://fixture.invalid/v1", core.SECTION_CODEX),
                 "synthetic-key-a")
        stats = {}
        result = core.apply_generation_source_policy(source.splitlines(), stats=stats,
                                                    reactivate_scopes={scope})
        entries = yaml.safe_load("\n".join(result))[core.SECTION_CODEX]
        self.assertNotIn("*", entries[0].get("excluded-models", []))
        self.assertIn("*", entries[1]["excluded-models"])
        self.assertEqual((stats["disabled"], stats["reopened"]), (2, 1))

    def test_provider_names_are_not_mistaken_for_models(self):
        source = ('openai-compatibility:\n  - name: "synthetic-site"\n'
                  '    base-url: "https://fixture.invalid/v1"\n    models:\n'
                  '      - name: "synthetic-site"\n        alias: "site-fix"\n        force-mapping: true\n')
        result = policy(source)
        self.assertEqual(result.count('- name: "synthetic-site"'), 3)
        self.assertEqual(policy(result), result)

    # ---- 以下用例来自独立审查复现的输入形态 ----

    def data(self, text):
        import yaml
        return yaml.safe_load(text)

    def test_wildcard_is_found_across_blank_lines_and_column_zero_comments(self):
        # CPA 保存配置时会把独立注释行左对齐到列 0；\r\r\n 换行的文件每行后面都是空行。
        base = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n    excluded-models:\n%s    weight: 1\n')
        for body in ("      - 'gpt-8.0-old'\n# 这条备注要留下\n      - '*'\n",
                     "      - '*'\n# 长期排除\n      - 'gpt-8.0-old'\n",
                     "\n      - 'gpt-8.0-old'\n\n      - '*'\n\n",
                     "\n      - '*'\n\n      - 'gpt-8.0-old'\n\n"):
            with self.subTest(body=body):
                stats = {}
                result = "\n".join(core.apply_generation_source_policy((base % body).split("\n"), stats=stats))
                self.assertEqual(self.data(result)["codex-api-key"][0],
                                 {"api-key": "synthetic-key-a", "excluded-models": ["gpt-8.0-old"], "weight": 1})
                self.assertEqual(stats["reopened"], 1)
                self.assertEqual(policy(result), result)
                if "#" in body:
                    self.assertIn(body.split("\n")[1], result)

    def test_blank_line_between_key_and_wildcard_is_still_reopened(self):
        source = 'codex-api-key:\n\n  - api-key: "synthetic-key-a"\n\n    excluded-models:\n\n      - \'*\'\n\n    weight: 1\n'
        result = policy(source)
        self.assertEqual(self.data(result)["codex-api-key"][0], {"api-key": "synthetic-key-a", "weight": 1})

    def test_declared_exclusion_is_left_to_the_declaration(self):
        source = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n    base-url: "https://kept.invalid/v1"\n'
                  "    excluded-models:\n      - '*'\n"
                  '  - api-key: "synthetic-key-b"\n    base-url: "https://open.invalid/v1"\n'
                  "    excluded-models:\n      - '*'\n")
        stats = {}
        result = "\n".join(core.apply_generation_source_policy(
            source.split("\n"), stats=stats,
            declares_exclusions=lambda section, host, key: (section, host) == ("codex-api-key", "kept.invalid")))
        entries = self.data(result)["codex-api-key"]
        self.assertEqual(entries[0]["excluded-models"], ["*"])
        self.assertNotIn("excluded-models", entries[1])
        self.assertEqual((stats["disabled"], stats["reopened"], stats["declared"]), (2, 1, 1))

    def test_alias_item_is_recognised_whatever_sits_between_alias_and_force_mapping(self):
        shapes = ('      - name: "gpt-9.1-sol"\n        alias: "gpt-9.1-sol-fix"\n        max-context-length: 400000\n        force-mapping: true\n',
                  '      - name: "gpt-9.1-sol"\n        alias: "gpt-9.1-sol-fix"\n        display-name: "x"\n        force-mapping: true # 备注\n',
                  '      - name: "gpt-9.1-sol"\n\n        alias: "gpt-9.1-sol-fix"\n\n        force-mapping: true\n\n',
                  '      - alias: "gpt-9.1-sol-fix"\n        force-mapping: true\n        name: "gpt-9.1-sol"\n',
                  '      - name: "gpt-9.1-sol" # 上游真实名\n        alias: "gpt-9.1-sol-fix"\n        force-mapping: true\n')
        for shape in shapes:
            with self.subTest(shape=shape):
                source = 'codex-api-key:\n  - api-key: "synthetic-key-a"\n    models:\n' + shape + "    weight: 1\n"
                stats = {}
                result = "\n".join(core.apply_generation_source_policy(source.split("\n"), stats=stats))
                models = self.data(result)["codex-api-key"][0]["models"]
                self.assertEqual([(m["name"], m.get("alias")) for m in models],
                                 [("gpt-9.1-sol", ""), ("gpt-9.1-sol", "gpt-9.1-sol-fix")])
                self.assertEqual(stats["plain_added"], 1)
                self.assertEqual(policy(result), result)

    def test_an_existing_plain_registration_anywhere_in_the_block_prevents_a_second_one(self):
        shapes = (  # 裸名在别名之后；裸名与别名之间夹着列 0 注释；裸名没有 alias 键；裸名带其它字段
            '      - name: "gpt-9.1-sol"\n        alias: "gpt-9.1-sol-fix"\n        force-mapping: true\n      - name: "gpt-9.1-sol"\n        alias: ""\n',
            '      - name: "gpt-9.1-sol"\n        alias: ""\n# 列 0 的备注\n      - name: "gpt-9.1-sol"\n        alias: "gpt-9.1-sol-fix"\n        force-mapping: true\n',
            '      - name: "gpt-9.1-sol"\n      - name: "gpt-9.1-sol"\n        alias: "gpt-9.1-sol-fix"\n        force-mapping: true\n',
            '      - name: "gpt-9.1-sol"\n        alias: "gpt-9.1-sol-fix"\n        force-mapping: true\n      - name: "gpt-9.1-sol"\n        alias: ""\n        max-context-length: 400000\n')
        for shape in shapes:
            with self.subTest(shape=shape):
                source = 'codex-api-key:\n  - api-key: "synthetic-key-a"\n    models:\n' + shape + "    weight: 1\n"
                stats = {}
                result = "\n".join(core.apply_generation_source_policy(source.split("\n"), stats=stats))
                self.assertEqual(result, source)
                self.assertEqual((stats["plain_added"], stats["plain_merged"]), (0, 0))

    def test_duplicate_with_other_fields_keeps_them_even_with_noise_lines(self):
        # 回归：只看 alias 的下一行会把带字段的条目当成两行的重复项，剩下的字段挂到上一条模型上。
        for noise in ("# 上下文窗口实测\n", "\n", "      # 与短横线齐平的备注\n"):
            with self.subTest(noise=noise):
                source = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n    models:\n'
                          '      - name: "gpt-9.1-sol"\n        alias: ""\n'
                          '      - name: "gpt-9.0-sol"\n        alias: ""\n'
                          '      - name: "gpt-9.1-sol"\n        alias: ""\n' + noise
                          + '        max-context-length: 400000\n    weight: 1\n')
                result = policy(source)
                self.assertEqual(self.data(result), self.data(source))
                self.assertEqual(result, source)

    def test_simple_duplicate_leaves_the_following_note_for_the_next_item(self):
        source = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n    models:\n'
                  '      - name: "gpt-9.1-sol"\n        alias: ""\n'
                  '      - name: "gpt-9.1-sol"\n        alias: ""\n'
                  '      # 属于下一条的备注\n'
                  '      - name: "gpt-9.0-sol"\n        alias: ""\n    weight: 1\n')
        stats = {}
        result = "\n".join(core.apply_generation_source_policy(source.split("\n"), stats=stats))
        self.assertEqual(result, source.replace('      - name: "gpt-9.1-sol"\n        alias: ""\n', "", 1))
        self.assertEqual(stats["plain_merged"], 1)

    def test_sections_that_are_not_upstream_credentials_are_never_touched(self):
        source = ('oauth-model-alias:\n  synthetic:\n    - name: "muse-9.3"\n      alias: "muse-latest"\n      force-mapping: true\n'
                  'ampcode:\n  models:\n    - name: "x"\n      alias: "y"\n      force-mapping: true\n'
                  'excluded-models:\n  - \'*\'\n'
                  'codex-api-key:\n  - api-key: "synthetic-key-a"\n    weight: 1\n')
        self.assertEqual(policy(source), source)

    def test_indentless_and_flow_layouts_are_handled_or_left_alone(self):
        indentless = ('codex-api-key:\n- api-key: "synthetic-key-a"\n  excluded-models:\n  - \'*\'\n  models:\n'
                      '  - name: "gpt-9.1-sol"\n    alias: "gpt-9.1-sol-fix"\n    force-mapping: true\n  weight: 1\n')
        result = policy(indentless)
        entry = self.data(result)["codex-api-key"][0]
        self.assertNotIn("excluded-models", entry)
        self.assertEqual([m.get("alias") for m in entry["models"]], ["", "gpt-9.1-sol-fix"])
        self.assertEqual(policy(result), result)
        flow = ('codex-api-key:\n  - api-key: "synthetic-key-a"\n'
                '    models: [{name: "gpt-9.1-sol", alias: "gpt-9.1-sol-fix", force-mapping: true}]\n')
        self.assertEqual(policy(flow), flow)


class StripForkOnlyFieldsTests(unittest.TestCase):
    ENTRY = ['codex-api-key:', '  - api-key: "synthetic-key"', '    base-url: "https://fixture.invalid/v1"',
             "    native-websockets: true", "    native-websocket-route:", "      # 来源标记", '      id: "synthetic-route"',
             "      grants:", '        - provider: "config-inline"', "    weight: 1", "    models:",
             '      - name: "gpt-9.1"', '        alias: ""']
    EXPECTED = ENTRY[:3] + ENTRY[9:]

    def strip(self, lines, **kwargs):
        return core.strip_fork_only_fields(list(lines), **kwargs)

    def test_tool_shape_is_unchanged_from_before(self):
        out, removed = self.strip(self.ENTRY)
        self.assertEqual(out, self.EXPECTED)
        self.assertEqual(removed, {"native-websockets": 1, "native-websocket-route": 1})

    def test_block_survives_column_zero_comments_and_blank_lines(self):
        # 回归：子块在空行或列 0 注释处提前结束，剩下的 id / grants 成了孤儿，
        # 官方目标直接报 Invalid YAML，或被并进上一个映射块。
        saved = list(self.ENTRY)
        saved[5] = "# 来源标记（CPA 保存后被左对齐到列 0）"
        spaced = [line for item in self.ENTRY for line in (item, "")]
        for label, lines in (("column-zero comment", saved), ("blank after every line", spaced),
                             ("blank inside the block", self.ENTRY[:7] + [""] + self.ENTRY[7:])):
            with self.subTest(label=label):
                out, removed = self.strip(lines)
                import yaml
                data = yaml.safe_load("\n".join(out))
                self.assertEqual(data["codex-api-key"][0],
                                 {"api-key": "synthetic-key", "base-url": "https://fixture.invalid/v1", "weight": 1,
                                  "models": [{"name": "gpt-9.1", "alias": ""}]})
                self.assertEqual(sorted(removed), ["native-websocket-route", "native-websockets"])

    def test_note_that_belongs_to_the_next_field_is_kept(self):
        lines = self.ENTRY[:9] + ["# 属于 weight 的备注", ""] + self.ENTRY[9:]
        out, _removed = self.strip(lines)
        self.assertEqual(out, self.ENTRY[:3] + ["# 属于 weight 的备注", ""] + self.ENTRY[9:])

    def test_official_native_prefixed_field_is_not_a_fork_field(self):
        lines = ['claude-api-key:', '  - api-key: "synthetic-key"', "    native-tool-search: true",
                 "    native-messages: true", "    native-future-fork-field: 1", "    weight: 1"]
        out, removed = self.strip(lines)
        self.assertEqual(removed, {"native-messages": 1})
        self.assertIn("    native-tool-search: true", out)
        self.assertIn("    native-future-fork-field: 1", out)      # 名单外的先不动
        official = {"claude-api-key": {"api-key", "weight", "native-tool-search"}}
        out, removed = self.strip(out, official_fields=official)
        self.assertEqual(removed, {"native-future-fork-field": 1})
        self.assertIn("    native-tool-search: true", out)
        self.assertTrue(core._is_fork_only_field("claude-api-key", "native-messages"))
        with unittest.mock.patch.dict(core.SECTION_FIELDS, {"claude-api-key": {"native-tool-search"}}):
            self.assertFalse(core._is_fork_only_field("claude-api-key", "native-tool-search"))
            self.assertTrue(core._is_fork_only_field("claude-api-key", "native-other"))

    def test_data_check_after_stripping_names_the_fields_when_something_else_changed(self):
        before = self.ENTRY
        good, removed = self.strip(before)
        core._verify_fork_strip(before, good, set(removed))            # 不抛异常
        broken = [line for line in good if "weight" not in line]
        with self.assertRaisesRegex(core.InjectorError, "native-websocket-route"):
            core._verify_fork_strip(before, broken, set(removed))


if __name__ == "__main__":
    unittest.main()
