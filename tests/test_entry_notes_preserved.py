"""条目被校正或重建时，备注一条不丢、不挪到别的字段上；对自己的产物再跑一遍不变。

对应独立审查用合成数据复现出的六个问题（行尾备注丢失、解除压制时的停用原因被删、
YAML 锚点引用导致崩溃、空行后的注释被丢出块、声明字段行下方的注释让每次运行失败、
再跑一遍不是不动点）。全部为合成数据，不发任何网络请求。
"""
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import test_entry_rebuild_lossless as lossless

OLD_HOST = lossless.OLD_HOST
STALE, HEAD, MODELS = lossless.STALE, lossless.HEAD, lossless.MODELS
PROXY = "socks5://127.0.0.1:1080"


def parse(lines):
    return core._parse_entry_blocks(lines, 0, len(lines))[1]


def flat(blocks):
    return [line for _name, block in blocks for line in block]


class ParseEntryBlocksTests(unittest.TestCase):
    def test_comment_after_a_blank_line_stays_in_front_of_the_next_field(self):
        lines = ['  - api-key: "synthetic-key"', "    headers:", '      X-Route: "team-a"', "",
                 "    # note for weight", "    weight: 1"]
        blocks = parse(lines)
        self.assertEqual([name for name, _block in blocks], ["api-key", "headers", None, "weight"])
        self.assertEqual(blocks[2][1], ["    # note for weight"])
        self.assertEqual(flat(blocks), [line for line in lines if line])

    def test_comment_right_below_a_field_belongs_to_the_field_after_it(self):
        lines = ['  - api-key: "synthetic-key"', '    proxy-url: "socks5://127.0.0.1:1080"',
                 "    # keep weight at 1 until 2026-12", "    weight: 1"]
        blocks = parse(lines)
        self.assertEqual([name for name, _block in blocks], ["api-key", "proxy-url", None, "weight"])
        self.assertEqual(dict((name, block) for name, block in blocks if name)["proxy-url"],
                         ['    proxy-url: "socks5://127.0.0.1:1080"'])

    def test_comment_between_the_key_line_and_the_first_field_is_not_dropped(self):
        lines = ['  - api-key: "synthetic-key"', "", "    # note for base-url", '    base-url: "https://old.invalid/v1"']
        blocks = parse(lines)
        self.assertEqual([name for name, _block in blocks], ["api-key", None, "base-url"])
        self.assertIn("    # note for base-url", flat(blocks))

    def test_deeper_comment_and_comment_inside_nested_content_stay_with_their_field(self):
        lines = ['  - api-key: "synthetic-key"', "    models:", '      - name: "a"',
                 "    # still inside the list", '      - name: "b"', '      # - name: "retired"', "    weight: 1"]
        blocks = parse(lines)
        self.assertEqual([name for name, _block in blocks], ["api-key", "models", "weight"])
        self.assertEqual(blocks[1][1], lines[1:6])

    def test_every_line_survives_in_order_for_many_shapes(self):
        shapes = [
            ['  - api-key: "k"', "    # a", "    # b", '    base-url: "https://old.invalid/v1"', "    priority: 7",
             "    # c", "", "    # d", "    weight: 1", "    # e", "    headers:", "      # f", '      X: "1"'],
            ['  - api-key: "k"', "      # deeper right below the key", '    base-url: "https://old.invalid/v1"',
             "# column zero", "    models:", '      - name: "a"', "", '      - name: "b"', "  # two spaces", "    weight: 2"],
            ['  - api-key: "k"', '    base-url: "https://old.invalid/v1"', "    headers:", '      X: "1"', "    # last"],
        ]
        for index, lines in enumerate(shapes):
            with self.subTest(shape=index):
                blocks = parse(lines)
                # 夹在嵌套内容中间的空行留在块里，其余空行不进块；有内容的行一行不少、顺序不变。
                self.assertEqual([line for line in flat(blocks) if line.strip()], [line for line in lines if line.strip()])
                for name, block in blocks:
                    if name is not None:
                        self.assertFalse(block[0].lstrip().startswith("#"), block)


class Base(lossless.Base):
    def text(self):
        return self.output.read_text(encoding="utf-8")

    def assert_fixed_point(self, *extra, sites=False):
        unchanged, logged = self.rerun_on_own_output(*extra, sites=sites)
        self.assertTrue(unchanged, "对自己的产物再跑一遍，内容变了")
        self.assertFalse(any("更新既有条目" in line for line in logged), logged)


class InlineNotesSurviveARebuildTests(Base):
    def test_notes_on_base_url_priority_and_rules_lines_survive(self):
        self.source('port: 8317\ncodex-api-key:\n  - api-key: "synthetic-old-key"\n'
                    '    base-url: "https://old.invalid/v1" # 主站，2026-10 起走专线\n'
                    "    priority: 7 # 手工定的档位\n"
                    "    headers:\n" + STALE
                    + "    request-scoped-errors: # 站方 418 表示限流\n"
                      "      - status: 418 # 自定义规则\n        match:\n          - \"teapot\"\n"
                      '        action: "continue"\n' + MODELS)
        self.assertEqual(self.run_main(), 0)
        text = self.text()
        self.assertIn('    base-url: "https://old.invalid/v1" # 主站，2026-10 起走专线\n', text)
        self.assertIn("    priority: 8 # 手工定的档位\n", text)
        self.assertIn("    request-scoped-errors: # 站方 418 表示限流\n", text)
        self.assertIn("# 自定义规则", text)
        self.assertIn({"status": 418, "match": ["teapot"], "action": "continue"}, self.old()["request-scoped-errors"])
        self.assert_fixed_point()

    def test_note_survives_when_the_base_url_itself_is_corrected(self):
        self.source('port: 8317\ncodex-api-key:\n  - api-key: "synthetic-old-key"\n'
                    '    base-url: "https://old.invalid" # 主站\n    priority: 7\n    headers:\n' + STALE + MODELS)
        self.assertEqual(self.run_main(), 0)
        self.assertIn('    base-url: "https://old.invalid/v1" # 主站\n', self.text())

    def test_claude_fingerprint_and_cloak_notes_survive(self):
        self.source('port: 8317\nclaude-api-key:\n  - api-key: "synthetic-old-key"\n'
                    '    base-url: "https://old.invalid" # N-BASEURL\n    priority: 7\n'
                    '    headers:\n      user-agent: "synthetic-stale-client/0.0.1"\n'
                    "    fingerprint-profile: oauth-cli # N-FINGERPRINT\n"
                    "    cloak: # N-CLOAK\n      mode: never # N-MODE\n      strict-mode: true # N-STRICT\n"
                    '    models:\n      - name: "claude-opus-8-0"\n        alias: ""\n')
        self.assertEqual(self.run_main(), 0)
        text = self.text()
        for note in ("# N-BASEURL", "# N-FINGERPRINT", "# N-CLOAK", "# N-MODE", "# N-STRICT"):
            self.assertIn(note, text)
        entry = yaml.safe_load(text)[core.SECTION_CLAUDE][0]
        self.assertEqual(entry["fingerprint-profile"], core.CLAUDE_FINGERPRINT_PROFILE)
        self.assertEqual(entry["cloak"]["mode"], core.CLAUDE_CLOAK_MODE)
        self.assertIs(entry["cloak"]["strict-mode"], True)
        lines = text.split("\n")
        self.assertTrue(any(line.startswith("    fingerprint-profile:") and line.endswith("# N-FINGERPRINT") for line in lines))
        self.assertTrue(any(line.startswith("    cloak:") and line.endswith("# N-CLOAK") for line in lines))
        self.assertTrue(any(line.strip().startswith("mode:") and line.endswith("# N-MODE") for line in lines))

    def test_declared_field_with_the_same_value_keeps_its_line_and_note(self):
        self.source(HEAD + '    proxy-url: "%s" # 走办公室代理，工单 4711\n' % PROXY + "    headers:\n" + STALE + MODELS)
        self.declare_site(section={"mode": "append", "props": {"proxy-url": PROXY}})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertIn('    proxy-url: "%s" # 走办公室代理，工单 4711\n' % PROXY, self.text())
        self.assert_fixed_point(sites=True)

    def test_declared_field_with_a_new_value_takes_the_value_and_keeps_the_note(self):
        self.source(HEAD + '    proxy-url: "socks5://127.0.0.1:9" # 走办公室代理\n' + "    headers:\n" + STALE + MODELS)
        self.declare_site(section={"mode": "append", "props": {"proxy-url": PROXY}})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(self.old()["proxy-url"], PROXY)
        self.assertIn('    proxy-url: "%s" # 走办公室代理\n' % PROXY, self.text())
        self.assert_fixed_point(sites=True)


class LeadingCommentsTravelWithTheirFieldTests(Base):
    def test_reason_for_pausing_survives_next_to_a_declared_field(self):
        # 回归：声明字段紧挨着被解除压制的 weight 时，挪到 weight 上一行的停用原因被删掉。
        self.source(HEAD + '    proxy-url: "%s"\n' % PROXY
                    + "    weight: 0 # 2026-09-01 额度用完，先停\n    headers:\n" + STALE + MODELS)
        self.declare_site(section={"mode": "append", "props": {"proxy-url": PROXY}})
        self.save_old_site_directory()
        self.assertEqual(self.run_main("--unsuppress", sites=True), 0)
        self.assertEqual(self.old()["weight"], 1)
        text = self.text()
        self.assertIn("    # 2026-09-01 额度用完，先停\n    weight: 1\n", text)
        self.assert_fixed_point(sites=True)

    def test_paused_with_a_note_then_update_all_is_a_fixed_point(self):
        # 回归：带备注的 weight 被解除压制后，--update-all 再跑一遍，备注挪到 api-key 行下，
        # 并多报一次 models 更新。
        for flag in (("--update-all",), ("--update-site", OLD_HOST)):
            with self.subTest(flag=flag):
                self.source(HEAD + "    weight: 0 # 2026-09-01 先停\n    headers:\n" + STALE + MODELS)
                self.save_old_site_directory()
                self.assertEqual(self.run_main("--unsuppress", *flag), 0)
                first = self.text()
                self.assertIn("    # 2026-09-01 先停\n    weight: 1\n", first)
                self.assert_fixed_point(*flag)

    def test_comment_below_a_declared_field_does_not_block_later_runs(self):
        # 回归：只在声明字段行和 weight 之间加一行注释，之后每次运行都自检失败。
        self.source(HEAD + "    headers:\n" + STALE + MODELS)
        self.declare_site(section={"mode": "append", "props": {"proxy-url": PROXY}})
        self.assertEqual(self.run_main(sites=True), 0)
        produced = self.text()
        marker = '    proxy-url: "%s"\n' % PROXY
        self.assertIn(marker + "    weight: 1\n", produced)
        for label, note in (("comment", "    # 2026-12 之前权重别动\n"), ("comment then blank", "    # 2026-12 之前权重别动\n\n"),
                            ("blank then comment", "\n    # 2026-12 之前权重别动\n")):
            with self.subTest(layout=label):
                edited = produced.replace(marker + "    weight: 1\n", marker + note + "    weight: 1\n")
                self.config.write_text(edited, encoding="utf-8")
                for extra in ((), ("--no-update-existing",)):
                    self.assertEqual(self.run_main(*extra, sites=True), 0, self.logged[-6:])
                    self.assertIn("    # 2026-12 之前权重别动\n    weight: 1\n", self.text().replace("\n\n", "\n"))

    def test_comment_after_a_blank_line_survives_when_another_site_changes(self):
        # 回归：空行 + 注释 + 字段。别的站点的声明一改，这条注释被删掉，自检拒写。
        two = "two.invalid"
        self.accounts.write_text("https://%s,synthetic-two-key,codex\n" % two, encoding="utf-8")
        self.sites.write_text(yaml.safe_dump({"version": 1, "sites": [
            {"host": OLD_HOST, "sections": {core.SECTION_CODEX: {"mode": "append", "props": {"proxy-url": PROXY}}}},
            {"host": two, "sections": {core.SECTION_CODEX: {"mode": "append", "props": {"proxy-url": PROXY}}}},
        ]}), encoding="utf-8")
        self.source(HEAD + "    headers:\n" + STALE + MODELS)
        self.assertEqual(self.run_main(sites=True), 0)
        produced = self.text()
        self.assertIn("    weight: 1\n", produced)
        head, _sep, tail = produced.partition("    weight: 1\n")
        self.config.write_text(head + "\n    # 手工备注：这把 Key 权重别动\n    weight: 1\n" + tail, encoding="utf-8")
        declared = yaml.safe_load(self.sites.read_text(encoding="utf-8"))
        declared["sites"][1]["sections"][core.SECTION_CODEX]["props"]["proxy-url"] = "socks5://127.0.0.1:1081"
        self.sites.write_text(yaml.safe_dump(declared), encoding="utf-8")
        self.assertEqual(self.run_main(sites=True), 0, self.logged[-6:])
        self.assertIn("    # 手工备注：这把 Key 权重别动\n    weight: 1\n", self.text())

    def test_comment_stays_above_its_field_when_the_entry_is_rebuilt(self):
        # 回归：条目需要校正时，weight 上方的注释被挪到 api-key 行正下方。
        self.source(HEAD + "    headers:\n" + STALE + MODELS + "\n    # 这条备注属于 weight\n    weight: 2\n")
        self.assertEqual(self.run_main(), 0)
        text = self.text()
        self.assertIn("    # 这条备注属于 weight\n    weight: 2\n", text)
        self.assertNotIn('  - api-key: "synthetic-old-key"\n    # 这条备注属于 weight\n', text)
        self.assert_fixed_point()

    def test_comment_above_a_managed_field_follows_it_to_its_new_position(self):
        self.source('port: 8317\ncodex-api-key:\n  - api-key: "synthetic-old-key"\n'
                    "    # 模型清单是站方给的\n" + MODELS
                    + '    # 地址备注\n    base-url: "https://old.invalid/v1"\n    priority: 7\n    headers:\n' + STALE)
        self.assertEqual(self.run_main(), 0)
        text = self.text()
        self.assertIn('    # 地址备注\n    base-url: "https://old.invalid/v1"\n', text)
        self.assertIn("    # 模型清单是站方给的\n    models:\n", text)
        self.assert_fixed_point()


class YamlReferenceTests(Base):
    SHARED = ('port: 8317\ncodex-api-key:\n  - api-key: "synthetic-a"\n    base-url: "https://old.invalid/v1"\n'
              "    priority: 7\n    headers: &shared\n      X-Route: \"team-a\"\n" + MODELS
              + '  - api-key: "synthetic-b"\n    base-url: "https://old.invalid/v1"\n    priority: 7\n'
                "    headers: *shared\n" + MODELS)

    def test_entries_using_anchors_or_aliases_are_reconciled_in_preserve_mode(self):
        # 保守模式跳过有跨条目引用的文本改写，再由对账阶段按整份 YAML 的解析结果校正参数。
        self.source(self.SHARED)
        self.assertEqual(self.run_main("--preserve-unselected"), 0, self.logged[-6:])
        self.assertTrue(any("YAML 锚点或引用" in line for line in self.logged), self.logged)
        document = yaml.safe_load(self.text())
        entries = {entry["api-key"]: entry for entry in document[core.SECTION_CODEX]}
        wanted = dict(core.SECTION_HEADERS[core.SECTION_CODEX])["user-agent"]
        for key in ("synthetic-a", "synthetic-b"):
            with self.subTest(key=key):
                self.assertEqual(entries[key]["headers"]["X-Route"], "team-a")
                self.assertEqual(entries[key]["headers"]["user-agent"], wanted)
                self.assertEqual(entries[key]["models"], [{"name": "gpt-8.0-legacy", "alias": ""}])
        # 对账阶段展开引用后的写法不是本工具的规范写法：下一次运行把它整理成规范写法
        # （内容不变），再往后就不再变化。
        self.rerun_on_own_output("--preserve-unselected")
        again = yaml.safe_load(self.text())
        self.assertEqual({entry["api-key"]: entry["headers"] for entry in again[core.SECTION_CODEX][:2]},
                         {key: entries[key]["headers"] for key in ("synthetic-a", "synthetic-b")})
        self.assert_fixed_point("--preserve-unselected")

    def test_reference_to_an_anchor_outside_the_entry_is_handled_the_same_way(self):
        self.source('port: 8317\nx-shared-headers: &shared\n  X-Route: "team-a"\ncodex-api-key:\n'
                    '  - api-key: "synthetic-old-key"\n    base-url: "https://old.invalid/v1"\n    priority: 7\n'
                    "    headers: *shared\n" + MODELS)
        code = self.run_main("--preserve-unselected")
        self.assertTrue(any("YAML 锚点或引用" in line for line in self.logged), self.logged)
        self.assertEqual(code, 0, self.logged[-6:])
        self.assertEqual(self.old()["headers"]["X-Route"], "team-a")

    def test_updating_a_site_whose_entries_use_references_stops_with_an_explanation(self):
        self.source(self.SHARED)
        with self.assertRaises(core.InjectorError) as caught:
            self.run_main("--update-all")
        self.assertIn("YAML 锚点或引用", str(caught.exception))
        self.assertFalse(self.output.exists())

    def test_reference_names_are_found_without_resolving_them(self):
        self.assertEqual(core._yaml_reference_names(["    headers: *shared", "    models: &m", "      - name: \"a # not a ref\""]),
                         ["&m", "*shared"])
        self.assertEqual(core._yaml_reference_names(['    note: "a & b * c"', "    # *commented &out"]), [])

    def test_only_references_that_cross_the_entry_boundary_count(self):
        lines = ["x-shared: &top", "  a: 1", "codex-api-key:",
                 "  - api-key: &own synthetic-a", "    prefix: *own", "    headers: &shared", "      X: \"1\"",
                 "  - api-key: synthetic-b", "    headers: *shared", "    connection-pool: *top"]
        tokens = core._yaml_reference_tokens(lines)
        # 第一条：&own 只在条目内使用，不算；&shared 被第二条引用，算。
        self.assertEqual(core._cross_entry_references(tokens, 3, 6), ["&shared"])
        # 第二条：两个引用的锚点都在条目外。
        self.assertEqual(core._cross_entry_references(tokens, 7, 9), ["*shared", "*top"])
        self.assertEqual(core._cross_entry_references(tokens, 0, 1), ["&top"])
        self.assertEqual(core._yaml_reference_tokens(['    excluded-models: ["*"]', '    note: "R&D"']), [])

    def test_anchor_used_only_inside_its_own_entry_is_processed_normally(self):
        self.source('port: 8317\ncodex-api-key:\n  - api-key: &own "synthetic-old-key"\n'
                    '    base-url: "https://old.invalid/v1"\n    priority: 7\n    headers:\n' + STALE + MODELS)
        self.assertEqual(self.run_main(), 0, self.logged[-6:])
        self.assertFalse(any("YAML 锚点或引用" in line for line in self.logged), self.logged)
        self.assertEqual(self.old()["headers"]["user-agent"], dict(core.SECTION_HEADERS[core.SECTION_CODEX])["user-agent"])


class NoteHelperTests(unittest.TestCase):
    def test_inline_note_ignores_hash_inside_quotes_and_whole_line_comments(self):
        self.assertEqual(core._inline_note('    base-url: "https://x.invalid/#frag" # real'), "# real")
        self.assertEqual(core._inline_note('    base-url: "https://x.invalid/#frag"'), "")
        self.assertEqual(core._inline_note("    # whole line"), "")

    def test_notes_are_matched_by_line_then_by_key_and_never_lost(self):
        old = ["    cloak: # A", "      mode: never # B", "      strict-mode: true # C"]
        new = ["    cloak:", "      mode: always"]
        carried = core._carry_inline_notes(old, new)
        self.assertEqual(carried[0], "    cloak: # A")
        self.assertIn("      mode: always # B", carried)
        self.assertIn("      # C", carried)
        self.assertEqual(yaml.safe_load("\n".join(carried)), {"cloak": {"mode": "always"}})

    def test_notes_already_present_are_not_duplicated(self):
        block = ["    request-scoped-errors: # A", "      - status: 429 # B"]
        self.assertEqual(core._carry_inline_notes(block, list(block)), block)

    def test_block_value_comparison_is_semantic_and_type_strict(self):
        self.assertTrue(core._block_value_equals(["    proxy-url: 'socks5://127.0.0.1:1080' # note"], "proxy-url", PROXY))
        self.assertTrue(core._block_value_equals(["    weight: 1"], "weight", 1))
        self.assertFalse(core._block_value_equals(["    weight: '1'"], "weight", 1))
        self.assertFalse(core._block_value_equals(["    weight: true"], "weight", 1))
        self.assertFalse(core._block_value_equals(["    weight: *w"], "weight", 1))


if __name__ == "__main__":
    unittest.main()
