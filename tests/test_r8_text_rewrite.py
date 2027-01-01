"""条目文本改写的回归：别的写法不丢设置、备注留在原来那一项上、说了就做不做就不说。

每个用例对应一个用合成数据复现过的问题（cloak 的行内写法、解除压制时的停用原因、
跨条目 YAML 锚点、列表项备注错位、声明了 connection-pool、对账阶段丢行尾备注，
以及计划里预告了却没做的注释勘误等）。全部为合成数据，不发任何网络请求。
"""
from pathlib import Path
import sys
import unittest
import unittest.mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fixture_directories import current_directory, write_directories
import cpa_account_injector as core
import test_entry_notes_preserved as notes
import test_entry_rebuild_lossless as lossless

OLD_HOST = lossless.OLD_HOST
STALE, HEAD, MODELS = lossless.STALE, lossless.HEAD, lossless.MODELS
PROXY = "socks5://127.0.0.1:1080"
CLAUDE_HEAD = ('port: 8317\nclaude-api-key:\n  - api-key: "synthetic-old-key"\n'
               '    base-url: "https://old.invalid"\n    priority: 7\n'
               '    headers:\n      user-agent: "synthetic-stale-client/0.0.1"\n')
CLAUDE_MODELS = '    models:\n      - name: "claude-opus-8-0"\n        alias: ""\n'


def entry_lines(text, key="synthetic-old-key"):
    """产物里某把密钥那个条目的全部行。"""
    lines = text.split("\n")
    start = next(index for index, line in enumerate(lines) if key in line)
    end = next((index for index in range(start + 1, len(lines))
                if lines[index].startswith("  - ") or (lines[index] and not lines[index].startswith((" ", "#")))),
               len(lines))
    return lines[start:end]


class Base(notes.Base):
    def claude(self):
        document = yaml.safe_load(self.text())
        return {entry["api-key"]: entry for entry in document[core.SECTION_CLAUDE]}["synthetic-old-key"]

    def failure(self, *extra, sites=False):
        """这次运行应当拒绝写文件；返回报错文字。"""
        with self.assertRaises(core.InjectorError) as caught:
            self.run_main(*extra, sites=sites)
        self.assertFalse(self.output.exists(), "拒绝之后不应留下产物")
        return str(caught.exception)


class CloakWrittenInOtherStylesTests(Base):
    def test_flow_style_cloak_keeps_its_other_settings(self):
        self.source(CLAUDE_HEAD + "    cloak: {mode: never, strict-mode: true} # N-CLOAK\n" + CLAUDE_MODELS)
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.claude()["cloak"], {"mode": core.CLAUDE_CLOAK_MODE, "strict-mode": True})
        self.assertIn("# N-CLOAK", self.text())
        self.assert_fixed_point()

    def test_cloak_children_indented_by_eight_spaces_are_rewritten_as_a_whole(self):
        self.source(CLAUDE_HEAD + "    cloak:\n        mode: never # N-M\n        strict-mode: true # N-S\n"
                    + CLAUDE_MODELS)
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.claude()["cloak"], {"mode": core.CLAUDE_CLOAK_MODE, "strict-mode": True})
        text = self.text()
        self.assertIn("    cloak:\n      mode: %s # N-M\n      strict-mode: true # N-S\n" % core.CLAUDE_CLOAK_MODE, text)
        self.assert_fixed_point()

    def test_flow_style_cloak_with_the_right_mode_is_not_reported_as_wrong(self):
        self.source(CLAUDE_HEAD + "    cloak: {mode: %s, strict-mode: true}\n" % core.CLAUDE_CLOAK_MODE + CLAUDE_MODELS)
        self.assertEqual(self.run_main(), 0)
        self.assertFalse(any("cloak.mode" in line for line in self.logged), self.logged)
        self.assertEqual(self.claude()["cloak"], {"mode": core.CLAUDE_CLOAK_MODE, "strict-mode": True})
        self.assertIn("    cloak: {mode: %s, strict-mode: true}\n" % core.CLAUDE_CLOAK_MODE, self.text())

    def test_canonical_cloak_block_is_rewritten_exactly_as_before(self):
        self.source(CLAUDE_HEAD + "    cloak:\n      sensitive-words: # N-W\n        - \"alpha\" # N-A\n"
                                  "      mode: never # N-M\n" + CLAUDE_MODELS)
        self.assertEqual(self.run_main(), 0)
        self.assertIn("    cloak:\n      mode: %s # N-M\n      sensitive-words: # N-W\n        - \"alpha\" # N-A\n"
                      % core.CLAUDE_CLOAK_MODE, self.text())
        self.assert_fixed_point()

    def test_self_check_catches_a_rebuild_that_drops_cloak_settings(self):
        self.source(CLAUDE_HEAD + "    cloak:\n      mode: never\n      strict-mode: true\n" + CLAUDE_MODELS)
        original = core.compute_entry_update

        def lossy(*args, **kwargs):
            result = original(*args, **kwargs)
            if result is None:
                return None
            body, reasons = result
            return [line for line in body if "strict-mode" not in line], reasons

        with unittest.mock.patch.object(core, "compute_entry_update", side_effect=lossy):
            self.failure()
        self.assertTrue(any("cloak" in line and "丢失" in line for line in self.logged), self.logged)


class UnsuppressKeepsTheNoteTests(Base):
    def test_reason_for_pausing_survives_when_only_the_weight_needs_fixing(self):
        for flags in (("--update-all",), ("--update-site", OLD_HOST)):
            with self.subTest(flags=flags):
                self.save_old_site_directory()
                self.source(HEAD + "    headers:\n" + STALE + MODELS)
                self.assertEqual(self.run_main(*flags), 0)
                produced = self.text()
                self.assertIn("    weight: 1\n", produced)
                # 其余参数都已是权威值，只把权重改成 0 并写上停用原因。
                self.source(produced.replace("    weight: 1\n", "    weight: 0 # NOTE-PAUSED 2026-09-01\n", 1))
                self.logged.clear()
                self.assertEqual(self.run_main("--unsuppress", *flags), 0)
                text = self.text()
                self.assertIn("    # NOTE-PAUSED 2026-09-01\n    weight: 1\n", text)
                self.assertEqual(self.old()["weight"], 1)
                self.assertTrue(any("[恢复候选] 1 个" in line for line in self.logged), self.logged)
                # 与条目需要重建时的结果一致：除了那一行拆成两行，别的一个字节都不变。
                self.assertEqual(text, produced.replace("    weight: 1\n", "    # NOTE-PAUSED 2026-09-01\n    weight: 1\n", 1))
                self.assert_fixed_point(*flags)

    def test_several_paused_entries_each_keep_their_own_reason(self):
        entry = ('  - api-key: "%s"\n    base-url: "https://old.invalid/v1"\n    priority: 7\n    headers:\n' + STALE + MODELS)
        self.source("port: 8317\ncodex-api-key:\n" + entry % "synthetic-old-key" + entry % "synthetic-second-key")
        write_directories(self.config,
                          (core.SECTION_CODEX, "https://old.invalid/v1", "synthetic-old-key", ["gpt-9.1"]),
                          (core.SECTION_CODEX, "https://old.invalid/v1", "synthetic-second-key", ["gpt-9.1"]),
                          (core.SECTION_CODEX, "https://new.invalid/v1", "synthetic-new-key", ["gpt-9.1"]))
        with current_directory(core.SECTION_CODEX, 'https://new.invalid/v1', 'synthetic-new-key', ['gpt-9.1']):
            self.assertEqual(self.run_main("--update-all"), 0)
        produced = self.text()
        self.assertEqual(produced.count("    weight: 1\n"), 3)
        parts = produced.split("    weight: 1\n")
        self.source(parts[0] + "    weight: 0 # NOTE-FIRST\n" + parts[1] + "    weight: -1 # NOTE-SECOND\n"
                    + parts[2] + "    weight: 1\n" + parts[3])
        self.logged.clear()
        self.assertEqual(self.run_main("--unsuppress", "--update-all"), 0)
        self.assertEqual(self.text(), parts[0] + "    # NOTE-FIRST\n    weight: 1\n" + parts[1]
                         + "    # NOTE-SECOND\n    weight: 1\n" + parts[2] + "    weight: 1\n" + parts[3])
        self.assertTrue(any("[恢复候选] 2 个" in line for line in self.logged), self.logged)
        self.assert_fixed_point("--update-all")

    def test_weight_line_without_a_note_becomes_an_explicit_one(self):
        self.save_old_site_directory()
        self.source(HEAD + "    headers:\n" + STALE + MODELS)
        self.assertEqual(self.run_main("--update-all"), 0)
        produced = self.text()
        self.source(produced.replace("    weight: 1\n", "    weight: 0\n", 1))
        self.assertEqual(self.run_main("--unsuppress", "--update-all"), 0)
        self.assertEqual(self.text(), produced)


def two_entries(a_extra, b_extra, a_headers="    headers:\n" + STALE, b_headers="    headers:\n" + STALE,
                top=""):
    return ("port: 8317\n" + top + 'codex-api-key:\n  - api-key: "synthetic-old-key"\n    base-url: "https://old.invalid/v1"\n'
            + a_extra + a_headers + MODELS
            + '  - api-key: "synthetic-b"\n    base-url: "https://two.invalid/v1"\n' + b_extra + b_headers + MODELS)


class CrossEntryAnchorsAndDeclaredPropsTests(Base):
    def rewrite_claims(self):
        return [line for line in self.logged if "站点属性覆盖" in line]

    def anchor_warnings(self):
        return [line for line in self.logged if "锚点" in line and "不做按条目的文本改写" in line]

    def test_declared_value_equal_to_the_anchored_one_leaves_the_references_alone(self):
        self.source(two_entries("    priority: &p 7\n", "    priority: *p\n"))
        self.declare_site(section={"mode": "append", "props": {"priority": 7}})
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        text = self.text()
        self.assertIn("    priority: &p 7\n", text)
        self.assertIn("    priority: *p\n", text)
        self.assertEqual(self.rewrite_claims(), [])
        self.assertEqual(len([line for line in self.anchor_warnings() if OLD_HOST in line]), 1, self.logged)

    def test_declared_field_other_than_the_anchored_one_is_applied_without_touching_the_anchor(self):
        self.source(two_entries("    priority: &p 7\n", "    priority: *p\n"))
        self.declare_site(section={"mode": "append", "props": {"proxy-url": PROXY}})
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        text = self.text()
        self.assertIn("    priority: &p 7\n", text)
        self.assertIn("    priority: *p\n", text)
        self.assertEqual(self.entries()["synthetic-old-key"]["proxy-url"], PROXY)
        self.assertNotIn("proxy-url", self.entries()["synthetic-b"])
        self.assertEqual(self.rewrite_claims(), [])
        self.assert_fixed_point("--preserve-unselected", sites=True)

    def test_declared_headers_on_the_entry_that_defines_a_shared_headers_anchor(self):
        self.source(two_entries("    priority: 7\n", "    priority: 6\n",
                                a_headers="    headers: &sh\n" + STALE + '      X-Route: "a"\n',
                                b_headers="    headers: *sh\n"))
        self.declare_site(section={"mode": "append", "props": {"headers": {"X-Declared": "1"}}})
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        entries = self.entries()
        self.assertEqual(entries["synthetic-old-key"]["headers"], {"X-Declared": "1"})
        # 另一个站的条目原来通过引用拿到这份请求头：引用被展开，自己的自定义头还在。
        self.assertEqual(entries["synthetic-b"]["headers"]["X-Route"], "a")
        self.assertEqual(self.rewrite_claims(), [])

    def test_alias_to_a_value_defined_outside_the_entry_is_expanded_when_the_declaration_differs(self):
        self.source(two_entries("    priority: 7\n    proxy-url: *px\n", "    priority: 6\n    proxy-url: *px\n",
                                top='x-shared-proxy: &px "socks5://127.0.0.1:9"\n'))
        self.declare_site(section={"mode": "append", "props": {"proxy-url": PROXY}})
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        entries = self.entries()
        self.assertEqual(entries["synthetic-old-key"]["proxy-url"], PROXY)
        self.assertEqual(entries["synthetic-b"]["proxy-url"], "socks5://127.0.0.1:9")
        self.assertIn("    proxy-url: *px\n", self.text())
        self.assertEqual(self.rewrite_claims(), [])
        # 引用被展开之后，这个条目就是一个普通条目了：拿产物直接再跑一遍，一个字节不变，
        # 也不报告任何更新（中间不允许再隔一次“整理写法”的运行）。
        self.assert_fixed_point("--preserve-unselected", sites=True)
        self.assertEqual(self.entries()["synthetic-old-key"]["proxy-url"], PROXY)
        self.assertEqual(self.entries()["synthetic-b"]["proxy-url"], "socks5://127.0.0.1:9")

    def test_only_the_entries_without_references_are_rewritten_as_text(self):
        # 同一个站两条：一条定义了被别的站引用的锚点，一条是普通条目。普通条目照常按文本改写，
        # 带锚点的那条不能跟着被改写（声明的档位与现值相同也不行，重写那一行就会丢掉锚点）。
        entry = ('  - api-key: "%s"\n    base-url: "https://%s/v1"\n    priority: %s\n    headers:\n' + STALE + MODELS)
        self.source("port: 8317\ncodex-api-key:\n" + entry % ("synthetic-old-key", OLD_HOST, "&p 7")
                    + entry % ("synthetic-c", OLD_HOST, "7") + entry % ("synthetic-b", "two.invalid", "*p"))
        self.declare_site(section={"mode": "append", "props": {"priority": 7, "proxy-url": PROXY}})
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        text = self.text()
        self.assertIn("    priority: &p 7\n", text)
        self.assertIn("    priority: *p\n", text)
        entries = self.entries()
        self.assertEqual([entries[key].get("proxy-url") for key in ("synthetic-old-key", "synthetic-c", "synthetic-b")],
                         [PROXY, PROXY, None])
        self.assertTrue(any("将改写 1 个条目" in line for line in self.rewrite_claims()), self.logged)

    def test_changing_an_anchored_value_that_another_entry_references_is_refused_by_name(self):
        cases = {
            "priority": (two_entries("    priority: &p 7\n", "    priority: *p\n"), {"priority": 5}),
            "proxy-url": (two_entries('    priority: 7\n    proxy-url: &p "socks5://127.0.0.1:9"\n',
                                      "    priority: 6\n    proxy-url: *p\n"), {"proxy-url": PROXY}),
        }
        for label, (source, props) in cases.items():
            with self.subTest(field=label):
                self.source(source)
                self.declare_site(section={"mode": "append", "props": props})
                self.logged.clear()
                message = self.failure(sites=True)
                self.assertIn("&p", message)
                self.assertIn("锚点", message)
                self.assertNotIn("Invalid YAML", message)
                self.assertNotIn("127.0.0.1", message)
                self.assertEqual(self.rewrite_claims(), [])


def carried(old, new):
    return core._carry_inline_notes(old, new)


class NotesStayOnTheirOwnListItemTests(Base):
    def test_note_on_a_rule_line_is_not_moved_to_another_rule(self):
        old = ["    request-scoped-errors:", "      - status: 418", "        match: # NOTE-MATCH",
               '          - "teapot" # NOTE-WORD', '        action: "continue" # NOTE-ACTION']
        new = ["    request-scoped-errors:", "      - status: 403", "        match:", '          - "quota"',
               '        action: "continue"', "      - status: 418", "        match:", "          - teapot",
               "        action: continue"]
        self.assertEqual(carried(old, new), new[:6] + ["        match: # NOTE-MATCH", "          - teapot # NOTE-WORD",
                                                       "        action: continue # NOTE-ACTION"])

    def test_note_of_an_item_that_no_longer_exists_becomes_a_comment_in_the_block(self):
        old = ["    models:", '      - name: "a"', '        alias: ""', '      - name: "b"', '        alias: "" # NOTE-B']
        new = ["    models:", '      - name: "c"', '        alias: ""']
        self.assertEqual(carried(old, new), ["    models:", "      # NOTE-B", '      - name: "c"', '        alias: ""'])

    def test_items_are_paired_by_identity_not_by_position(self):
        old = ["    models:", '      - name: "a" # NOTE-A', '        alias: ""', '      - name: "b"',
               '        alias: "" # NOTE-B']
        new = ["    models:", '      - name: "b"', '        alias: ""', '      - name: "a"', '        alias: ""']
        self.assertEqual(carried(old, new), ["    models:", '      - name: "b"', '        alias: "" # NOTE-B',
                                              '      - name: "a" # NOTE-A', '        alias: ""'])

    def test_same_model_registered_twice_keeps_each_note_with_its_alias(self):
        old = ["    models:", '      - name: "a"', '        alias: "" # NOTE-PLAIN', '      - name: "a"',
               '        alias: "x" # NOTE-ALIASED']
        new = ["    models:", '      - name: "a"', '        alias: "x"', '      - name: "a"', '        alias: ""']
        self.assertEqual(carried(old, new), ["    models:", '      - name: "a"', '        alias: "x" # NOTE-ALIASED',
                                              '      - name: "a"', '        alias: "" # NOTE-PLAIN'])

    def test_note_whose_line_is_gone_from_a_surviving_item_stays_next_to_that_item(self):
        old = ["    models:", '      - name: "a"', '        alias: ""', "        max-context-length: 1 # NOTE-CTX"]
        new = ["    models:", '      - name: "z"', '        alias: ""', '      - name: "a"', '        alias: ""']
        self.assertEqual(carried(old, new), ["    models:", '      - name: "z"', '        alias: ""',
                                              "      # NOTE-CTX", '      - name: "a"', '        alias: ""'])

    def test_blocks_that_are_not_lists_are_handled_as_before(self):
        old = ["    connection-pool: # N-CP", "      max-idle-conns-per-host: 4 # N-IDLE", "      enabled: true # N-GONE"]
        new = ["    connection-pool:", "      max-idle-conns-per-host: 8"]
        self.assertEqual(carried(old, new), ["    connection-pool: # N-CP", "      # N-GONE",
                                              "      max-idle-conns-per-host: 8 # N-IDLE"])

    def test_custom_rule_keeps_its_own_notes_through_a_rebuild(self):
        self.source(HEAD + "    headers:\n" + STALE
                    + "    request-scoped-errors:\n      - status: 418\n        match: # NOTE-MATCH-418\n"
                      '          - "teapot"\n        action: "continue" # NOTE-ACTION-418\n' + MODELS)
        self.assertEqual(self.run_main(), 0)
        lines = entry_lines(self.text())
        start = lines.index("      - status: 418")
        rule = lines[start:start + 4]
        self.assertTrue(any(line.strip().startswith("match:") and line.endswith("# NOTE-MATCH-418") for line in rule), rule)
        self.assertTrue(any(line.strip().startswith("action:") and line.endswith("# NOTE-ACTION-418") for line in rule), rule)
        self.assertEqual(sum("NOTE-" in line for line in lines), 2)
        self.assert_fixed_point()

    def test_note_of_a_replaced_model_is_not_hung_on_the_new_model(self):
        self.source(HEAD + "    headers:\n" + STALE
                    + '    models:\n      - name: "gpt-8.0-legacy"\n        alias: ""\n'
                      '      - name: "gpt-8.5-legacy"\n        alias: "" # NOTE-SECOND-MODEL\n')
        self.save_old_site_directory()
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        lines = entry_lines(self.text())
        hits = [line for line in lines if "NOTE-SECOND-MODEL" in line]
        self.assertEqual([line.strip() for line in hits], ["# NOTE-SECOND-MODEL"], lines)
        self.assert_fixed_point("--update-site", OLD_HOST)


class DeclaredConnectionPoolTests(Base):
    SOURCE = (HEAD + "    headers:\n" + STALE
              + "    # LEAD-CP\n    connection-pool: # N-CP\n      max-idle-conns-per-host: 4 # N-IDLE\n" + MODELS)

    def declare_pool(self, value):
        self.declare_site(section={"mode": "append", "props": {"connection-pool": {"max-idle-conns-per-host": value}}})

    def test_same_value_keeps_the_block_and_the_comment_above_it(self):
        self.source(self.SOURCE)
        self.declare_pool(4)
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertIn("    # LEAD-CP\n    connection-pool: # N-CP\n      max-idle-conns-per-host: 4 # N-IDLE\n", self.text())
        self.assert_fixed_point(sites=True)

    def test_new_value_is_written_and_the_notes_stay(self):
        self.source(self.SOURCE)
        self.declare_pool(8)
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertIn("    # LEAD-CP\n    connection-pool: # N-CP\n      max-idle-conns-per-host: 8 # N-IDLE\n", self.text())
        self.assertEqual(self.old()["connection-pool"], {"max-idle-conns-per-host": 8})
        self.assert_fixed_point(sites=True)

    def test_new_value_on_an_otherwise_correct_entry_keeps_the_notes(self):
        self.source(self.SOURCE)
        self.assertEqual(self.run_main(), 0)
        self.source(self.text())
        self.declare_pool(8)
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertIn("    # LEAD-CP\n    connection-pool: # N-CP\n      max-idle-conns-per-host: 8 # N-IDLE\n", self.text())
        self.assert_fixed_point(sites=True)


OPENAI_SOURCE = ('port: 8317\nopenai-compatibility:\n  - name: "syn"\n    base-url: "https://old.invalid/v1"\n'
                 "    priority: 3 # N-PRIO\n"
                 '    headers: # N-HDR\n      X-Route: "a" # N-ROUTE\n'
                 "    request-scoped-errors: # N-RSE\n      # WHOLE-LINE\n      - status: 418 # N-418\n        match:\n"
                 '          - "teapot" # N-TEAPOT\n        action: "continue"\n'
                 '    api-key-entries:\n      - api-key: "synthetic-oa-key"\n'
                 '    models: # N-LIST\n      - name: "gpt-8.0-legacy" # N-MODEL\n        alias: ""\n')


class ReconcileKeepsInlineNotesTests(Base):
    NOTES = ("N-PRIO", "N-HDR", "N-ROUTE", "N-RSE", "WHOLE-LINE", "N-418", "N-TEAPOT", "N-LIST", "N-MODEL")

    def test_notes_inside_a_rewritten_rules_block_are_kept(self):
        self.source(OPENAI_SOURCE)
        self.assertEqual(self.run_main(), 0)
        text = self.text()
        for note in self.NOTES:
            self.assertEqual(text.count(note), 1, note)
        document = yaml.safe_load(text)[core.SECTION_OPENAI][0]
        self.assertIn({"status": 418, "match": ["teapot"], "action": "continue"}, document["request-scoped-errors"])
        self.assert_fixed_point()

    def test_notes_inside_a_rewritten_models_block_are_kept(self):
        self.source(OPENAI_SOURCE)
        self.assertEqual(self.run_main("--update-all"), 0)
        text = self.text()
        for note in self.NOTES:
            self.assertEqual(text.count(note), 1, note)
        self.assertTrue(any(line.strip().startswith("models:") and line.endswith("# N-LIST")
                            for line in text.split("\n")), text)
        self.assert_fixed_point("--update-all")

    def test_hash_inside_a_value_is_not_mistaken_for_a_note(self):
        self.source('port: 8317\nopenai-compatibility:\n  - name: "syn"\n    base-url: "https://old.invalid/v1"\n'
                    '    priority: 3\n    disabled: true # N-OFF\n'
                    '    request-scoped-errors: [{status: 418, match: ["tea#pot"], action: "continue"}] # N-FLOW\n'
                    '    api-key-entries:\n      - api-key: "synthetic-oa-key"\n' + MODELS)
        self.assertEqual(self.run_main(), 0)
        text = self.text()
        self.assertEqual(text.count("N-OFF"), 1)
        self.assertEqual(text.count("N-FLOW"), 1)
        self.assertEqual(text.count("pot"), 1, text)
        document = yaml.safe_load(text)[core.SECTION_OPENAI][0]
        self.assertIn({"status": 418, "match": ["tea#pot"], "action": "continue"}, document["request-scoped-errors"])
        self.assert_fixed_point()


class BlockScalarContentStaysInItsFieldTests(Base):
    def test_blank_and_hash_lines_inside_a_block_scalar_are_content(self):
        lines = ['  - api-key: "synthetic-key"', "    request-scoped-errors:", "      - status: 418",
                 "        match:", "          - |", "            line1", "", "            # line2 is content", "",
                 "    # note for weight", "    weight: 1"]
        blocks = core._parse_entry_blocks(lines, 0, len(lines))[1]
        self.assertEqual([name for name, _block in blocks], ["api-key", "request-scoped-errors", None, "weight"])
        self.assertEqual(blocks[1][1], lines[1:8])
        self.assertEqual(blocks[2][1], ["    # note for weight"])

    def test_real_comment_after_a_block_scalar_is_still_a_comment(self):
        lines = ['  - api-key: "synthetic-key"', "    headers:", "      X-Note: >-", "        folded", "        # content",
                 "    # note for weight", "    weight: 1"]
        blocks = core._parse_entry_blocks(lines, 0, len(lines))[1]
        self.assertEqual([name for name, _block in blocks], ["api-key", "headers", None, "weight"])
        self.assertEqual(blocks[1][1], lines[1:5])

    def test_rule_with_such_a_keyword_survives_a_rebuild_unchanged(self):
        self.source(HEAD + "    headers:\n" + STALE
                    + "    request-scoped-errors:\n      - status: 418\n        action: \"continue\"\n        match:\n"
                      "          - |\n            line1\n\n            # line2 is content\n" + MODELS)
        self.assertEqual(self.run_main(), 0)
        self.assertIn({"status": 418, "action": "continue", "match": ["line1\n\n# line2 is content\n"]},
                      self.old()["request-scoped-errors"])
        self.assert_fixed_point()


def reopen(field_lines, **kwargs):
    """把 excluded-models 的一种写法放进一个条目里跑入口修复；返回 (该字段处的输出行, 统计, 告警)。"""
    lines = (['codex-api-key:', '  - api-key: "synthetic-key"', '    base-url: "https://fixture.invalid/v1"']
             + field_lines + ["    priority: 1"])
    stats, warned = {}, []
    with unittest.mock.patch.object(core, "warn", side_effect=lambda *parts, **_kw: warned.append(" ".join(map(str, parts)))):
        out = core.apply_generation_source_policy(lines, stats=stats, **kwargs)
    return out[3:-1], stats, warned, yaml.safe_load("\n".join(out))["codex-api-key"][0]


class InlineExclusionListEdgeCasesTests(unittest.TestCase):
    def test_bracket_inside_the_trailing_note_does_not_hide_the_wildcard_or_lose_the_note(self):
        out, stats, warned, entry = reopen(['    excluded-models: ["*"] # see [ticket 12]'])
        self.assertEqual(out, ["    # see [ticket 12]"])
        self.assertNotIn("excluded-models", entry)
        self.assertEqual((stats["disabled"], stats["reopened"]), (1, 1))
        self.assertEqual(warned, [])
        out, _stats, _warned, entry = reopen(['    excluded-models: ["*", "m-a"] # see [a, b]'])
        self.assertEqual(out, ['    excluded-models: ["m-a"] # see [a, b]'])
        self.assertEqual(entry["excluded-models"], ["m-a"])

    def test_comma_or_bracket_inside_a_quoted_member_is_not_a_separator(self):
        for source, kept in (('["m,a", "*"]', '["m,a"]'), ("['*', 'it''s, fine']", "['it''s, fine']"),
                             ('["m[1]", "*", "a\\"b,c"]', '["m[1]", "a\\"b,c"]'), ('[ "*" , plain-name ]', "[plain-name]")):
            with self.subTest(source=source):
                before = yaml.safe_load(source)
                out, stats, warned, entry = reopen(["    excluded-models: " + source])
                self.assertEqual(out, ["    excluded-models: " + kept])
                self.assertEqual(entry["excluded-models"], [item for item in before if item != "*"])
                self.assertEqual(stats["reopened"], 1)
                self.assertEqual(warned, [])

    def test_list_without_the_wildcard_is_left_exactly_as_written(self):
        for source in ('["m,a", "b"] # keep [x]', '["a*", "*b"]', "[]"):
            with self.subTest(source=source):
                out, stats, warned, _entry = reopen(["    excluded-models: " + source])
                self.assertEqual(out, ["    excluded-models: " + source])
                self.assertEqual((stats["disabled"], stats["reopened"]), (0, 0))
                self.assertEqual(warned, [])

    def test_inline_list_spread_over_several_lines_is_left_alone_with_a_warning(self):
        field = ["    excluded-models: [", '      "*",   # paused', '      "m-a"', "    ]"]
        out, stats, warned, entry = reopen(field)
        self.assertEqual(out, field)
        self.assertEqual(entry["excluded-models"], ["*", "m-a"])
        self.assertEqual((stats["disabled"], stats["reopened"], stats["unrecognized"]), (1, 0, 1))
        self.assertEqual(len(warned), 1)
        self.assertIn("fixture.invalid", warned[0])
        self.assertIn("excluded-models", warned[0])
        self.assertNotIn("synthetic-key", warned[0])
        # 明确要求保持停用时不需要改写，也就不告警。
        out, stats, warned, _entry = reopen(field, keep_disabled=True)
        self.assertEqual((out, warned, stats["disabled"], stats["unrecognized"]), (field, [], 1, 0))

    def test_several_line_list_without_the_wildcard_is_silent(self):
        field = ["    excluded-models: [", '      "m-a"', "    ]"]
        out, stats, warned, _entry = reopen(field)
        self.assertEqual((out, warned, stats["disabled"]), (field, [], 0))

    def test_rewritten_output_is_stable(self):
        lines = ['codex-api-key:', '  - api-key: "synthetic-key"', '    excluded-models: ["m,a", "*"] # note [1]', "    priority: 1"]
        once = core.apply_generation_source_policy(lines)
        self.assertEqual(core.apply_generation_source_policy(once), once)


class ForkFieldStripKeepsNeighbouringNotesTests(unittest.TestCase):
    HEAD = ['codex-api-key:', '  - api-key: "synthetic-key"']

    def strip(self, body):
        out, removed = core.strip_fork_only_fields(self.HEAD + body)
        return out[len(self.HEAD):], removed

    def test_comment_after_a_one_line_field_is_not_part_of_it(self):
        cases = {
            "deeper comment": (["    native-responses: true", "      # note about priority", "    priority: 1"],
                               ["      # note about priority", "    priority: 1"]),
            "blank then deeper comment": (["    native-responses: true", "", "      # note about priority", "    priority: 1"],
                                          ["", "      # note about priority", "    priority: 1"]),
            "comment for the next entry": (["    native-responses: true", "     # next key: backup", '  - api-key: "synthetic-key-2"'],
                                           ["     # next key: backup", '  - api-key: "synthetic-key-2"']),
            "inline note on the field": (["    native-responses: false # off", "      # note", "    priority: 1"],
                                         ["      # note", "    priority: 1"]),
            "one-line flow value": (['    native-header-defaults: {X-A: "1"}', "      # note", "    priority: 1"],
                                    ["      # note", "    priority: 1"]),
        }
        for label, (body, expected) in cases.items():
            with self.subTest(layout=label):
                out, removed = self.strip(body)
                self.assertEqual(out, expected)
                self.assertEqual(sum(removed.values()), 1)

    def test_nested_block_still_goes_with_everything_inside_it(self):
        cases = {
            "markers and nested comments": ["    native-header-defaults:", '      X-A: "1"',
                                            "      # cpa-injector-native-default v1 x-a sha256=0", "    priority: 1"],
            "value on following lines": ["    native-websocket-route:", "", "      # inside", '      id: "r"', "    priority: 1"],
            "block scalar": ["    native-note: |", "      text", "", "      # still text", "    priority: 1"],
            "flow value over several lines": ["    native-header-defaults: {", '      X-A: "1",', '      X-B: "2"}', "    priority: 1"],
        }
        for label, body in cases.items():
            with self.subTest(layout=label):
                with unittest.mock.patch.object(core, "FORK_ONLY_ENTRY_FIELDS",
                                                set(core.FORK_ONLY_ENTRY_FIELDS) | {"native-note"}):
                    out, _removed = self.strip(body)
                self.assertEqual(out, ["    priority: 1"])


STALE_COMMENT_SOURCE = ('port: 8317\n# 调度说明：同档位按数组顺序轮转\n# 第二行原话\ncodex-api-key:\n'
                        '  - api-key: "synthetic-old-key"\n    base-url: "https://old.invalid/v1"\n    priority: 7\n'
                        "    headers:\n" + STALE + MODELS)


class ErrataAreAnnouncedOnlyWhenWrittenTests(Base):
    def announced(self):
        return [line for line in self.logged if "勘误" in line]

    def test_modes_that_freeze_comments_do_not_announce_an_erratum(self):
        for flags in (("--probe-all", "--preserve-unselected"), ("--update-all", "--no-fix-comments"),
                      ("--preserve-unselected",)):
            with self.subTest(flags=flags):
                self.source(STALE_COMMENT_SOURCE)
                self.logged.clear()
                self.assertEqual(self.run_main(*flags), 0)
                self.assertNotIn(core.ERRATUM_SENTINEL, self.text())
                self.assertEqual(self.announced(), [])

    def test_announced_erratum_is_written(self):
        self.source(STALE_COMMENT_SOURCE)
        self.assertEqual(self.run_main("--update-all"), 0)
        self.assertEqual(self.text().count(core.ERRATUM_SENTINEL), 1)
        self.assertTrue(any("注释勘误: 将追加 1 处" in line for line in self.logged), self.logged)
        self.assertTrue(any("[勘误] 已为 1 处" in line for line in self.logged), self.logged)
        unchanged, logged = self.rerun_on_own_output("--update-all")
        self.assertTrue(unchanged)
        self.assertEqual([line for line in logged if "勘误" in line], [])

    def test_plan_built_without_comment_fixes_counts_no_errata(self):
        lines = STALE_COMMENT_SOURCE.split("\n")
        self.assertEqual(core.build_plan(lines, [], {}, {}, True).errata, 1)
        self.assertEqual(core.build_plan(lines, [], {}, {}, True, fix_comments=False).errata, 0)

    def test_model_name_convergence_is_announced_only_when_it_is_carried_out(self):
        source = (HEAD + "    headers:\n" + STALE
                  + '    models:\n      - name: "gpt-8.0-legacy"\n        alias: ""\n'
                    '      - name: "gpt-8-0-legacy"\n        alias: ""\n')
        for flags, done in ((("--probe-all", "--no-update-existing"), False),
                            (("--update-all", "--no-update-existing"), False),
                            (("--update-all",), True)):
            with self.subTest(flags=flags):
                self.source(source)
                self.logged.clear()
                self.assertEqual(self.run_main(*flags), 0)
                names = [model["name"] for model in self.old()["models"]]
                self.assertEqual(names, ["gpt-8.0-legacy"] if done else ["gpt-8.0-legacy", "gpt-8-0-legacy"])
                self.assertEqual(any("模型名收敛" in line for line in self.logged), done, self.logged)


if __name__ == "__main__":
    unittest.main()
