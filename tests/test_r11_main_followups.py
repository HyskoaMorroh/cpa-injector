"""主模块四处行为的回归：带锚点的条目也能按声明落属性、键名写错的禁探名单不放行检测、
引用被展开后的产物再跑一遍不动、冷却规则的备注留在它原来那条规则上。

每个用例对应一个用合成数据复现过的问题：
  1. 条目和别处有 YAML 锚点 / 引用关系、站点声明了 headers、request-scoped-errors 或
     native-header-defaults、又带了 --no-update-existing：声明的属性没有任何一处去落，自检拒绝写出；
  2. 声明文件里把 global.probe-deny 写成 probe_deny：名单里的站照常被检测；
  3. 最后一处跨条目引用被展开之后，对产物再跑一遍又改写了一次并报告「更新既有条目」
     （冷却规则的一行写法读不出来；Claude 段的指纹档和 cloak.mode 第一遍没有落）；
  4. 与权威规则同状态码同动作的自定义冷却规则，备注被挂到权威规则上。
全部为合成数据。所有传输入口都打了桩，任何真实网络调用都会让测试失败。
"""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fixture_directories import write_directories
import cpa_account_injector as core
import test_native_default_provenance as provenance
import test_r8_text_rewrite as rewrite
import test_r9_main_integration as integ

OLD_HOST = rewrite.OLD_HOST
STALE, HEAD, MODELS = rewrite.STALE, rewrite.HEAD, rewrite.MODELS
PROXY = rewrite.PROXY
STALE_HEADERS = {"user-agent": "synthetic-stale-client/0.0.1"}
ANCHORED = ("    priority: &p 7\n", "    priority: *p\n")


# ---------------------------------------------------------------------------
# 1. 带跨条目锚点的条目 + 声明的 headers / 冷却规则 + --no-update-existing
# ---------------------------------------------------------------------------

class AnchoredEntryDeclaredPropsWithoutUpdateTests(rewrite.Base):
    """--no-update-existing 只是不往既有条目里灌通用默认值；声明里写了的属性照样要落。"""

    CUSTOM_RULES = [{"status": 418, "match": ["teapot"], "action": "continue"}]

    def run_declared(self, props):
        self.source(rewrite.two_entries(*ANCHORED))
        self.declare_site(section={"mode": "append", "props": props})
        self.logged.clear()
        return self.run_main("--no-update-existing", sites=True)

    def test_declared_headers_and_rules_reach_the_anchored_entry(self):
        for props in ({"headers": {"X-Declared": "1"}}, {"request-scoped-errors": []},
                      {"request-scoped-errors": self.CUSTOM_RULES},
                      {"headers": {"X-Declared": "1"}, "request-scoped-errors": self.CUSTOM_RULES}):
            with self.subTest(props=sorted(props)):
                if self.output.exists():
                    self.output.unlink()
                self.assertEqual(self.run_declared(props), 0, self.logged)
                entries = self.entries()
                for name, wanted in props.items():
                    self.assertEqual(entries["synthetic-old-key"][name], wanted)
                text = self.text()
                # 锚点和引用都还在：声明的字段是按字段替换的，没有重写整个条目。
                self.assertIn("    priority: &p 7\n", text)
                self.assertIn("    priority: *p\n", text)
                # 另一个站没有声明：--no-update-existing 下它的请求头和规则一个字都不动。
                self.assertEqual(entries["synthetic-b"]["headers"], STALE_HEADERS)
                self.assertNotIn("request-scoped-errors", entries["synthetic-b"])
                self.assert_fixed_point("--no-update-existing", sites=True)

    def test_fields_the_declaration_does_not_mention_get_no_generic_defaults(self):
        # 只声明了请求头：冷却规则没有声明，--no-update-existing 下不能顺手补一份通用规则。
        self.assertEqual(self.run_declared({"headers": {"X-Declared": "1"}}), 0, self.logged)
        self.assertNotIn("request-scoped-errors", self.entries()["synthetic-old-key"])
        # 只声明了规则：请求头保持源配置里的样子，不换成通用的客户端头。
        self.output.unlink()
        self.assertEqual(self.run_declared({"request-scoped-errors": self.CUSTOM_RULES}), 0, self.logged)
        self.assertEqual(self.entries()["synthetic-old-key"]["headers"], STALE_HEADERS)

    def test_anchored_entry_without_a_declaration_is_left_alone(self):
        self.source(rewrite.two_entries(*ANCHORED))
        self.assertEqual(self.run_main("--no-update-existing"), 0)
        entries = self.entries()
        for key in ("synthetic-old-key", "synthetic-b"):
            self.assertEqual(entries[key]["headers"], STALE_HEADERS)
            self.assertNotIn("request-scoped-errors", entries[key])
            self.assertEqual(entries[key]["priority"], 7)
        self.assertIn("    priority: &p 7\n", self.text())

    def test_same_declaration_on_a_plain_entry_gives_the_same_values(self):
        # 对照：没有锚点的同一份输入一直能生成；带锚点的条目落上去的值要和它一样。
        props = {"headers": {"X-Declared": "1"}, "request-scoped-errors": self.CUSTOM_RULES}
        self.assertEqual(self.run_declared(props), 0, self.logged)
        anchored = self.entries()["synthetic-old-key"]
        self.output.unlink()
        self.source(rewrite.two_entries("    priority: 7\n", "    priority: 7\n"))
        self.assertEqual(self.run_main("--no-update-existing", sites=True), 0)
        plain = self.entries()["synthetic-old-key"]
        for name in props:
            self.assertEqual(anchored[name], plain[name])

    def test_declared_headers_on_an_anchor_another_entry_still_uses_are_refused_by_name(self):
        # 请求头本身就是被别的站引用的锚点，而 --no-update-existing 下那个站的请求头不会被改写：
        # 照声明替换会让它的引用悬空。这种情形一直是拒绝的；要的是报错点名锚点，而不是一句
        # 看不出原因的「站点属性未按声明生效」。
        self.source(rewrite.two_entries("    priority: 7\n", "    priority: 6\n",
                                        a_headers="    headers: &sh\n" + STALE, b_headers="    headers: *sh\n"))
        self.declare_site(section={"mode": "append", "props": {"headers": {"X-Declared": "1"}}})
        message = self.failure("--no-update-existing", sites=True)
        self.assertIn("&sh", message)
        self.assertIn("锚点", message)
        self.assertNotIn("synthetic-old-key", message)


class AnchoredEntryDeclaredNativeDefaultsTests(unittest.TestCase):
    """原生目标：声明里明确写出的 native-header-defaults（含空表）同样要落到带锚点的条目上。
    运行时夹具是合成的，只做校验和复制，从不执行。"""

    setUp = provenance.NativeDefaultProvenanceTests.setUp
    run_main = provenance.NativeDefaultProvenanceTests.run_main

    def test_declared_map_reaches_the_anchored_entry_without_update_existing(self):
        entry = ('  - api-key: "%s"\n    base-url: "https://%s/v1"\n    priority: %s\n    native-responses: true\n'
                 "    headers:\n" + STALE + MODELS)
        for declared in ({"X-Declared": "1"}, {}):
            with self.subTest(declared=declared):
                self.config.write_text("port: 8317\ncodex-api-key:\n" + entry % ("synthetic-old-key", "fixture.invalid/team", "&p 7")
                                       + entry % ("synthetic-b", "two.invalid", "*p"), encoding="utf-8")
                self.accounts.write_text("https://new.invalid,synthetic-new-key,codex\n", encoding="utf-8")
                self.sites.write_text(yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
                    core.SECTION_CODEX: {"mode": "append", "props": {"native-header-defaults": declared}}}}]}),
                    encoding="utf-8")
                self.assertEqual(self.run_main("--no-update-existing", sites=True), 0)
                first = self.output.read_text(encoding="utf-8")
                entries = {item["api-key"]: item for item in yaml.safe_load(first)[core.SECTION_CODEX]}
                self.assertEqual(entries["synthetic-old-key"]["native-header-defaults"], declared)
                self.assertEqual(entries["synthetic-old-key"]["headers"], STALE_HEADERS)
                self.assertNotIn("native-header-defaults", entries["synthetic-b"])
                self.assertIn("    priority: &p 7\n", first)
                self.assertIn("    priority: *p\n", first)
                self.config.write_text(first, encoding="utf-8")
                self.assertEqual(self.run_main("--no-update-existing", sites=True), 0)
                self.assertEqual(self.output.read_text(encoding="utf-8"), first, "对自己的产物再跑一遍，内容变了")


# ---------------------------------------------------------------------------
# 2. 禁探名单的键写成 probe_deny
# ---------------------------------------------------------------------------

DENIED = "mydenied.fixture.invalid"
ALLOWED_URL, DENIED_URL = "https://allowed.fixture.invalid", "https://" + DENIED


def deny_file(key, extra=""):
    return "version: 1\nglobal:\n  %s:\n    - %s\n%ssites: []\n" % (key, DENIED, extra)


class MisspelledDenyKeyReadTests(unittest.TestCase):
    """读名单的两条路径（load_sites、read_probe_deny）对写错的键下同一个结论。"""

    STATE = ("SITE_SECTIONS", "ACTIVE_ALIAS_SUFFIXES", "ACTIVE_STRIPPABLE_SUFFIXES", "DERIVE_FIELDS", "SITES_SOURCE",
             "PROBE_ENABLED_HOSTS", "PROBE_DENY_EXTRA", "PROBE_ALL", "UPDATE_ENABLED_HOSTS", "PROBE_DENY_PROBLEM",
             "THINKING_LEVELS_ALLOWED")

    def setUp(self):
        saved = {name: getattr(core, name) for name in self.STATE}
        self.addCleanup(lambda: [setattr(core, name, value) for name, value in saved.items()])
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "sites.yaml")
        self.warned = []
        patcher = patch.object(core, "warn", side_effect=self.warned.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(core, "log")
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, text):
        Path(self.path).write_text(text, encoding="utf-8")

    def assert_names_the_key(self, problem):
        self.assertIn("probe_deny", problem)
        self.assertIn("probe-deny", problem)
        self.assertNotIn(DENIED, problem, "原因里不抄名单内容")

    def test_read_probe_deny_reports_the_list_as_unusable(self):
        self.write(deny_file("probe_deny"))
        hosts, problem = core.read_probe_deny(self.path)
        self.assertEqual(hosts, set())
        self.assert_names_the_key(problem)

    def test_load_sites_records_the_same_problem_and_still_warns(self):
        self.write(deny_file("probe_deny"))
        core.load_sites(self.path, {})
        self.assert_names_the_key(core.PROBE_DENY_PROBLEM)
        self.assertEqual(core.PROBE_DENY_PROBLEM, core.read_probe_deny(self.path)[1])
        self.assertEqual(len([line for line in self.warned if "probe_deny" in line and "没有生效" in line]), 1,
                         self.warned)

    def test_a_correct_key_next_to_the_misspelled_one_does_not_rescue_the_list(self):
        # 两种写法并存：写错的那一份里的站仍然没有进名单，名单还是不完整。
        self.write(deny_file("probe_deny", extra="  probe-deny:\n    - other.fixture.invalid\n"))
        self.assert_names_the_key(core.read_probe_deny(self.path)[1])
        core.load_sites(self.path, {})
        self.assert_names_the_key(core.PROBE_DENY_PROBLEM)

    def test_correct_key_and_unrelated_keys_are_not_a_problem(self):
        for text in (deny_file("probe-deny"), deny_file("probe-deny", extra="  my_remark: kept\n"),
                     "version: 1\nglobal:\n  derive_fields: true\nsites: []\n", "version: 1\nsites: []\n"):
            with self.subTest(text=text):
                self.write(text)
                hosts, problem = core.read_probe_deny(self.path)
                self.assertEqual(problem, "")
                self.assertEqual(hosts, {DENIED} if "probe-deny" in text else set())
                core.load_sites(self.path, {})
                self.assertEqual(core.PROBE_DENY_PROBLEM, "")

    def test_evidence_reuse_and_pairing_take_the_unreadable_list_path(self):
        self.write(deny_file("probe_deny"))
        base = dict(verify_client=None, client_evidence=None, probe=False, probe_all=False, probe_site=None,
                    sites=self.path, offline=False, dry_run=False)
        for given, said in (({"client_evidence": "evidence.json"}, "没有复用"),
                            ({"verify_client": "synthetic-client"}, "配对验证未执行")):
            with self.subTest(given=sorted(given)):
                del self.warned[:]
                core._refresh_probe_deny(SimpleNamespace(**{**base, **given}))
                self.assert_names_the_key(core.PROBE_DENY_PROBLEM)
                self.assertEqual(len(self.warned), 1, self.warned)
                self.assertIn(said, self.warned[0])
                self.assertNotIn(DENIED, self.warned[0])


class MisspelledDenyKeyThroughMainTests(integ.ProbeHarness):
    """经 core.main 全流程：名单的键写错时，这次运行不向任何站发检测请求，配置照常生成。"""

    RUN = ("--no-contracts", "--no-vendor-sources")

    def setUp(self):
        super().setUp()
        self.claude_source(ALLOWED_URL, DENIED_URL)
        self.answers = {ALLOWED_URL: ["claude-synthetic-1"], DENIED_URL: ["claude-synthetic-1"]}

    def run_probe(self, *extra):
        del self.probed[:]
        if self.output.exists():
            self.output.unlink()
        return self.run_main(*extra, *self.RUN)

    def assert_nothing_probed_and_said_why(self):
        self.assertEqual(self.probed, [], "键名写错的名单不能当成空名单放行")
        said = [line for line in self.warnings if "probe_deny" in line and "未执行" in line]
        self.assertEqual(len(said), 1, self.warnings)
        self.assertIn("probe-deny", said[0])
        # 说明里只点键名，不抄名单内容。
        for line in self.warnings:
            if "probe_deny" in line:
                self.assertNotIn(DENIED, line)
        # 配置照常生成：两个站的条目都还在。
        self.assertEqual(self.claude_urls(), [ALLOWED_URL, DENIED_URL])

    def test_probe_all_probes_nobody_with_declarations_on_or_off(self):
        self.sites.write_text(deny_file("probe_deny"), encoding="utf-8")
        for extra in (("--sites", str(self.sites)), ("--no-sites", "--sites", str(self.sites))):
            with self.subTest(extra=extra[0]):
                self.assertEqual(self.run_probe(*extra, "--probe-all"), 2)
                self.assertEqual(self.probed, [])
                self.assertFalse(self.output.exists())
                self.assertTrue(any("已停用" in x for x in self.warnings))

    def test_default_declaration_file_with_declarations_switched_off(self):
        (self.base / core.SITES_FILE_NAME).write_text(deny_file("probe_deny"), encoding="utf-8")
        self.assertEqual(self.run_probe("--no-sites", "--probe-site", "allowed.fixture.invalid"), 0)
        self.assert_nothing_probed_and_said_why()

    def test_probe_site_is_refused_the_same_way(self):
        self.sites.write_text(deny_file("probe_deny"), encoding="utf-8")
        for extra in (("--sites", str(self.sites)), ("--no-sites", "--sites", str(self.sites))):
            with self.subTest(extra=extra[0]):
                self.assertEqual(self.run_probe(*extra, "--probe-site", "allowed.fixture.invalid"), 0)
                self.assert_nothing_probed_and_said_why()

    def test_correct_list_allows_the_explicitly_selected_site(self):
        # 对照：键名写对时只拦名单里的站。
        self.sites.write_text(deny_file("probe-deny"), encoding="utf-8")
        for extra in (("--sites", str(self.sites)), ("--no-sites", "--sites", str(self.sites))):
            with self.subTest(extra=extra[0]):
                self.assertEqual(self.run_probe(*extra, "--probe-site", "allowed.fixture.invalid"), 0)
                self.assertEqual(sorted({target["origin"] for target in self.probed}), [ALLOWED_URL])

    def test_plain_generation_is_not_refused_and_keeps_the_spelling_warning(self):
        self.sites.write_text(deny_file("probe_deny"), encoding="utf-8")
        self.assertEqual(self.run_probe("--sites", str(self.sites)), 0)
        self.assertEqual(self.probed, [])
        self.assertEqual(len([line for line in self.warnings if "probe_deny" in line and "没有生效" in line]), 1,
                         self.warnings)
        self.assertEqual([line for line in self.warnings if "未执行" in line], [])
        self.assertEqual(self.claude_urls(), [ALLOWED_URL, DENIED_URL])


class MisspelledDenyKeyEvidenceReuseTests(integ.EvidenceReuseThroughMainTests):
    """经 core.main 复用已签名的配对证据：名单的键写错时证据不复用（它可能来自名单里的站）。"""

    # 只借那个类的夹具；它自己的用例在原文件里跑，这里不重复。
    test_evidence_is_reused_when_the_site_is_not_listed = None
    test_evidence_of_a_listed_site_is_not_reused_with_declarations_switched_off = None
    test_default_declaration_file_is_honoured_with_declarations_switched_off = None
    test_unreadable_list_stops_reuse_and_the_reason_is_said_once = None

    def test_evidence_is_not_reused_while_the_deny_key_is_misspelled(self):
        self.sites.write_text("version: 1\nglobal:\n  probe_deny:\n    - fixture.invalid\nsites: []\n", encoding="utf-8")
        for extra in (("--no-sites", "--sites", str(self.sites)), ("--sites", str(self.sites))):
            with self.subTest(extra=extra[0]):
                self.assertEqual(self.run_main(*extra, *self.evidence), 0)
                self.assertFalse(self.reused())
                about_list = [line for line in self.warnings if "自定义禁探名单读不出来" in line]
                self.assertEqual(len(about_list), 1, self.warnings)
                self.assertIn("probe_deny", about_list[0])
                self.assertIn("没有复用", about_list[0])
                self.assertIn("自定义禁探名单读不出来", self.evidence_line())
                for line in (*about_list, self.evidence_line()):
                    self.assertNotIn(self.fx.key, line)

    def test_the_same_file_with_the_key_spelled_right_only_blocks_the_listed_site(self):
        # 对照：键名写对、名单里是别的站时，证据照常复用。
        self.sites.write_text("version: 1\nglobal:\n  probe-deny:\n    - other.fixture.invalid\nsites: []\n",
                              encoding="utf-8")
        self.assertEqual(self.run_main("--no-sites", "--sites", str(self.sites), *self.evidence), 0)
        self.assertTrue(self.reused())


# ---------------------------------------------------------------------------
# 3. 引用被展开之后，产物就是不动点
# ---------------------------------------------------------------------------

def canonical_entry(rules_line):
    """请求头已是权威值的一条 codex 条目；冷却规则那一段由调用方给出。"""
    headers = "".join("      %s: %s\n" % (name, core.yaml_dq(value))
                      for name, value in core.SECTION_HEADERS[core.SECTION_CODEX])
    text = ('  - api-key: "synthetic-old-key"\n    base-url: "https://old.invalid/v1"\n    priority: 7\n'
            "    headers:\n" + headers + rules_line + MODELS)
    lines = text.rstrip("\n").split("\n")
    return core._parse_entry_blocks(lines, 0, len(lines))[1]


def update_reasons(blocks):
    result = core.compute_entry_update(core.SECTION_CODEX, OLD_HOST, blocks, 7, [], freeze_models=True)
    return None if result is None else result[1]


class RulesWrittenInAnotherStyleTests(unittest.TestCase):
    """冷却规则是否齐全按取值判断：一行写法、流式写法与块式写法取值相同就不算不一致。"""

    def test_rules_on_one_line_with_the_authoritative_values_need_no_update(self):
        rules = core.cooldown_rules_value()
        for label, line in (
                ("json", "    request-scoped-errors: " + json.dumps(rules, ensure_ascii=False) + "\n"),
                ("flow with a note", "    request-scoped-errors: " + json.dumps(rules, ensure_ascii=False) + " # N-RULES\n"),
                ("eight spaces", "    request-scoped-errors:\n" + "".join(
                    "        - status: %d\n          match: %s\n          action: %s\n"
                    % (rule["status"], json.dumps(rule["match"], ensure_ascii=False), rule["action"]) for rule in rules))):
            with self.subTest(style=label):
                self.assertIsNone(update_reasons(canonical_entry(line)))

    def test_one_line_rules_with_an_extra_custom_rule_need_no_update(self):
        rules = core.cooldown_rules_value() + [{"status": 418, "match": ["teapot"], "action": "continue"}]
        self.assertIsNone(update_reasons(canonical_entry(
            "    request-scoped-errors: " + json.dumps(rules, ensure_ascii=False) + "\n")))

    def test_one_line_rules_that_really_lack_something_are_still_reported(self):
        complete = core.cooldown_rules_value()
        fewer_keywords = [dict(rule) for rule in complete]
        fewer_keywords[0] = dict(fewer_keywords[0], match=fewer_keywords[0]["match"][:1])
        other_action = [dict(rule) for rule in complete]
        other_action[0] = dict(other_action[0], action="stop")
        for label, rules in (("a rule is missing", complete[1:]), ("keywords are missing", fewer_keywords),
                             ("another action", other_action), ("empty", []),
                             ("not rules at all", ["synthetic"]), ("status as text", [
                                 dict(rule, status=str(rule["status"])) for rule in complete])):
            with self.subTest(case=label):
                reasons = update_reasons(canonical_entry(
                    "    request-scoped-errors: " + json.dumps(rules, ensure_ascii=False) + "\n"))
                self.assertIsNotNone(reasons)
                self.assertTrue(any(reason.startswith("request-scoped-errors: 与最新规则不一致") for reason in reasons),
                                reasons)

    def test_block_style_rules_are_judged_as_before(self):
        block = "".join(line + "\n" for line in core.render_cooldown_rules())
        self.assertIsNone(update_reasons(canonical_entry(block)))
        without_last_rule = block[:block.rindex("      - status:")]
        self.assertTrue(any(reason.startswith("request-scoped-errors: 与最新规则不一致")
                            for reason in update_reasons(canonical_entry(without_last_rule))))


class ProductIsAFixedPointOnceReferencesAreExpandedTests(rewrite.Base):
    """第一次运行把跨条目引用展开之后，产物拿来再跑一遍：一个字节不变，也不报告任何更新。"""

    def assert_no_references_left(self, *names):
        text = self.text()
        for name in names:
            self.assertNotIn("&" + name, text)
            self.assertNotIn("*" + name, text)

    def test_shared_weight_anchor_expanded_by_the_reopening(self):
        write_directories(self.config,
                          (core.SECTION_CODEX, "https://old.invalid/v1", "synthetic-old-key", ["gpt-8.0-legacy"]),
                          (core.SECTION_CODEX, "https://two.invalid/v1", "synthetic-b", ["gpt-8.0-legacy"]))
        self.source(rewrite.two_entries("    priority: 7\n    weight: &w 0\n", "    priority: 6\n    weight: *w\n"))
        self.assertEqual(self.run_main("--preserve-unselected", "--unsuppress"), 0)
        entries = self.entries()
        self.assertEqual([entries[key]["weight"] for key in ("synthetic-old-key", "synthetic-b")], [1, 1])
        self.assert_no_references_left("w")
        for key in ("synthetic-old-key", "synthetic-b"):
            for rule in core.cooldown_rules_value():
                self.assertIn(rule, entries[key]["request-scoped-errors"])
        self.assert_fixed_point("--preserve-unselected")

    def test_alias_to_a_top_level_value_replaced_by_the_declared_one(self):
        # 顶层定义锚点、只有这一个条目引用它，站点声明给了另一个值：引用被换成声明值之后，
        # 文件里再没有指向这个条目的引用，下一次运行它就是普通条目。
        self.source(rewrite.two_entries("    priority: 7\n    proxy-url: *px\n", "    priority: 6\n",
                                        top='x-shared-proxy: &px "socks5://127.0.0.1:9"\n'))
        self.declare_site(section={"mode": "append", "props": {"proxy-url": PROXY}})
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        self.assertEqual(self.entries()["synthetic-old-key"]["proxy-url"], PROXY)
        self.assertNotIn("*px", self.text())
        self.assert_fixed_point("--preserve-unselected", sites=True)

    def test_fixed_point_holds_for_the_other_run_modes_too(self):
        for flags in (("--no-unsuppress",), ("--no-update-existing",)):
            with self.subTest(flags=flags):
                if self.output.exists():
                    self.output.unlink()
                self.source(rewrite.two_entries("    priority: 7\n    proxy-url: *px\n", "    priority: 6\n",
                                                top='x-shared-proxy: &px "socks5://127.0.0.1:9"\n'))
                self.declare_site(section={"mode": "append", "props": {"proxy-url": PROXY}})
                self.assertEqual(self.run_main("--preserve-unselected", *flags, sites=True), 0)
                self.assertEqual(self.entries()["synthetic-old-key"]["proxy-url"], PROXY)
                self.assert_fixed_point("--preserve-unselected", *flags, sites=True)


def claude_entries(a_extra, b_extra, top=""):
    """claude 段的两条条目（两个站），请求头过时；a_extra / b_extra 插在 base-url 之后。"""
    entry = ('  - api-key: "%s"\n    base-url: "https://%s"\n%s    headers:\n'
             '      user-agent: "synthetic-stale-client/0.0.1"\n' + rewrite.CLAUDE_MODELS)
    return ("port: 8317\n" + top + "claude-api-key:\n" + entry % ("synthetic-old-key", OLD_HOST, a_extra)
            + entry % ("synthetic-b", "two.invalid", b_extra))


class ClaudeEntriesWithReferencesGetTheirManagedSettingsTests(rewrite.Base):
    """Claude 段多两项受管参数（指纹档、cloak.mode）。条目带跨条目引用时主模块不重建它，
    这两项要由对账阶段落 —— 否则引用一被展开，下一次运行又把同一个条目改写一遍。"""

    def claude_all(self):
        document = yaml.safe_load(self.text())
        return {entry["api-key"]: entry for entry in document[core.SECTION_CLAUDE]}

    def assert_managed(self, entry, **other_cloak):
        self.assertEqual(entry["fingerprint-profile"], core.CLAUDE_FINGERPRINT_PROFILE)
        self.assertEqual(entry["cloak"], {"mode": core.CLAUDE_CLOAK_MODE, **other_cloak})

    def test_product_is_a_fixed_point_once_the_shared_weight_anchor_is_expanded(self):
        write_directories(self.config,
                          (core.SECTION_CLAUDE, "https://old.invalid", "synthetic-old-key", ["claude-opus-8-0"]),
                          (core.SECTION_CLAUDE, "https://two.invalid", "synthetic-b", ["claude-opus-8-0"]))
        self.source(claude_entries("    priority: 7\n    weight: &w 0\n", "    priority: 6\n    weight: *w\n"))
        self.assertEqual(self.run_main("--preserve-unselected", "--unsuppress"), 0)
        for entry in self.claude_all().values():
            self.assert_managed(entry)
            self.assertEqual(entry["weight"], 1)
        self.assert_fixed_point("--preserve-unselected")

    def test_entry_whose_anchor_stays_gets_the_settings_and_keeps_the_anchor(self):
        self.source(claude_entries("    priority: &p 7\n    cloak: # N-CLOAK\n      mode: never # N-MODE\n"
                                   "      strict-mode: true # N-STRICT\n", "    priority: *p\n"))
        self.assertEqual(self.run_main("--preserve-unselected"), 0)
        entries = self.claude_all()
        self.assert_managed(entries["synthetic-old-key"], **{"strict-mode": True})
        self.assert_managed(entries["synthetic-b"])
        text = self.text()
        self.assertIn("    priority: &p 7\n", text)
        self.assertIn("    priority: *p\n", text)
        for note in ("N-CLOAK", "N-MODE", "N-STRICT"):
            self.assertEqual(text.count(note), 1, note)
        self.assert_fixed_point("--preserve-unselected")

    def test_settings_that_are_already_right_are_not_rewritten(self):
        cloak = "    cloak:\n      mode: %s # N-MODE\n      strict-mode: true\n" % core.CLAUDE_CLOAK_MODE
        self.source(claude_entries("    priority: &p 7\n    fingerprint-profile: %s # N-FP\n" % core.CLAUDE_FINGERPRINT_PROFILE
                                   + cloak, "    priority: *p\n"))
        self.assertEqual(self.run_main("--preserve-unselected"), 0)
        text = self.text()
        self.assertIn("    fingerprint-profile: %s # N-FP\n" % core.CLAUDE_FINGERPRINT_PROFILE, text)
        self.assertIn(cloak, text)

    def test_declared_values_win_over_the_defaults(self):
        self.source(claude_entries("    priority: &p 7\n", "    priority: *p\n"))
        self.sites.write_text(yaml.safe_dump({"version": 1, "sites": [{"host": OLD_HOST, "sections": {
            core.SECTION_CLAUDE: {"mode": "append", "props": {"fingerprint-profile": "oauth-cli",
                                                               "cloak": {"mode": "never"}}}}}]}), encoding="utf-8")
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        entries = self.claude_all()
        self.assertEqual(entries["synthetic-old-key"]["fingerprint-profile"], "oauth-cli")
        self.assertEqual(entries["synthetic-old-key"]["cloak"], {"mode": "never"})
        self.assert_managed(entries["synthetic-b"])
        self.assert_fixed_point("--preserve-unselected", sites=True)

    def test_no_update_existing_leaves_these_settings_alone(self):
        self.source(claude_entries("    priority: &p 7\n    cloak:\n      mode: never\n", "    priority: *p\n"))
        self.assertEqual(self.run_main("--no-update-existing"), 0)
        entries = self.claude_all()
        self.assertEqual(entries["synthetic-old-key"]["cloak"], {"mode": "never"})
        self.assertNotIn("fingerprint-profile", entries["synthetic-old-key"])
        self.assertNotIn("cloak", entries["synthetic-b"])


# ---------------------------------------------------------------------------
# 4. 冷却规则的备注留在它原来那条规则上
# ---------------------------------------------------------------------------

STATUS, KEYWORDS, ACTION = core.COOLDOWN_RULES[0]


def rule_lines(status, keywords, action, notes=("", "", "", "")):
    """一条块式规则的行；notes 依次是 status 行、match 行、各关键词行（共用）、action 行的备注。"""
    def tail(index):
        return " # " + notes[index] if notes[index] else ""
    return (["      - status: %d%s" % (status, tail(0)), "        match:" + tail(1)]
            + ['          - "%s"%s' % (keyword, tail(2)) for keyword in keywords]
            + ['        action: "%s"%s' % (action, tail(3))])


class RuleNotesFollowTheRuleTests(unittest.TestCase):
    AUTHORITATIVE = rule_lines(STATUS, KEYWORDS, ACTION)

    def carried(self, old_rules, new_rules):
        return core._carry_inline_notes(["    request-scoped-errors:"] + old_rules,
                                        ["    request-scoped-errors:"] + new_rules)

    def test_custom_rule_sharing_status_and_action_with_the_authoritative_one_keeps_its_notes(self):
        custom_noted = rule_lines(STATUS, ["operator-keyword"], ACTION, ("N-ST", "N-MATCH", "N-KW", "N-ACT"))
        custom_plain = rule_lines(STATUS, ["operator-keyword"], ACTION)
        result = self.carried(custom_noted, self.AUTHORITATIVE + custom_plain)
        self.assertEqual(result, ["    request-scoped-errors:"] + self.AUTHORITATIVE + custom_noted)

    def test_custom_rule_is_found_whatever_the_quoting_or_keyword_order(self):
        old = ["      - status: %d # N-ST" % STATUS, "        match:", '          - "b-word" # N-B',
               '          - "a-word" # N-A', '        action: "%s"' % ACTION]
        new_custom = ["      - status: %d" % STATUS, "        match:", "          - b-word", "          - a-word",
                      "        action: %s" % ACTION]
        result = self.carried(old, self.AUTHORITATIVE + new_custom)
        self.assertEqual(result[1:1 + len(self.AUTHORITATIVE)], self.AUTHORITATIVE)
        self.assertEqual(result[1 + len(self.AUTHORITATIVE):],
                         ["      - status: %d # N-ST" % STATUS, "        match:", "          - b-word # N-B",
                          "          - a-word # N-A", "        action: %s" % ACTION])

    def test_older_authoritative_rule_with_fewer_keywords_hands_its_notes_to_the_current_one(self):
        # 本工具早先版本生成的规则关键词更少：它就是现在这条权威规则的前身，备注跟过去。
        older = rule_lines(STATUS, KEYWORDS[:2], ACTION, ("N-ST", "", "N-KW", "N-ACT"))
        custom = rule_lines(STATUS, ["operator-keyword"], ACTION, ("N-CUSTOM", "", "", ""))
        result = self.carried(older + custom, self.AUTHORITATIVE + rule_lines(STATUS, ["operator-keyword"], ACTION))
        expected_first = rule_lines(STATUS, KEYWORDS, ACTION, ("N-ST", "", "", "N-ACT"))
        expected_first[2] += " # N-KW"
        expected_first[3] += " # N-KW"
        self.assertEqual(result, ["    request-scoped-errors:"] + expected_first + custom)

    def test_exact_match_is_not_taken_away_by_an_earlier_rule_that_only_overlaps(self):
        # 旧块里先出现一条只有部分关键词相同的规则，后面才是与新块逐项相同的那条。
        partial = rule_lines(418, ["teapot", "kettle"], "continue", ("N-PARTIAL", "", "", ""))
        exact = rule_lines(418, ["teapot"], "continue", ("N-EXACT", "", "", ""))
        new = rule_lines(418, ["teapot"], "continue") + rule_lines(418, ["kettle", "mug"], "continue")
        result = self.carried(partial + exact, new)
        self.assertEqual(result[1], "      - status: 418 # N-EXACT")
        self.assertEqual(result[1 + len(exact)], "      - status: 418 # N-PARTIAL")

    def test_rule_with_no_counterpart_becomes_a_comment_at_the_top_of_the_block(self):
        # 状态码和动作相同、关键词一个都不同：不是同一条规则，备注不能挂上去。
        gone = rule_lines(STATUS, ["operator-keyword"], ACTION, ("N-ST", "", "N-KW", ""))
        result = self.carried(gone, self.AUTHORITATIVE)
        self.assertEqual(result, ["    request-scoped-errors:", "      # N-ST", "      # N-KW"] + self.AUTHORITATIVE)

    def test_rules_without_keywords_are_still_paired_by_status_and_action(self):
        old = ["      - status: 418 # N-ST", '        action: "continue" # N-ACT']
        new = ["      - status: 403", "        action: continue", "      - status: 418", "        action: continue"]
        self.assertEqual(self.carried(old, new), ["    request-scoped-errors:", "      - status: 403",
                                                  "        action: continue", "      - status: 418 # N-ST",
                                                  "        action: continue # N-ACT"])

    def test_two_custom_rules_with_the_same_status_and_action_each_keep_their_own(self):
        first = rule_lines(418, ["teapot-a"], "continue", ("", "", "N-A", ""))
        second = rule_lines(418, ["teapot-b"], "continue", ("", "", "N-B", ""))
        # 新块里两条的先后与旧块相反：按内容认，不按出现顺序认。
        new = rule_lines(418, ["teapot-b"], "continue") + rule_lines(418, ["teapot-a"], "continue")
        self.assertEqual(self.carried(first + second, new), ["    request-scoped-errors:"] + second + first)


class RuleNotesThroughMainTests(rewrite.Base):
    def test_notes_of_a_custom_rule_stay_on_it_after_the_entry_is_rebuilt(self):
        custom = rule_lines(STATUS, ["operator-keyword"], ACTION, ("N-ST", "N-MATCH", "N-KW", "N-ACT"))
        self.source(HEAD + "    headers:\n" + STALE + "    request-scoped-errors:\n"
                    + "".join(line + "\n" for line in custom) + MODELS)
        self.assertEqual(self.run_main(), 0)
        entry = rewrite.entry_lines(self.text())
        start = entry.index("    request-scoped-errors:")
        block = entry[start + 1:entry.index("    models:")]
        self.assertEqual(block[:len(core.render_cooldown_rules()) - 1], core.render_cooldown_rules()[1:],
                         "权威规则上不应多出别的规则的备注")
        # 自定义规则接在权威规则后面（重建时按取值重新渲染，引号写法会变），四条备注都在它自己的行上。
        self.assertEqual(block[len(core.render_cooldown_rules()) - 1:],
                         ["      - status: %d # N-ST" % STATUS, "        match: # N-MATCH",
                          "          - operator-keyword # N-KW", "        action: %s # N-ACT" % ACTION])
        rules = self.old()["request-scoped-errors"]
        self.assertEqual(rules[:len(core.COOLDOWN_RULES)], core.cooldown_rules_value())
        self.assertEqual(rules[-1], {"status": STATUS, "match": ["operator-keyword"], "action": ACTION})
        self.assert_fixed_point()


if __name__ == "__main__":
    unittest.main()
