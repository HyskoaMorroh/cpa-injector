"""主模块把几处刚改完的部件接起来之后的行为。

覆盖：
  1. 契约段：取源码时需要留意的事逐条按警告输出；有读不出来或沿用旧快照取值的项时，
     汇总不再说「与线上一致」；全局配置键那一句不把快照说成线上核对；
  2. 复用已签名的配对证据（--client-evidence）时自定义禁探名单同样生效；
  3. 禁探名单里不带方括号的 IPv6 不再让整次生成中止；
  4. 「探到清单但没有该类型」的判定对带端口的站同样生效，且不借别的端口的结果；
  5. 认不出写法、没能重开的停用条目，个数出现在汇总里；
  6. 从零生成的骨架与运行时策略同一组取值：骨架再过一遍策略没有任何改动；
  7. 同一段里密钥和地址都相同的重复条目导致自检失败时，报错点名原因；
  8. 就地改写、目标带原生 WS 能力、同名备份已经存在时，核对备份内容而不是崩溃；
  9. 计划里的计数行仍是图形界面读得出的写法；build_plan 新增的两个开关不影响旧的调用方式；
  10. 禁探名单里认不出来的项，报错点名是名单的第几项；
  11. 检测得出的提示对带端口的站同样查得到。
全部为合成数据。所有传输入口都打了桩，任何真实网络调用都会让测试失败。
"""
from fixture_generation import generate_fixture
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import copy
import inspect
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.request

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import contracts
import cpa_account_injector as core
import probe as pm
import runtime_contracts
import test_client_compatibility_evidence as evidence_fixture
import test_entry_rebuild_lossless as lossless
import test_global_policy_keys as global_keys
import test_native_generation_defaults as native_fixture
import test_native_websockets_generation as websocket_fixture
import test_r8_upstream_follow as upstream
import test_r9_source_item_carry as carry

HOST = "fixture.invalid"
MODELS = {"claude": ["claude-opus-9-1"], "codex": ["gpt-9.1"],
          "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"]}
# apply_contracts 会改写的模块级状态：每个用例各用一份副本，用完还原。
CONTRACT_STATE = ("SECTION_FIELDS", "SECTION_FIELD_TYPES", "CONFIG_STRUCTS", "SITE_SECTIONS", "ACTIVE_CATALOG",
                  "MODEL_ENTRY_FIELDS_BY_SECTION", "MODEL_ENTRY_FIELD_TYPES_BY_SECTION", "MODEL_ENTRY_FIELDS",
                  "PROBE_DENY_EXTRA", "PROBE_ENABLED_HOSTS", "UPDATE_ENABLED_HOSTS", "CODEX_HEADERS",
                  "CLAUDE_HEADERS", "SECTION_HEADERS", "GEMINI_API_VERSION", "GLOBAL_YAML_TAGS",
                  "_SOURCE_CLIENT_HEADER_DEFAULTS")


def forbid_network(stack):
    """真实传输入口一律抛错：测试里只允许走各用例自己装的替身。"""
    for target, name in ((socket, "create_connection"), (socket.socket, "connect"),
                         (urllib.request, "urlopen"), (urllib.request, "build_opener")):
        stack.enter_context(patch.object(target, name, side_effect=AssertionError("network forbidden")))


class MainHarness(unittest.TestCase):
    """经 core.main 全流程；日志和警告分开记，也按先后顺序合在一起记。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.config = self.base / "source.yaml"
        self.accounts = self.base / "accounts.txt"
        self.sites = self.base / "sites.yaml"
        self.output = self.base / "output" / "config.yaml"
        self.accounts.write_text(f"https://{HOST},synthetic-key-one,codex\n", encoding="utf-8")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name in CONTRACT_STATE:
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        for name, value in (("PROBE_ALL", False), ("PROBE_DENY_PROBLEM", "")):
            self.stack.enter_context(patch.object(core, name, value, create=True))
        self.stack.enter_context(patch.object(core, "program_dir", return_value=str(self.base)))
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value={}))
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)))
        self.logs, self.warnings, self.logged = [], [], []

        def record(bucket):
            def write(*parts, **_kwargs):
                text = " ".join(map(str, parts))
                bucket.append(text)
                self.logged.append(text)
            return write

        self.stack.enter_context(patch.object(core, "log", side_effect=record(self.logs)))
        self.stack.enter_context(patch.object(core, "warn", side_effect=record(self.warnings)))
        forbid_network(self.stack)
        self.addCleanup(core.reset_model_state)

    def run_main(self, *extra, target="official", config=None, output=None):
        del self.logs[:], self.warnings[:], self.logged[:]
        args = ["--target", target, "--config", str(config or self.config), "--accounts", str(self.accounts),
                "--out", str(output or self.output), *extra]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, args)

    def lines_with(self, *fragments):
        return [line for line in self.logged if all(fragment in line for fragment in fragments)]


# ---------------------------------------------------------------------------
# 1. 契约段
# ---------------------------------------------------------------------------

class ContractSegmentTests(MainHarness):
    """主模块怎样转述 contracts.py 交回来的结果。contracts.py 自己的行为另有测试。"""

    OFFLINE = ("--offline", "--no-vendor-sources", "--no-sites")
    CARRY = "以下文件里有上游改了写法、本工具读不出来的项，这些项沿用上次读懂的快照里的取值: 合成仓库 的 a.go（沿用: 甲项）"
    GAP = "注意：以下文件里有本工具要用却读不出来的项，这些项本次使用程序内置的基线值: 合成仓库 的 b.go（读不出: 乙项、丙项）"

    def stub(self, contract, issues=(), recorded=(), note="缓存（合成快照，本次未在线复核）"):
        """把取源码、解析两步换成替身；返回交给解析器的那个文件表对象。"""
        files = contracts.SourceFiles({"synthetic": "package fixture\n"}, {"synthetic": "package older\n"},
                                      {"synthetic": 1.0})
        self.received = []

        def parse(got, *args, **kwargs):
            self.received.append(got)
            return copy.deepcopy(contract)

        clients = SimpleNamespace(refresh_client_contracts=lambda *args, **kwargs: {})
        self.stack.enter_context(patch.object(
            contracts, "fetch_sources", return_value=(files, note + "".join("；" + issue for issue in issues))))
        self.stack.enter_context(patch.object(
            contracts, "last_source_issues", return_value=list(recorded or issues)))
        self.stack.enter_context(patch.object(contracts, "parse_contracts", side_effect=parse))
        self.stack.enter_context(patch.object(core, "_client_contracts_module", return_value=clients))
        return files

    def test_source_files_reach_the_parser_untouched(self):
        # 文件表随身带着各文件「上次读懂的那份」：复制成普通 dict 再传，读不出来的项就退回内置基线。
        files = self.stub({})
        self.assertEqual(self.run_main(*self.OFFLINE), 0)
        self.assertEqual(len(self.received), 1)
        self.assertIs(self.received[0], files)

    def test_each_source_issue_is_reported_once_as_its_own_warning(self):
        self.stub({"carried_source_facts": {"a": ["甲项"]}, "unreadable_source_facts": {"b": ["乙项", "丙项"]}},
                  issues=(self.CARRY, self.GAP))
        self.assertEqual(self.run_main(*self.OFFLINE), 0)
        self.assertEqual([line for line in self.warnings if line.startswith("[契约] ")],
                         ["[契约] " + self.CARRY, "[契约] " + self.GAP])
        source_line = self.lines_with("[契约] 参数来源")
        self.assertEqual(len(source_line), 1)
        # 这两条已经单独按警告输出，来源那一行里不再重复一遍。
        self.assertNotIn("甲项", source_line[0])
        self.assertNotIn("乙项", source_line[0])
        self.assertIn("合成快照", source_line[0])
        self.assertEqual(len([line for line in self.logged if "甲项" in line]), 1)

    def test_summary_does_not_claim_agreement_when_some_items_were_not_read(self):
        self.stub({"carried_source_facts": {"a": ["甲项"]}, "unreadable_source_facts": {"b": ["乙项", "丙项"]}},
                  issues=(self.CARRY, self.GAP))
        self.assertEqual(self.run_main(*self.OFFLINE), 0)
        self.assertEqual(self.lines_with("与线上一致"), [])
        self.assertEqual(self.lines_with("内置基线与公开源码一致"), [])
        summary = self.lines_with("[契约]", "无需更新")
        self.assertEqual(len(summary), 1, self.logs)
        self.assertIn("读得出的项与内置基线一致", summary[0])
        self.assertIn("1 项沿用上次读懂的快照取值", summary[0])
        self.assertIn("2 项读不出来、按内置基线取值", summary[0])

    def test_summary_with_changes_also_mentions_the_items_that_were_not_read(self):
        self.stub({"codex_user_agent": "codex-tui/77.0.0 (synthetic)", "carried_source_facts": {"a": ["甲项"]}},
                  issues=(self.CARRY,))
        self.assertEqual(self.run_main(*self.OFFLINE), 0)
        summary = self.lines_with("[契约] 按公开源码更新了")
        self.assertEqual(len(summary), 1, self.logs)
        self.assertIn("另有 1 项沿用上次读懂的快照取值", summary[0])
        self.assertNotIn("读不出来", summary[0])
        self.assertEqual(self.lines_with("按线上更新了"), [])
        self.assertTrue(self.lines_with("codex user-agent:", "codex-tui/77.0.0"))

    def test_clean_run_keeps_the_plain_summary_and_has_no_contract_warning(self):
        self.stub({})
        self.assertEqual(self.run_main(*self.OFFLINE), 0)
        self.assertEqual(len(self.lines_with("[契约] 内置基线与公开源码一致，无需更新")), 1)
        self.assertEqual(self.lines_with("沿用上次读懂"), [])
        self.assertEqual([line for line in self.warnings if line.startswith("[契约]")], [])

    def test_issues_left_by_another_fetch_are_not_blamed_on_this_run(self):
        # 记录是模块级的：同一进程里别处取过源码会留下上一次的内容。
        self.stub({}, recorded=("别处取源码时留下的说明",))
        self.assertEqual(self.run_main(*self.OFFLINE), 0)
        self.assertEqual(self.lines_with("别处取源码时留下的说明"), [])

    def test_a_contract_module_without_the_issue_list_still_works(self):
        # 旧版 contracts.py 或只实现了最小接口的替身：没有 last_source_issues、没有 GLOBAL_KEY_SOURCES。
        older = SimpleNamespace(
            ContractError=contracts.ContractError,
            fetch_sources=lambda *args, **kwargs: ({}, "合成来源"),
            parse_contracts=lambda files: {"global_yaml_tags": sorted(global_keys.tags()),
                                           "carried_source_facts": {"sdk_config": ["键名"]}})
        clients = SimpleNamespace(refresh_client_contracts=lambda *args, **kwargs: {})
        self.stack.enter_context(patch.dict(sys.modules, {"contracts": older}))
        self.stack.enter_context(patch.object(core, "_client_contracts_module", return_value=clients))
        self.assertEqual(self.run_main(*self.OFFLINE), 0)
        self.assertEqual(len(self.lines_with("[契约] 参数来源: 合成来源")), 1)
        self.assertEqual([line for line in self.warnings if line.startswith("[契约]")], [])

    def test_global_key_line_says_when_part_of_the_list_comes_from_an_older_snapshot(self):
        tags = sorted(global_keys.tags())
        for alias in contracts.GLOBAL_KEY_SOURCES:
            with self.subTest(carried=alias):
                self.stub({"global_yaml_tags": tags, "carried_source_facts": {alias: ["全局配置键名（yaml 标签）"]}})
                self.assertEqual(self.run_main(*self.OFFLINE), 0)
                line = self.lines_with("[契约] 全局配置键")
                self.assertEqual(len(line), 1, self.logs)
                self.assertIn(f"已取得 {len(tags)} 个配置键名", line[0])
                self.assertIn("其中一部分键名沿用旧快照", line[0])
                self.assertNotIn("按线上源码核对", line[0])

    def test_global_key_line_stays_plain_when_the_three_files_were_all_read(self):
        tags = sorted(global_keys.tags())
        # 沿用旧值的是别的文件，与全局配置键清单无关。
        self.stub({"global_yaml_tags": tags, "carried_source_facts": {"codex_request": ["甲项"]}})
        self.assertEqual(self.run_main(*self.OFFLINE), 0)
        line = self.lines_with("[契约] 全局配置键")
        self.assertEqual(len(line), 1, self.logs)
        self.assertNotIn("沿用旧快照", line[0])
        # 在线还是快照以「参数来源」那一行为准，这一句不替它下结论。
        self.assertNotIn("按线上源码核对", line[0])
        self.assertIn("上游改名或移除的键不会被写入", line[0])


class ContractCarryEndToEndTests(MainHarness):
    """不换替身：离线读一份合成快照，沿用的值真的写进了产物，日志如实点名。"""

    def setUp(self):
        super().setUp()
        cache = {"fetched_at": upstream.T0 + upstream.DAY, "source": "synthetic", "ref": "main",
                 "files": {"codex_request": carry.CODEX_UA_RENAMED, "gemini_executor": upstream.GENERIC_GO},
                 "last_understood": {"codex_request": {"text": upstream.READABLE["codex_request"],
                                                       "time": upstream.T0}}}
        (self.base / "contracts-cache.json").write_text(json.dumps(cache), encoding="utf-8")
        clients = SimpleNamespace(refresh_client_contracts=lambda *args, **kwargs: {})
        self.stack.enter_context(patch.object(core, "_client_contracts_module", return_value=clients))
        self.stack.enter_context(patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")))

    def test_carried_value_reaches_the_output_and_both_kinds_of_gap_are_named(self):
        self.assertEqual(self.run_main("--offline", "--no-vendor-sources", "--no-sites"), 0)
        entry = yaml.safe_load(self.output.read_text(encoding="utf-8"))[core.SECTION_CODEX][0]
        headers = {name.lower(): value for name, value in entry["headers"].items()}
        # 改了名的常量沿用上次读懂的取值；同一文件里读得出的项跟随新内容。
        self.assertEqual(headers["user-agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertEqual(headers["originator"], "codex-next")
        named = [line for line in self.warnings if line.startswith("[契约] ")]
        self.assertEqual(len(named), 3, self.warnings)
        self.assertEqual(len([line for line in named if carry.UA_LABEL in line and "沿用" in line]), 1)
        self.assertEqual(len([line for line in named if "glAPIVersion" in line and "内置的基线值" in line]), 1)
        # 这份合成快照里只有两个文件：离线时缺的文件同样点名，并说清其中的项用的是内置基线。
        absent = [line for line in named if "缓存里没有以下文件" in line]
        self.assertEqual(len(absent), 1)
        self.assertIn("internal/config/config_types.go", absent[0])
        self.assertIn("内置的基线值", absent[0])
        source_line = self.lines_with("[契约] 参数来源")
        self.assertEqual(len(source_line), 1)
        self.assertNotIn(carry.UA_LABEL, source_line[0])
        self.assertNotIn("glAPIVersion", source_line[0])
        self.assertIn("本次未在线复核", source_line[0])
        summary = self.lines_with("[契约] 按公开源码更新了")
        self.assertEqual(len(summary), 1, self.logs)
        self.assertIn("1 项沿用上次读懂的快照取值", summary[0])
        self.assertIn("1 项读不出来、按内置基线取值", summary[0])
        self.assertEqual(self.lines_with("与线上一致"), [])


# ---------------------------------------------------------------------------
# 2. 复用配对证据时的禁探名单
# ---------------------------------------------------------------------------

class RefreshProbeDenyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.sites = self.base / "sites.yaml"
        self.sites.write_text("version: 1\nglobal:\n  probe-deny:\n    - mydenied.fixture.invalid\nsites: []\n",
                              encoding="utf-8")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(core, "PROBE_DENY_EXTRA", set()))
        self.stack.enter_context(patch.object(core, "PROBE_DENY_PROBLEM", ""))
        self.stack.enter_context(patch.object(core, "program_dir", return_value=str(self.base)))
        self.warned = []
        self.stack.enter_context(patch.object(core, "warn", side_effect=self.warned.append))

    @staticmethod
    def args(**given):
        base = dict(verify_client=None, client_evidence=None, probe=False, probe_all=False, probe_site=None,
                    sites=None, offline=False, dry_run=False)
        base.update(given)
        return SimpleNamespace(**base)

    def test_evidence_reuse_reads_the_custom_deny_list(self):
        core._refresh_probe_deny(self.args(client_evidence="evidence.json", sites=str(self.sites)))
        self.assertEqual(core.PROBE_DENY_EXTRA, {"mydenied.fixture.invalid"})
        self.assertEqual(core.PROBE_DENY_PROBLEM, "")
        self.assertEqual(self.warned, [])

    def test_unreadable_list_is_recorded_and_said_once_even_offline(self):
        missing = str(self.base / "typo.yaml")
        for offline, dry_run in ((False, False), (True, False), (False, True)):
            with self.subTest(offline=offline, dry_run=dry_run):
                del self.warned[:]
                core._refresh_probe_deny(self.args(client_evidence="evidence.json", sites=missing,
                                                   offline=offline, dry_run=dry_run))
                self.assertIn("站点声明文件不存在", core.PROBE_DENY_PROBLEM)
                self.assertEqual(len(self.warned), 1, self.warned)
                self.assertIn("--client-evidence", self.warned[0])
                self.assertIn("没有复用", self.warned[0])

    def test_plain_generation_still_does_not_touch_the_declaration_file(self):
        with patch.object(core, "read_probe_deny", side_effect=AssertionError("declaration file read")):
            core._refresh_probe_deny(self.args(sites=str(self.sites)))
        self.assertEqual(core.PROBE_DENY_EXTRA, set())
        self.assertEqual(self.warned, [])


class EvidenceReuseThroughMainTests(unittest.TestCase):
    """经 core.main 全流程：先生成一遍，按产物签一份合格的证据，再带着证据重跑。"""

    def setUp(self):
        case_type = evidence_fixture.ClientCompatibilityEvidenceTests
        self.fx = case_type(next(name for name in dir(case_type) if name.startswith("test_")))
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        fx = self.fx
        self.base = fx.base
        self.config = self.base / "source.yaml"
        self.config.write_text("\n".join(fx.lines) + "\n", encoding="utf-8")
        self.accounts = self.base / "accounts.txt"
        # 夹具里账号的行号是 7、8：前面用注释行垫齐。
        self.accounts.write_text("# synthetic\n" * 6 + "".join(
            f"{account.raw_base_url},{account.api_key},claude\n" for account in fx.accounts), encoding="utf-8")
        self.output = self.base / "output" / "config.yaml"
        self.sites = self.base / "deny.yaml"
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name in ("SITE_SECTIONS", "ACTIVE_CATALOG", "PROBE_DENY_EXTRA", "PROBE_ENABLED_HOSTS",
                     "UPDATE_ENABLED_HOSTS"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        for name, value in (("PROBE_ALL", False), ("PROBE_DENY_PROBLEM", "")):
            self.stack.enter_context(patch.object(core, name, value, create=True))
        self.stack.enter_context(patch.object(core, "program_dir", return_value=str(self.base)))
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value={}))
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)))
        self.stack.enter_context(patch.object(runtime_contracts.platform, "system", return_value="Windows"))
        self.stack.enter_context(patch.object(runtime_contracts.platform, "machine", return_value="AMD64"))
        self.logs, self.warnings = [], []
        self.stack.enter_context(patch.object(core, "log", side_effect=lambda *p, **_k: self.logs.append(" ".join(map(str, p)))))
        self.stack.enter_context(patch.object(core, "warn", side_effect=lambda *p, **_k: self.warnings.append(" ".join(map(str, p)))))
        forbid_network(self.stack)
        self.addCleanup(core.reset_model_state)
        import site_inventory
        address = "https://fixture.invalid"
        section = core.SECTION_CLAUDE
        history = {
            site_inventory.credential_model_binding(address, account.api_key, section): {
                "section": section, "source": address + "/v1/models", "complete": True,
                "fetched_at": "2026-12-10T12:00:00+08:00", "models": ["claude-opus-9-1"],
            }
            for account in fx.accounts
        }
        saved = {"fixture.invalid": {"site": {"credential_model_lists": history}}}
        (self.base / "site_model_inventory.json").write_text(json.dumps(saved), encoding="utf-8")
        # 第一遍：让生成器把配置整理成它自己的产物，证据按这份产物签。
        self.assertEqual(self.run_main("--no-sites"), 0)
        first = self.output.read_text(encoding="utf-8")
        self.config.write_text(first, encoding="utf-8")
        runtime_contracts.apply_core_schema(core, fx.contract)      # 生成器跑完会还原字段表
        fx.lines = first.splitlines()
        fx.result = fx.make_result()
        fx.write()
        self.evidence = ("--client-evidence", str(fx.path), "--reference-cli", str(fx.client))

    def run_main(self, *extra):
        del self.logs[:], self.warnings[:]
        args = ["--config", str(self.config), "--accounts", str(self.accounts), "--out", str(self.output),
                "--offline", "--no-contracts", "--no-vendor-sources", *extra]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, args)

    def deny(self, host):
        self.sites.write_text(f"version: 1\nglobal:\n  probe-deny:\n    - {host}\nsites: []\n", encoding="utf-8")

    def reused(self):
        """这次运行有没有把证据里的模型写进产物。"""
        entry = yaml.safe_load(self.output.read_text(encoding="utf-8"))[core.SECTION_CLAUDE][0]
        return self.fx.model in [model["name"] for model in entry["models"]]

    def evidence_line(self):
        lines = [line for line in self.logs if line.startswith("[客户端证据]")]
        self.assertEqual(len(lines), 1, self.logs)
        return lines[0]

    def test_evidence_is_reused_when_the_site_is_not_listed(self):
        # 对照：证据本身合格；名单里写的是别的站时照常复用。
        self.assertEqual(self.run_main("--no-sites", *self.evidence), 0)
        self.assertTrue(self.reused())
        self.assertIn("reused_basic_task_evidence", self.evidence_line())
        self.deny("other.fixture.invalid")
        for extra in (("--no-sites", "--sites", str(self.sites)), ("--sites", str(self.sites))):
            with self.subTest(extra=extra[0]):
                self.assertEqual(self.run_main(*extra, *self.evidence), 0)
                self.assertTrue(self.reused())

    def test_evidence_of_a_listed_site_is_not_reused_with_declarations_switched_off(self):
        self.deny("fixture.invalid")
        for extra in (("--no-sites", "--sites", str(self.sites)), ("--sites", str(self.sites))):
            with self.subTest(extra=extra[0]):
                self.assertEqual(self.run_main(*extra, *self.evidence), 0)
                self.assertFalse(self.reused())
                self.assertIn("ignored", self.evidence_line())

    def test_default_declaration_file_is_honoured_with_declarations_switched_off(self):
        (self.base / core.SITES_FILE_NAME).write_text(
            "version: 1\nglobal:\n  probe-deny:\n    - FIXTURE.invalid.\nsites: []\n", encoding="utf-8")
        self.assertEqual(self.run_main("--no-sites", *self.evidence), 0)
        self.assertFalse(self.reused())

    def test_unreadable_list_stops_reuse_and_the_reason_is_said_once(self):
        wrong = str(self.base / "typo.yaml")
        for extra in (("--no-sites", "--sites", wrong), ("--sites", wrong)):
            with self.subTest(extra=extra[0]):
                self.assertEqual(self.run_main(*extra, *self.evidence), 0)
                self.assertFalse(self.reused())
                about_list = [line for line in self.warnings if "自定义禁探名单读不出来" in line]
                self.assertEqual(len(about_list), 1, self.warnings)
                self.assertIn("没有复用", about_list[0])
                self.assertIn("自定义禁探名单读不出来", self.evidence_line())
                for line in (*about_list, self.evidence_line()):
                    self.assertNotIn(self.fx.key, line)


# ---------------------------------------------------------------------------
# 3 / 4. 禁探名单里的 IPv6；带端口的站「没有该类型」的判定
# ---------------------------------------------------------------------------

class DenyListAddressTests(unittest.TestCase):
    def test_ipv6_without_brackets_is_accepted_as_an_address(self):
        hosts = core._probe_deny_hosts(["2001:db8::2", "2001:DB8:0:0:0:0:0:2", "[2001:db8::2]", "::1",
                                        "example.fixture.invalid", "https://ported.fixture.invalid:8443/v1"])
        self.assertEqual({pm.normalize_host(host) for host in hosts},
                         {"2001:db8::2", "::1", "example.fixture.invalid", "ported.fixture.invalid"})
        # 记成带方括号的形式，与带方括号写法的结果是同一个串。
        self.assertEqual(core._probe_deny_hosts(["2001:db8::2"]), core._probe_deny_hosts(["[2001:db8::2]"]))

    def test_entries_that_are_not_addresses_are_still_rejected(self):
        for bad in ("abc:80:90", "example.fixture.invalid:port", "2001:db8::zz"):
            with self.subTest(entry=bad), self.assertRaises((core.InjectorError, ValueError)):
                core._probe_deny_hosts([bad])
        with self.assertRaises(core.InjectorError):
            core._probe_deny_hosts("2001:db8::2")

    def test_the_form_the_blacklist_dialog_saves_reads_back(self):
        saved = pm.normalize_host("[2001:DB8:0:0:0:0:0:2]")
        self.assertEqual(saved, "2001:db8::2")
        self.assertEqual({pm.normalize_host(host) for host in core._probe_deny_hosts([saved])}, {saved})


class ProbeHarness(MainHarness):
    """probe_many 换成替身：记录目标，按用例给出每条线路的结果。"""

    def setUp(self):
        super().setUp()
        self.stack.enter_context(patch.object(pm, "PROBE_DENY_EXTRA", set()))
        self.stack.enter_context(patch.object(core, "_load_probe_module", return_value=pm))
        self.probed = []
        self.answers = {}

        def probe_many(targets, **_kwargs):
            self.probed.extend(targets)
            results = []
            for target in targets:
                models = self.answers.get(target["origin"], ["synthetic-unclassified-1"])
                results.append(pm.ProbeResult(
                    target["host"], target["section"], attempted=True, reachable=bool(models),
                    http_status=200, models_source=target["origin"].rstrip("/") + "/models",
                    probed_at="2026-12-05T12:00:00+0800",
                    models=list(models), origin=target["origin"], api_key=target["api_key"]))
            return results

        self.stack.enter_context(patch.object(pm, "probe_many", side_effect=probe_many))

    def claude_source(self, *origins):
        self.config.write_text("port: 8317\nclaude-api-key:\n" + "".join(
            f'  - api-key: "synthetic-key-{index}"\n    base-url: "{origin}"\n'
            '    models:\n      - name: "claude-opus-9-1"\n        alias: ""\n'
            for index, origin in enumerate(origins)), encoding="utf-8")
        self.accounts.write_text("".join(
            f"{origin},synthetic-key-{index},claude\n" for index, origin in enumerate(origins)), encoding="utf-8")

    def claude_urls(self):
        document = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        return sorted(entry["base-url"] for entry in document.get(core.SECTION_CLAUDE) or [])


class PreRulesEvidenceTests(ProbeHarness):
    def setUp(self):
        super().setUp()
        self.origins = [f"https://{key}.fixture.invalid" for key in ("complete", "empty", "malformed", "cooling")]
        self.claude_source(*self.origins)
        self.capture = self.output.with_suffix(".evidence.before-rules.json")
        self.argv = ["--target", "official", "--config", str(self.config), "--accounts", str(self.accounts),
                     "--out", str(self.output), "--no-contracts", "--no-vendor-sources", "--no-sites",
                     "--no-live-model-audit", "--pre-rules-evidence"]
        self.stack.enter_context(patch.object(core, "_requires_current_generation_contract", return_value=False))

    def test_real_checkpoint_shape_before_output_and_no_inherited_endpoint_labels(self):
        import browser_inventory as browser

        def fake_browser(*_args):
            inv = {}
            catalog = self.origins[0] + "/pricing?private=fixture-page-secret"
            rows = [{"name": "claude-opus-9-1", "endpoint_types": ["anthropic"], "available": True,
                     "header": "fixture-private-header"}]
            with patch.object(browser.time, "strftime", return_value="2026-12-10T12:00:00+0800"):
                browser.record_browser_listing(inv, "complete.fixture.invalid", catalog, [rows[0]["name"]],
                    endpoint_rows=rows, complete=True, page_count=1)
            browser.record_browser_listing(inv, "complete.fixture.invalid", catalog, [rows[0]["name"]],
                    complete=True, page_count=1)
            browser.record_browser_listing(inv, "empty.fixture.invalid", self.origins[1] + "/pricing",
                    [rows[0]["name"]], website_session=True, login_verified=True,
                    account_fingerprint="a" * 12, site_user_fingerprint="b" * 12,
                    endpoint_rows=rows, complete=True, page_count=2)
            self.assertTrue(inv["complete.fixture.invalid"]["site"]["public_listing"]["endpoint_rows_inherited"])

        def scheduled(targets, **_kwargs):
            results=[]
            for t in targets:
                i=self.origins.index(t["origin"])
                results.append(pm.ProbeResult(t["host"],t["section"],attempted=i != 3,
                    http_status=None if i == 3 else 200, models=["claude-opus-9-1"] if i==0 else [],
                    skipped_reason="目录冷却期间" if i==3 else "", origin=t["origin"], api_key=t["api_key"],
                    probed_at="2026-12-05T12:00:00+0800",
                    models_source=t["origin"]+"/v1/models?key=fixture-private-query" if i in (0,1) else ""))
            return results

        seen=[]
        def compare_before_selection(path):
            self.assertEqual(path, self.capture)
            self.assertFalse(self.output.exists())
            seen.append(json.loads(path.read_text(encoding="utf-8")))
            self.assertNotIn("fixture-private", path.read_text(encoding="utf-8"))
            self.assertNotIn("synthetic-key-", path.read_text(encoding="utf-8"))

        with patch.object(core, "_refresh_browser_inventory", side_effect=fake_browser), \
                patch.object(pm, "probe_many", side_effect=scheduled):
            result=core.main([*self.argv,"--browser-inventory","--probe-all"], before_model_rules=compare_before_selection)
        self.assertEqual(result, 0)
        self.assertTrue(self.output.exists())
        parsed = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        malformed = next(row for row in parsed[core.SECTION_CLAUDE] if core.host_of(row["base-url"]) == "malformed.fixture.invalid")
        self.assertEqual([x["name"] for x in malformed["models"]], ["claude-opus-9-1"])
        self.assertGreater(malformed.get("weight", 1), 0)
        self.assertNotIn("*", malformed.get("excluded-models", []))
        self.assertEqual(len(seen),1)
        data=seen[0]
        grouped={x["host"]:x for x in data["directory"]}
        self.assertEqual(grouped["complete.fixture.invalid"]["evidence_status"],"complete_directory")
        self.assertEqual(grouped["empty.fixture.invalid"]["evidence_status"],"empty_directory")
        self.assertEqual(grouped["malformed.fixture.invalid"]["evidence_status"],"invalid_directory")
        self.assertEqual(grouped["cooling.fixture.invalid"]["evidence_status"],"cooldown")
        self.assertNotIn("endpoint_rows",data["website"][1])
        self.assertEqual(data["website"][2]["source_kind"],"website_session")
        self.assertEqual(data["website"][2]["endpoint_rows"][0]["endpoint_types"],["anthropic"])

    def test_comparison_failure_keeps_raw_evidence_and_never_writes_configuration(self):
        def reject(path):
            self.assertTrue(path.is_file())
            raise core.InjectorError("夹具对照失败")
        with self.assertRaisesRegex(core.InjectorError, "夹具对照失败"):
            core.main([*self.argv,"--offline"], before_model_rules=reject)
        self.assertTrue(self.capture.exists())
        self.assertFalse(self.output.exists())

    def test_preview_has_no_receipt_or_comparison(self):
        called=[]
        result=core.main([*self.argv,"--offline","--dry-run"], before_model_rules=called.append)
        self.assertEqual(result,0)
        self.assertEqual(called,[])
        self.assertFalse(self.capture.exists())
        self.assertFalse(self.output.exists())

    def test_rejects_receipt_collision_with_accounts(self):
        self.capture.parent.mkdir(parents=True,exist_ok=True)
        initial=self.accounts.read_bytes()
        self.capture.write_bytes(initial)
        args=list(self.argv);args[args.index("--accounts")+1]=str(self.capture)
        with self.assertRaisesRegex(core.InjectorError,"规则前证据路径.*冲突"):
            core.main([*args,"--offline"])
        self.assertEqual(self.capture.read_bytes(),initial)
        self.assertFalse(self.output.exists())

    def test_rejects_receipt_collision_with_manual_model_evidence(self):
        import os
        self.capture.parent.mkdir(parents=True,exist_ok=True)
        manual=b'{"manual_reference": []}'
        self.capture.write_bytes(manual)
        with patch.dict(os.environ, {"MODEL_EVIDENCE_FILE": str(self.capture)}):
            with self.assertRaisesRegex(core.InjectorError,"规则前证据路径.*冲突"):
                core.main([*self.argv,"--offline"])
        self.assertEqual(self.capture.read_bytes(),manual)
        self.assertFalse(self.output.exists())


class BareIpv6DenyEntryTests(ProbeHarness):
    def test_generation_runs_and_the_listed_address_is_not_probed(self):
        self.claude_source("https://allowed.fixture.invalid", "https://[2001:DB8:0:0:0:0:0:2]")
        self.answers = {"https://allowed.fixture.invalid": ["claude-synthetic-1"]}
        self.sites.write_text('version: 1\nglobal:\n  probe-deny:\n    - "2001:db8::2"\nsites: []\n', encoding="utf-8")
        for extra in (("--sites", str(self.sites)), ("--no-sites", "--sites", str(self.sites))):
            with self.subTest(extra=extra[0]):
                del self.probed[:]
                self.assertEqual(self.run_main(*extra, "--no-contracts", "--no-vendor-sources", "--probe-site", "allowed.fixture.invalid"), 0)
                self.assertEqual(sorted({target["origin"] for target in self.probed}),
                                 ["https://allowed.fixture.invalid"])


class TypeAbsentOnPortedSiteTests(ProbeHarness):
    """清单探到了、里面没有这一类型：带端口的站与不带端口的站同样处理。"""

    RUN = ("--no-sites", "--no-contracts", "--no-vendor-sources", "--probe-all")

    def setUp(self):
        super().setUp()
        self.stack.enter_context(patch.object(core, "site_probe_models", return_value=[]))
        self.stack.enter_context(patch.object(core, "SITE_MODEL_INVENTORY", {}))
        self.stack.enter_context(patch.object(core, "_MODEL_EVIDENCE_CACHE", {}))

    def test_the_fixture_model_is_not_a_claude_model(self):
        self.assertNotEqual(pm.classify_model("synthetic-unclassified-1"), "claude")
        self.assertEqual(pm.classify_model("claude-synthetic-1"), "claude")

    def test_section_is_frozen_for_a_site_on_a_custom_port_too(self):
        self.claude_source("https://plain.fixture.invalid", "https://ported.fixture.invalid:8443",
                           "https://keeps.fixture.invalid:8443")
        self.answers = {"https://keeps.fixture.invalid:8443": ["claude-synthetic-1"]}
        self.assertEqual(self.run_main(*self.RUN[:-1], "--preserve-unselected", "--probe-site", "https://ported.fixture.invalid:8443"), 0)
        self.assertNotIn(("plain.fixture.invalid", core.SECTION_CLAUDE), core.PROBE_EMPTY_SECTIONS)
        self.assertIn(("ported.fixture.invalid:8443", core.SECTION_CLAUDE), core.PROBE_EMPTY_SECTIONS)
        self.assertNotIn(("keeps.fixture.invalid:8443", core.SECTION_CLAUDE), core.PROBE_EMPTY_SECTIONS)
        rows = {entry["base-url"]: entry for entry in yaml.safe_load(self.output.read_bytes())[core.SECTION_CLAUDE]}
        self.assertEqual(len(rows), 3)
        for origin in ("https://ported.fixture.invalid:8443",):
            self.assertEqual(rows[origin]["weight"], 0)
            self.assertEqual(rows[origin]["excluded-models"], ["*"])
            self.assertEqual([model["name"] for model in rows[origin]["models"]], [core.DISABLED_MODEL_NAME])
        available = rows["https://keeps.fixture.invalid:8443"]
        self.assertEqual(available["weight"], 1)
        self.assertEqual([model["name"] for model in available["models"]], ["claude-opus-9-1"])

    def test_another_port_of_the_same_machine_that_was_not_read_is_left_alone(self):
        self.claude_source("https://multi.fixture.invalid:8443", "https://multi.fixture.invalid:9443")
        self.answers = {"https://multi.fixture.invalid:9443": []}        # 这一条线路没拿到清单
        self.assertEqual(self.run_main(*self.RUN[:-1], "--preserve-unselected", "--probe-site", "https://multi.fixture.invalid:8443"), 0)
        self.assertIn(("multi.fixture.invalid:8443", core.SECTION_CLAUDE), core.PROBE_EMPTY_SECTIONS)
        self.assertNotIn(("multi.fixture.invalid:9443", core.SECTION_CLAUDE), core.PROBE_EMPTY_SECTIONS)
        rows = {entry["base-url"]: entry for entry in yaml.safe_load(self.output.read_bytes())[core.SECTION_CLAUDE]}
        self.assertEqual(len(rows), 2)
        frozen = rows["https://multi.fixture.invalid:8443"]
        self.assertEqual(frozen["weight"], 0)
        self.assertEqual(frozen["excluded-models"], ["*"])
        self.assertEqual([model["name"] for model in frozen["models"]], [core.DISABLED_MODEL_NAME])
        untouched = rows["https://multi.fixture.invalid:9443"]
        self.assertEqual(untouched["weight"], 1)
        self.assertNotIn("*", untouched.get("excluded-models") or [])
        self.assertEqual([model["name"] for model in untouched["models"]], ["claude-opus-9-1"])

    def test_models_declared_for_the_ported_site_keep_the_section(self):
        self.claude_source("https://ported.fixture.invalid:8443")
        self.sites.write_text(yaml.safe_dump({"version": 1, "sites": [{
            "host": "ported.fixture.invalid:8443",
            "sections": {core.SECTION_CLAUDE: {"mode": "append", "models": ["claude-declared-1"]}}}]}),
            encoding="utf-8")
        self.assertEqual(self.run_main("--sites", str(self.sites), *self.RUN[1:-1], "--probe-site", "https://ported.fixture.invalid:8443"), 0)
        self.assertNotIn(("ported.fixture.invalid:8443", core.SECTION_CLAUDE), core.PROBE_EMPTY_SECTIONS)
        self.assertEqual(len(self.lines_with("ported.fixture.invalid:8443", "按声明保留")), 1)
        self.assertEqual(self.claude_urls(), ["https://ported.fixture.invalid:8443"])


# ---------------------------------------------------------------------------
# 5. 没能重开的停用条目出现在汇总里
# ---------------------------------------------------------------------------

class UnrecognizedExclusionSummaryTests(MainHarness):
    RUN = ("--unsuppress", "--offline", "--no-contracts", "--no-vendor-sources", "--no-sites")
    ENTRY = ('  - api-key: "synthetic-key-%s"\n    base-url: "https://%s.fixture.invalid/v1"\n%s'
             '    models:\n      - name: "gpt-9.1"\n        alias: ""\n')

    def source(self, *fields):
        self.config.write_text("port: 8317\ncodex-api-key:\n" + "".join(
            self.ENTRY % (index, "site%d" % index, field) for index, field in enumerate(fields)), encoding="utf-8")
        import site_inventory
        host = "site0.fixture.invalid"
        address = f"https://{host}/v1"
        section = core.SECTION_CODEX
        binding = site_inventory.credential_model_binding(address, "synthetic-key-0", section)
        receipt = {"section": section, "source": address + "/models", "complete": True,
                   "fetched_at": "2026-12-10T12:00:00+08:00", "models": ["gpt-9.1"]}
        inventory = {host: {"site": {"credential_model_lists": {binding: receipt}}}}
        (self.base / "site_model_inventory.json").write_text(json.dumps(inventory), encoding="utf-8")

    def test_old_directory_cannot_reopen_plain_or_multiline_exclusions(self):
        self.source('    excluded-models: ["*"]\n',
                    '    excluded-models: [\n      "*",   # paused\n      "gpt-a"\n    ]\n')
        for flags in ((), ("--unsuppress",), ("--no-unsuppress",), ("--update-site", "site0.fixture.invalid"),
                      ("--probe-all",), ("--no-update-existing",)):
            with self.subTest(flags=flags), patch.object(core, "fetch_catalog", return_value={"codex": [{"id": "gpt-9.1"}]}):
                self.assertEqual(self.run_main(*self.RUN[1:], *flags), 0)
                summary = self.lines_with("[恢复] 源配置里有 2 个条目被整条停用")
                self.assertEqual(len(summary), 1, self.logs)
                self.assertIn("保持停用", summary[0])
                text = self.output.read_text(encoding="utf-8")
                kept = {e["api-key"]: e for e in yaml.safe_load(text)[core.SECTION_CODEX]}
                self.assertEqual(kept["synthetic-key-0"]["excluded-models"], ["*"])
                self.assertEqual(kept["synthetic-key-1"]["excluded-models"], ["*", "gpt-a"])
                self.assertIn('"*",   # paused', text)
                if "--no-update-existing" in flags:
                    original = yaml.safe_load(self.config.read_text(encoding="utf-8"))[core.SECTION_CODEX]
                    for row in original:
                        self.assertEqual(kept[row["api-key"]], {**row, "priority": 0})
                    added = kept.keys() - {row["api-key"] for row in original}
                    self.assertEqual(len(added), 1)
                    placeholder = kept[next(iter(added))]
                    self.assertEqual(placeholder["weight"], 0)
                    self.assertEqual(placeholder["excluded-models"], ["*"])
                    self.assertEqual([m["name"] for m in placeholder["models"]], [core.DISABLED_MODEL_NAME])
                else:
                    self.assertTrue(all(e["weight"] == 0 for e in kept.values()))
                closed = json.loads(self.output.with_suffix(".summary.json").read_text(encoding="utf-8"))["closed_upstreams"]
                self.assertEqual(closed["found"], 2)
                for field in ("reopened", "reopened_by_probe", "reopened_final"):
                    self.assertEqual(closed[field], [])

    def test_offline_summary_reports_no_unsafe_rewrite_attempt(self):
        self.source('    excluded-models: ["*"]\n', "")
        with patch.object(core, "fetch_catalog", return_value={"codex": [{"id": "gpt-9.1"}]}):
            self.assertEqual(self.run_main(*self.RUN), 0)
        summary = self.lines_with("[恢复] 源配置里有 1 个条目被整条停用")
        self.assertEqual(len(summary), 1, self.logs)
        self.assertNotIn("不能安全改写", summary[0])

    def test_zero_weight_exception_requires_the_same_key_origin_and_exclusion_list(self):
        self.source('    weight: 0\n    excluded-models: [\n      "*",\n      "gpt-a"\n    ]\n')
        verify = core.verify
        with patch.object(core, "verify", wraps=verify) as check, \
                patch.object(core, "fetch_catalog", return_value={"codex": [{"id": "gpt-9.1"}]}):
            self.assertEqual(self.run_main(*self.RUN), 0)
        original, result, plan = check.call_args.args
        # The generation plan may have raised the weight to 1. Exercise the
        # verifier with the *retained* zero-weight entry, not another placeholder.
        start = next(i for i, line in enumerate(result) if 'synthetic-key-0' in line)
        end = next((i for i in range(start + 1, len(result))
                    if result[i].startswith(('  - ', 'codex-api-key:', 'openai-compatibility:',
                                             'claude-api-key:', 'gemini-api-key:'))), len(result))
        weights = [i for i in range(start, end) if result[i].startswith('    weight:')]
        self.assertEqual(len(weights), 1)
        retained = list(result)
        retained[weights[0]] = '    weight: 0'
        entry = next(item for item in yaml.safe_load("\n".join(retained))[core.SECTION_CODEX]
                     if item['api-key'] == 'synthetic-key-0')
        self.assertEqual(entry['weight'], 0)
        self.assertEqual(entry['excluded-models'], ['*', 'gpt-a'])
        self.assertEqual([m['name'] for m in entry['models']], ['gpt-9.1'])
        self.assertEqual(verify(original, retained, plan, **check.call_args.kwargs), [])
        for old, replacement in (("synthetic-key-0", "unrelated-key"), ("site0.fixture", "other.fixture"),
                                 ("gpt-a", "another-model")):
            with self.subTest(old=old):
                edited = [line.replace(old, replacement) for line in original]
                self.assertNotEqual(original, edited)
                problems = verify(edited, retained, plan, **check.call_args.kwargs)
                self.assertTrue(any("仍有 weight=0" in problem for problem in problems))


# ---------------------------------------------------------------------------
# 6. 从零生成的骨架
# ---------------------------------------------------------------------------

POLICY_SETTLED = "[策略] 全局运行参数已符合官方镜像部署要求，没有要调整的项"


def policy_lines(lines):
    return [line for line in lines if line.startswith("[策略]")]


class FreshSkeletonTests(unittest.TestCase):
    def skeleton(self, **kwargs):
        with patch.object(core, "log"):
            return core.build_fresh_config("fixture-stamp", **kwargs)

    def test_skeleton_is_already_what_the_runtime_policy_wants(self):
        lines = self.skeleton()
        out, changes, replaced, notes = core.apply_runtime_policy(lines)
        self.assertEqual((changes, replaced, notes), ([], [], []))
        self.assertEqual(out, lines)
        document = yaml.safe_load("\n".join(lines))
        self.assertEqual(document["transient-error-cooldown-seconds"], 300)
        self.assertIs(document["codex"]["model-level-cooling"], True)
        self.assertIs(document["claude"]["model-level-cooling"], True)
        self.assertEqual("\n".join(lines).count("transient-error-cooldown-seconds"), 1)

    def test_values_come_from_the_policy_itself(self):
        # 策略的默认取值变了，骨架跟着变：骨架里没有另抄一份。
        defaults = dict(core.apply_runtime_policy.__kwdefaults__, cooldown_seconds=480)
        with patch.object(core.apply_runtime_policy, "__kwdefaults__", defaults):
            document = yaml.safe_load("\n".join(self.skeleton()))
        self.assertEqual(document["transient-error-cooldown-seconds"], 480)

    def test_keys_removed_upstream_are_not_written_into_the_skeleton(self):
        without = frozenset(global_keys.tags()) - {"model-level-cooling"}
        with patch.object(core, "GLOBAL_YAML_TAGS", without):
            document = yaml.safe_load("\n".join(self.skeleton()))
        self.assertNotIn("codex", document)
        self.assertNotIn("claude", document)
        self.assertEqual(document["transient-error-cooldown-seconds"], 300)

    def test_sections_and_generated_secrets_are_still_there(self):
        document = yaml.safe_load("\n".join(self.skeleton()))
        for section in (core.SECTION_CODEX, core.SECTION_CLAUDE, core.SECTION_GEMINI, core.SECTION_OPENAI):
            self.assertIn(section, document)
        self.assertEqual(document["routing"]["strategy"], "weighted-round-robin")
        self.assertEqual(len(document["api-keys"]), 1)
        self.assertTrue(document["remote-management"]["secret-key"])


class FreshGenerationThroughMainTests(MainHarness):
    RUN = ("--offline", "--no-contracts", "--no-vendor-sources", "--no-sites")

    def setUp(self):
        super().setUp()
        self.absent = self.base / "absent.yaml"
        self.first = self.base / "pass1.yaml"
        self.second = self.base / "pass2.yaml"

    def fresh(self, *extra, target="official"):
        self.assertEqual(self.run_main(*self.RUN, *extra, target=target, config=self.absent, output=self.first), 0)
        return yaml.safe_load(self.first.read_text(encoding="utf-8"))

    def test_first_run_has_nothing_to_correct_in_its_own_skeleton(self):
        document = self.fresh()
        self.assertEqual(policy_lines(self.logs), [POLICY_SETTLED])
        self.assertEqual(document["transient-error-cooldown-seconds"], 300)
        self.assertIs(document["codex"]["model-level-cooling"], True)
        self.assertIs(document["claude"]["model-level-cooling"], True)

    def test_running_again_on_the_product_changes_nothing_for_either_target(self):
        for target in ("official", "native"):
            with self.subTest(target=target):
                self.fresh(target=target)
                self.assertEqual(self.run_main(*self.RUN, target=target, config=self.first, output=self.second), 0)
                self.assertEqual(self.second.read_bytes(), self.first.read_bytes())
                self.assertEqual([line for line in policy_lines(self.logs) if line != POLICY_SETTLED], [])
                self.assertEqual(self.lines_with("更新既有条目"), [])
                self.assertEqual(self.lines_with("[更新]"), [])

    def test_the_policy_finds_nothing_to_change_in_a_file_generated_for_the_other_target(self):
        # 骨架只有一份：给本机改装版从零生成的文件，全局运行参数与官方目标的要求是同一组取值。
        native = self.fresh(target="native")
        self.assertEqual(self.run_main(*self.RUN, target="official", config=self.first, output=self.second), 0)
        self.assertEqual(policy_lines(self.logs), [POLICY_SETTLED])
        official = yaml.safe_load(self.second.read_text(encoding="utf-8"))
        for key in ("routing", "streaming", "codex", "claude", "save-cooldown-status",
                    "transient-error-cooldown-seconds", "debug"):
            self.assertEqual(official[key], native[key], key)

    def test_command_line_choices_become_the_initial_values(self):
        # 骨架按本次命令行给的策略参数取值：选择生效，之后再过策略时没有可改的地方。
        for extra, check in (
                (("--cooldown-seconds", "600"), lambda d: d["transient-error-cooldown-seconds"] == 600),
                # 比默认下限小的值同样照办，不被骨架的默认取值顶掉。
                (("--cooldown-seconds", "60"), lambda d: d["transient-error-cooldown-seconds"] == 60),
                # 0 的意思是「现有值不改」；新骨架没有现有值，仍写默认取值。
                (("--cooldown-seconds", "0"), lambda d: d["transient-error-cooldown-seconds"] == 300),
                (("--no-session-affinity",), lambda d: d["routing"]["session-affinity"] is False),
                (("--session-affinity-ttl", "2h"), lambda d: d["routing"]["session-affinity-ttl"] == "2h"),
                (("--no-save-cooldown-status",), lambda d: d["save-cooldown-status"] is False)):
            with self.subTest(extra=extra):
                document = self.fresh(*extra)
                self.assertTrue(check(document), document)
                self.assertEqual(policy_lines(self.logs), [POLICY_SETTLED])
                self.assertEqual(self.first.read_text(encoding="utf-8").count(
                    "transient-error-cooldown-seconds"), 1)
                # 带着同样的参数对产物再跑一遍：逐字节不变。
                self.assertEqual(self.run_main(*self.RUN, *extra, config=self.first, output=self.second), 0)
                self.assertEqual(self.second.read_bytes(), self.first.read_bytes())
                self.assertEqual(policy_lines(self.logs), [POLICY_SETTLED])

    def test_a_run_that_wrote_the_file_never_says_the_words_the_window_reads_as_nothing_written(self):
        # 图形界面在运行记录里找「无需改动」四个字，找到就弹「这次没有写任何文件」。
        # 文件已经写出的运行，记录里不能有这四个字。
        self.fresh()
        self.assertTrue(self.first.is_file())
        self.assertEqual(self.lines_with("无需改动"), [])
        self.assertEqual(self.run_main(*self.RUN, config=self.first, output=self.second), 0)
        self.assertTrue(self.second.is_file())
        self.assertEqual(self.lines_with("无需改动"), [])
        self.assertEqual(policy_lines(self.logs), [POLICY_SETTLED])

    def test_policy_options_do_not_reach_a_skeleton_for_the_other_target(self):
        # 这些参数只对官方目标生效：本机改装版目标下骨架按默认取值写。
        document = self.fresh("--cooldown-seconds", "600", "--no-session-affinity", target="native")
        self.assertEqual(document["transient-error-cooldown-seconds"], 300)
        self.assertIs(document["routing"]["session-affinity"], True)

    def test_skipping_the_policy_step_still_leaves_a_complete_skeleton(self):
        document = self.fresh("--no-runtime-policy")
        self.assertEqual(document["transient-error-cooldown-seconds"], 300)
        self.assertIs(document["codex"]["model-level-cooling"], True)

    def test_a_key_removed_upstream_is_left_out_and_said_once(self):
        without = sorted(frozenset(global_keys.tags()) - {"model-level-cooling"})
        clients = SimpleNamespace(refresh_client_contracts=lambda *args, **kwargs: {})
        self.stack.enter_context(patch.object(contracts, "fetch_sources", return_value=({}, "合成来源")))
        self.stack.enter_context(patch.object(contracts, "last_source_issues", return_value=[]))
        self.stack.enter_context(patch.object(contracts, "parse_contracts",
                                              return_value={"global_yaml_tags": without}))
        self.stack.enter_context(patch.object(core, "_client_contracts_module", return_value=clients))
        for target, extra in (("official", ()), ("official", ("--no-runtime-policy",)), ("native", ())):
            with self.subTest(target=target, extra=extra):
                self.assertEqual(self.run_main("--offline", "--no-vendor-sources", "--no-sites", *extra,
                                               target=target, config=self.absent, output=self.first), 0)
                document = yaml.safe_load(self.first.read_text(encoding="utf-8"))
                self.assertNotIn("codex", document)
                self.assertNotIn("claude", document)
                for block in ("codex", "claude"):
                    said = [line for line in self.warnings
                            if "model-level-cooling" in line and block + ".model-level-cooling" in line]
                    self.assertEqual(len(said), 1, self.warnings)


# ---------------------------------------------------------------------------
# 7. 重复条目
# ---------------------------------------------------------------------------

STALE, ENTRY_MODELS = lossless.STALE, lossless.MODELS
DUPLICATE = ('  - api-key: "synthetic-old-key"\n    base-url: "https://old.invalid/v1"\n    priority: 7\n'
             '    headers:\n' + STALE + '      X-Route: "%s"\n' + ENTRY_MODELS)
CLEAN_ENTRY = '  - api-key: "synthetic-old-key"\n    base-url: "https://old.invalid/v1"\n' + ENTRY_MODELS


class DuplicateEntryPlanTests(unittest.TestCase):
    def plan(self, text):
        with patch.object(core, "log"), patch.object(core, "warn"), \
                patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)):
            return core.build_plan(text.split("\n"), [], {}, {}, True)

    def test_plan_records_entries_that_share_key_and_address(self):
        plan = self.plan("port: 8317\ncodex-api-key:\n" + CLEAN_ENTRY * 3)
        self.assertEqual(plan.duplicate_entries, [(core.SECTION_CODEX, "old.invalid", "synthetic-old-key", 3)])

    def test_same_key_on_another_site_or_in_another_section_is_not_a_duplicate(self):
        plan = self.plan("port: 8317\ncodex-api-key:\n" + CLEAN_ENTRY
                         + CLEAN_ENTRY.replace("old.invalid", "second.invalid")
                         + "claude-api-key:\n" + CLEAN_ENTRY.replace("/v1", ""))
        self.assertEqual(plan.duplicate_entries, [])

    def test_hint_is_given_only_when_the_failed_check_is_about_the_duplicate(self):
        plan = core.Plan()
        plan.duplicate_entries = [(core.SECTION_CODEX, "old.invalid", "synthetic-old-key", 2)]
        label = core.credential_id("synthetic-old-key")
        hint = core._duplicate_entry_hint(plan, [f"{core.SECTION_CODEX}: {label} 的 native-responses 未按生成规则生效"])
        for expected in ("重复条目", core.SECTION_CODEX, "old.invalid", "2 条", label, "合并成一条"):
            self.assertIn(expected, hint)
        self.assertNotIn("synthetic-old-key", hint)
        other = core.credential_id("synthetic-other-key")
        self.assertEqual(core._duplicate_entry_hint(plan, [f"{core.SECTION_CODEX}: {other} 的保留字段 prefix 被改动"]), "")
        self.assertEqual(core._duplicate_entry_hint(plan, [f"{core.SECTION_CLAUDE}: {label} 更新后仍未与权威值一致"]), "")
        self.assertEqual(core._duplicate_entry_hint(core.Plan(), ["产出文件不是合法 YAML: synthetic"]), "")


class DuplicateEntryNativeTargetTests(unittest.TestCase):
    """本机改装版目标、带通过校验的运行时能力描述：重复条目必然过不了自检。"""

    setUp = native_fixture.NativeGenerationDefaultsTests.setUp
    run_main = native_fixture.NativeGenerationDefaultsTests.run_main

    def failure(self, source, *extra):
        self.config.write_text(source, encoding="utf-8")
        with self.assertRaises(core.InjectorError) as caught:
            self.run_main(*extra)
        self.assertFalse(self.output.exists(), "拒绝之后不应留下产物")
        return str(caught.exception)

    def test_error_names_the_duplicate_and_what_to_do(self):
        for label, source in (("identical", CLEAN_ENTRY * 2), ("stale", DUPLICATE % "a" * 2),
                              ("not adjacent", CLEAN_ENTRY + CLEAN_ENTRY.replace("old", "mid") + CLEAN_ENTRY)):
            with self.subTest(shape=label):
                message = self.failure("port: 8317\ncodex-api-key:\n" + source)
                self.assertIn("自检未通过，未写出文件", message)
                for expected in ("重复条目", core.SECTION_CODEX, "old.invalid", "2 条", "合并成一条",
                                 core.credential_id("synthetic-old-key")):
                    self.assertIn(expected, message)
                self.assertNotIn("synthetic-old-key", message)
                self.assertNotIn("mid.invalid", message)

    def test_a_single_entry_is_generated_as_before(self):
        self.config.write_text("port: 8317\ncodex-api-key:\n" + CLEAN_ENTRY, encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        self.assertTrue(self.output.is_file())

    def test_duplicates_that_are_not_corrected_still_pass_without_any_remark(self):
        self.config.write_text("port: 8317\ncodex-api-key:\n" + CLEAN_ENTRY * 2, encoding="utf-8")
        self.assertEqual(self.run_main("--no-update-existing"), 0)
        self.assertFalse(any("重复条目" in str(call) for call in core.log.call_args_list + core.warn.call_args_list))


class DuplicateEntryOfficialTargetTests(lossless.Base):
    """官方镜像目标：对账阶段补得齐的重复条目照常写出，结果与以前一样。"""

    def test_identical_duplicates_are_still_written_and_stay_stable(self):
        for label, source in (("clean", CLEAN_ENTRY * 2), ("stale", DUPLICATE % "a" * 2)):
            with self.subTest(shape=label):
                self.source("port: 8317\ncodex-api-key:\n" + source)
                self.assertEqual(self.run_main(), 0)
                document = yaml.safe_load(self.output.read_text(encoding="utf-8"))
                same = [entry for entry in document[core.SECTION_CODEX] if entry["api-key"] == "synthetic-old-key"]
                self.assertEqual(len(same), 2)
                wanted = dict(core.SECTION_HEADERS[core.SECTION_CODEX])["user-agent"]
                self.assertEqual([entry["headers"]["user-agent"] for entry in same], [wanted, wanted])
                self.assertFalse(any("重复条目" in line for line in self.logged), self.logged)
                unchanged, logged = self.rerun_on_own_output()
                self.assertTrue(unchanged)
                self.assertFalse(any("更新既有条目" in line for line in logged), logged)

    def test_a_duplicate_the_self_check_rejects_is_explained(self):
        # 两条的自定义请求头不同：只有第一条被按条目校正，第二条过不了自检（以前也过不了）。
        self.source("port: 8317\ncodex-api-key:\n" + DUPLICATE % "a" + DUPLICATE % "b")
        with self.assertRaises(core.InjectorError) as caught:
            self.run_main()
        message = str(caught.exception)
        self.assertFalse(self.output.exists())
        for expected in ("重复条目", core.SECTION_CODEX, "old.invalid", "2 条"):
            self.assertIn(expected, message)
        self.assertNotIn("synthetic-old-key", message)


# ---------------------------------------------------------------------------
# 8. 就地改写前核对已有的同名备份
# ---------------------------------------------------------------------------

class InPlaceBackupPrecheckTests(unittest.TestCase):
    """--in-place、运行时带原生 WS 能力、同一时刻的备份文件已经存在。

    这一步要读两个文件比内容。它用到的 Path 曾经没有导入：走到这里就是 NameError，
    既有用例因为同时带着 --out（与 --in-place 互斥，提前报了别的错）一直没有走到。
    """

    setUp = websocket_fixture.NativeWebsocketGenerationTests.setUp

    def in_place(self, *extra):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, ["--config", str(self.config), "--accounts", str(self.accounts), "--in-place",
                              "--offline", "--no-vendor-sources", "--no-contracts", "--no-sites", *extra])

    def files(self):
        return {str(path.relative_to(self.base)): path.read_bytes()
                for path in self.base.rglob("*") if path.is_file()}

    def test_existing_backup_is_compared_with_the_source(self):
        with patch.object(core._dt, "datetime") as clock:
            clock.now.return_value.strftime.return_value = "synthetic-fixed-stamp"
            backup = Path(str(self.config) + ".bak-synthetic-fixed-stamp")
            # 内容相同：就是这份源配置的备份，可以继续（预演，不写任何文件）。
            backup.write_bytes(self.config.read_bytes())
            before = self.files()
            self.assertEqual(self.in_place("--dry-run"), 0)
            self.assertEqual(self.files(), before)
            # 内容不同：那是别的东西，不能覆盖，也不能继续。
            backup.write_bytes(b"synthetic operator backup")
            before = self.files()
            with self.assertRaises(core.InjectorError) as caught:
                self.in_place("--dry-run")
            self.assertIn("备份目标已有不同内容", str(caught.exception))
            self.assertEqual(self.files(), before)

    def test_without_an_existing_backup_the_run_is_unaffected(self):
        with patch.object(core._dt, "datetime") as clock:
            clock.now.return_value.strftime.return_value = "synthetic-fixed-stamp"
            before = self.files()
            self.assertEqual(self.in_place("--dry-run"), 0)
            self.assertEqual(self.files(), before)


# ---------------------------------------------------------------------------
# 9. 计划的文案与 build_plan 的调用方式
# ---------------------------------------------------------------------------

def window_counts(lines):
    """图形界面生成完成后从运行记录里取计数的办法（cpa_gui.py 的完成提示），照抄在这里。"""
    found = {}
    for prefix, label in (("新增条目 ", "新增"), ("更新既有条目 ", "更新"), ("跳过 ", "跳过"),
                          ("[恢复候选] ", "恢复候选"), ("实际重开 ", "实际重开")):
        for line in lines:
            text = line.strip()
            if text.startswith(prefix):
                number = text[len(prefix):].split(" ")[0].split("个")[0].strip()
                if number.isdigit() and number != "0":
                    found[label] = int(number)
                break
    return found


class PlanWordingTests(MainHarness):
    RUN = ("--offline", "--no-contracts", "--no-vendor-sources", "--no-sites", "--update-all")
    ENTRY = ('  - api-key: "synthetic-key-%s"\n    base-url: "https://paused%s.fixture.invalid/v1"\n'
             '    weight: 0 # 停用原因\n    models:\n      - name: "gpt-9.1"\n        alias: ""\n')

    def test_window_reports_only_credentials_reopened_in_the_written_configuration(self):
        import cpa_gui
        import site_inventory
        from unittest.mock import Mock

        self.config.write_text("port: 8317\ncodex-api-key:\n" + self.ENTRY % ("a", 1) + self.ENTRY % ("b", 2),
                               encoding="utf-8")
        host = "paused1.fixture.invalid"
        address = f"https://{host}/v1"
        binding = site_inventory.credential_model_binding(address, "synthetic-key-a", core.SECTION_CODEX)
        receipt = {"section": core.SECTION_CODEX, "source": address + "/models",
                   "complete": True, "fetched_at": "2026-12-10T12:00:00+08:00", "models": ["gpt-9.1"]}
        data = {host: {"site": {"credential_model_lists": {binding: receipt}}}}
        (self.base / "site_model_inventory.json").write_text(json.dumps(data), encoding="utf-8")

        self.assertEqual(self.run_main("--unsuppress", *self.RUN), 0)
        plan = window_counts(self.logs)
        self.assertEqual(plan.get("恢复候选"), 2, self.logs)
        self.assertEqual(plan.get("实际重开"), 1, self.logs)
        self.assertEqual(plan.get("新增"), 1, self.logs)
        document = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        paused = [entry for entry in document[core.SECTION_CODEX] if "paused" in entry["base-url"]]
        self.assertEqual([entry["weight"] for entry in paused], [1, 0])
        self.assertEqual(self.output.read_text(encoding="utf-8").count("# 停用原因"), 2)
        self.assertEqual(self.lines_with("删除 weight"), [])

        view = Mock()
        view.site_inventory_var.get.return_value = False
        view.preview_var.get.return_value = False
        view.inplace_var.get.return_value = False
        view.out_var.get.return_value = str(self.output)
        with patch.object(cpa_gui.messagebox, "showinfo") as popup:
            cpa_gui.GenerateTab._finish(view, (0, None, "\n".join(self.logs)))
        self.assertEqual(popup.call_args.args[0], "完成")
        self.assertIn("实际重开 1", popup.call_args.args[1])
        self.assertNotIn("解除压制 2", popup.call_args.args[1])
        summary = json.loads(self.output.with_suffix(".summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["closed_upstreams"]["reopened_final"],
                         [{"section": core.SECTION_CODEX, "host": host, "entries": 1}])



    def test_preview_does_not_report_that_credentials_were_reopened(self):
        self.config.write_text("port: 8317\ncodex-api-key:\n" + self.ENTRY % ("a", 1), encoding="utf-8")
        self.assertEqual(self.run_main("--dry-run", "--unsuppress", *self.RUN), 0)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.lines_with("实际重开"), [])

    def test_nested_scope_ignores_group_suppression_placeholders_and_changed_addresses(self):
        section = core.SECTION_OPENAI
        addresses = [f"https://nested.fixture.invalid:{port}/v1" for port in (8443, 9443, 7443, 6443)]

        def entry(index, *, key_weight=1, paused=False, models=None):
            names = models if models is not None else ["gpt-9.1"]
            return {"base-url": addresses[index], "disabled": paused,
                    "models": [{"name": name} for name in names],
                    "api-key-entries": [{"api-key": "synthetic-nested", "weight": key_weight}]}

        before = {section: [entry(0, key_weight=0), entry(1, paused=True), entry(2, key_weight=0)]}
        after = {section: [entry(0), entry(1, paused=True), entry(2, models=[core.DISABLED_MODEL_NAME]), entry(3)]}
        self.assertEqual(core._effective_reopened_between(before, after),
                         [{"section": section, "host": "nested.fixture.invalid:8443", "entries": 1}])


class BuildPlanCallTests(unittest.TestCase):
    """build_plan 新增的两个开关只能按名字给，默认与以前的行为相同：旧的调用方式不受影响。"""

    STALE_NOTE = f"# {core.STALE_ORDER_MARKER} 合成的过时说明\n"

    def plan(self, **switches):
        text = "port: 8317\n" + self.STALE_NOTE + "codex-api-key:\n" + CLEAN_ENTRY
        with patch.object(core, "log"), patch.object(core, "warn"), \
                patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)):
            return core.build_plan(text.split("\n"), [], {}, {}, True, **switches)

    def test_new_switches_are_keyword_only_and_default_to_the_old_behaviour(self):
        parameters = inspect.signature(core.build_plan).parameters
        for name in ("fix_comments", "canonicalize_models"):
            self.assertIs(parameters[name].kind, inspect.Parameter.KEYWORD_ONLY)
            self.assertIs(parameters[name].default, True)
        # 位置参数的个数和顺序没有变：测试和别的调用方按位置给的那些照旧。
        positional = [name for name, parameter in parameters.items()
                      if parameter.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD]
        self.assertEqual(positional, ["lines", "accounts", "catalog", "priority_overrides", "do_unsuppress",
                                      "allow_same_key_multi_host", "do_regroup", "do_fix_base_urls",
                                      "do_update_existing", "reachable", "manual_extra", "update_hosts"])

    def test_a_caller_that_does_not_know_the_switches_gets_the_same_plan_as_before(self):
        self.assertEqual(self.plan().errata, 1)
        self.assertEqual(self.plan(fix_comments=True, canonicalize_models=True).errata, 1)
        self.assertEqual(self.plan(fix_comments=False).errata, 0)


# ---------------------------------------------------------------------------
# 10. 禁探名单里认不出来的项
# ---------------------------------------------------------------------------

class DenyListEntryErrorTests(MainHarness):
    BAD = ("abc:80:90", "[abc", "example.fixture.invalid:port")

    def test_error_says_which_entry_of_the_deny_list(self):
        for bad in self.BAD:
            with self.subTest(entry=bad):
                with self.assertRaises(core.InjectorError) as caught:
                    core._probe_deny_hosts(["good.fixture.invalid", "", bad])
                message = str(caught.exception)
                self.assertIn("global.probe-deny", message)
                self.assertIn("第 3 项", message)
                self.assertNotIn(bad, message)

    def test_reading_the_list_alone_gives_the_same_reason(self):
        for bad in self.BAD:
            with self.subTest(entry=bad):
                self.sites.write_text(yaml.safe_dump({"version": 1, "global": {"probe-deny": [bad]}, "sites": []}),
                                      encoding="utf-8")
                hosts, problem = core.read_probe_deny(str(self.sites))
                self.assertEqual(hosts, set())
                self.assertIn("global.probe-deny", problem)
                self.assertIn("第 1 项", problem)
                self.assertNotIn(bad, problem)

    def test_generation_stops_with_that_message_instead_of_an_unexpected_error(self):
        for bad in self.BAD:
            with self.subTest(entry=bad):
                self.sites.write_text(yaml.safe_dump({"version": 1, "global": {"probe-deny": [bad]}, "sites": []}),
                                      encoding="utf-8")
                with self.assertRaises(core.InjectorError) as caught:
                    self.run_main("--offline", "--no-contracts", "--no-vendor-sources", "--sites", str(self.sites))
                self.assertIn("global.probe-deny 的第 1 项", str(caught.exception))
                self.assertFalse(self.output.exists())


# ---------------------------------------------------------------------------
# 11. 检测得出的提示对带端口的站同样查得到
# ---------------------------------------------------------------------------

class ProbeHintOnPortedSiteTests(ProbeHarness):
    def test_retired_tls_check_records_no_hint_for_the_ported_site(self):
        self.claude_source("https://ported.fixture.invalid:8443", "https://plain.fixture.invalid")

        self.assertEqual(self.run_main("--no-sites", "--probe-site", "https://ported.fixture.invalid:8443", "--probe-tls"), 2)
        self.assertEqual(self.probed, [])
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()


class ProbeGatedDisabledReopenTests(ProbeHarness):
    RUN = ("--no-sites", "--no-contracts", "--no-vendor-sources",
           "--probe-all", "--no-live-model-audit")
    ORIGIN = "https://disabled.fixture.invalid/v1"
    KEY = "synthetic-disabled-key"

    def setUp(self):
        super().setUp()
        self.stack.enter_context(patch.object(core._site_inventory_module(), "classify_site_platform",
            return_value={"group": "other", "platform": "other", "status": "fixture"}))

    def disabled_source(self):
        self.config.write_text(
            "port: 8317\n"
            "codex-api-key:\n"
            f'  - api-key: "{self.KEY}"\n'
            f'    base-url: "{self.ORIGIN}"\n'
            "    weight: 0\n"
            "    excluded-models: [\"*\"]\n"
            "    models:\n"
            "      - name: cpa-disabled-placeholder\n"
            "        alias: \"\"\n",
            encoding="utf-8")
        self.accounts.write_text(f"{self.ORIGIN},{self.KEY},codex\n", encoding="utf-8")

    def output_entry(self):
        document = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        return document[core.SECTION_CODEX][0]

    def test_successful_probe_with_selected_codex_model_reopens_the_matching_credential(self):
        self.disabled_source()
        self.answers = {self.ORIGIN: ["gpt-9.1"]}
        with patch.object(core, "models_for", return_value=["gpt-9.1"]):
            self.assertEqual(self.run_main(*self.RUN), 0)
        entry = self.output_entry()
        self.assertEqual(entry["weight"], 1)
        self.assertNotIn("*", entry.get("excluded-models", []))
        self.assertEqual([model["name"] for model in entry["models"]], ["gpt-9.1"])

    def test_current_success_reports_exact_credential_and_honors_explicit_freeze(self):
        for flags, restored in (((), True), (("--unsuppress",), True), (("--no-unsuppress",), False),
                                (("--no-update-existing",), False)):
            with self.subTest(flags=flags):
                self.disabled_source()
                self.answers = {self.ORIGIN: ["gpt-9.1"]}
                with patch.object(core, "models_for", return_value=["gpt-9.1"]):
                    self.assertEqual(self.run_main(*self.RUN, *flags), 0)
                entry = self.output_entry()
                self.assertEqual(entry["weight"], int(restored))
                self.assertEqual("*" in entry.get("excluded-models", []), not restored)
                reported = json.loads(self.output.with_suffix(".summary.json").read_text(encoding="utf-8"))["closed_upstreams"]
                expected = [{"section": core.SECTION_CODEX, "host": "disabled.fixture.invalid", "entries": 1}] if restored else []
                for field in ("reopened", "reopened_by_probe", "reopened_final"):
                    self.assertEqual(reported[field], expected)
                self.assertNotIn(self.KEY, json.dumps(reported))

    def test_current_directory_still_cannot_rewrite_ambiguous_multiline_exclusions(self):
        self.disabled_source()
        self.config.write_text(self.config.read_text(encoding='utf8').replace(
            'excluded-models: ["*"]', 'excluded-models: [\n      "*", # keep reason\n      "gpt-8"\n    ]'), encoding='utf8')
        self.answers = {self.ORIGIN: ["gpt-9.1"]}
        with patch.object(core, 'models_for', return_value=['gpt-9.1']):
            self.assertEqual(self.run_main(*self.RUN), 0)
        self.assertEqual(self.output_entry()['excluded-models'], ['*', 'gpt-8'])
        self.assertEqual(self.output_entry()['weight'], 0)
        self.assertIn('# keep reason', self.output.read_text(encoding='utf8'))
        self.assertEqual(len([line for line in self.warnings if '不能安全改写' in line]), 1)
        closed = json.loads(self.output.with_suffix('.summary.json').read_text(encoding='utf8'))['closed_upstreams']
        self.assertEqual(closed['reopened_final'], [])
        self.assertEqual(closed['kept_unrecognized'], [{'section': core.SECTION_CODEX, 'host':'disabled.fixture.invalid','entries':1}])

    def test_unverified_credential_without_history_has_no_active_model(self):
        self.disabled_source()
        self.answers = {self.ORIGIN: []}
        self.assertEqual(self.run_main(*self.RUN), 0)
        entry = self.output_entry()
        self.assertEqual([r["name"] for r in entry["models"]], [core.DISABLED_MODEL_NAME])
        self.assertEqual(entry["weight"], 0)
        self.assertIn("*", entry["excluded-models"])

    def test_empty_probe_keeps_the_credential_disabled(self):
        self.disabled_source()
        self.answers = {self.ORIGIN: []}
        with patch.object(core, "models_for", return_value=[core.DISABLED_MODEL_NAME]):
            self.assertEqual(self.run_main(*self.RUN), 0)
        entry = self.output_entry()
        self.assertEqual(entry["weight"], 0)
        self.assertIn("*", entry["excluded-models"])
