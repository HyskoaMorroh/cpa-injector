"""保护模式（默认）冻结的是模型清单、顺序和注释；参数照常校正。

全部为合成数据：站点、密钥、模型名都是假的，不发任何网络请求。
"""
from fixture_generation import generate_fixture
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import copy
from datetime import datetime
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import site_inventory


MODELS = {"claude": ["claude-opus-9-1"], "codex": ["gpt-9.1"],
          "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"]}
OLD_HOST = "old.invalid"
NEW_HOST = "new.invalid"
# 既有条目故意写成「参数过时 + 模型清单与当前策略不同」，并在模型块里夹一条备注。
SOURCE = """port: 8317
codex-api-key:
  # 这条备注属于旧站，位置不能动
  - api-key: "synthetic-old-key"
    base-url: "https://old.invalid/v1"
    priority: 7 # 手工定的档位
    headers:
      user-agent: "synthetic-stale-client/0.0.1"
      X-Route: "team-a"
    models:
      # 站方只开了这一个
      - name: "gpt-8.0-legacy"
        alias: ""
"""


class PreserveModeParameterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.config = self.base / "source.yaml"
        self.accounts = self.base / "accounts.txt"
        self.sites = self.base / "sites.yaml"
        self.output = self.base / "output" / "config.yaml"
        self.config.write_text(SOURCE, encoding="utf-8")
        self.accounts.write_text(f"https://{NEW_HOST},synthetic-new-key,codex\n", encoding="utf-8")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name in ("SECTION_FIELDS", "SECTION_FIELD_TYPES", "CONFIG_STRUCTS", "SITE_SECTIONS",
                     "ACTIVE_CATALOG", "MODEL_ENTRY_FIELDS_BY_SECTION", "MODEL_ENTRY_FIELD_TYPES_BY_SECTION"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        self.stack.enter_context(patch.object(core, "program_dir", return_value=str(self.base)))
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value={}))
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)))
        self.logged = []
        for name in ("log", "warn"):
            self.stack.enter_context(patch.object(
                core, name, side_effect=lambda *parts, **_kw: self.logged.append(" ".join(map(str, parts)))))
        for target, name in ((socket, "create_connection"), (socket.socket, "connect"),
                             (core.urllib.request, "urlopen")):
            self.stack.enter_context(patch.object(target, name, side_effect=AssertionError("network forbidden")))

    def declare(self, **props):
        self.sites.write_text(yaml.safe_dump({"version": 1, "sites": [{"host": OLD_HOST, "sections": {
            core.SECTION_CODEX: {"mode": "append", "props": props}}}]}), encoding="utf-8")

    def run_main(self, *extra, sites=False):
        args = ["--target", "official", "--config", str(self.config), "--accounts", str(self.accounts),
                "--out", str(self.output), "--offline", "--no-contracts", "--no-vendor-sources"]
        args.extend(["--sites", str(self.sites)] if sites else ["--no-sites"])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, [*args, *extra])

    def save_old_site_directory(self, base=None):
        base = base or f"https://{OLD_HOST}/v1"
        binding = site_inventory.credential_model_binding(base, "synthetic-old-key", core.SECTION_CODEX)
        record = {"section": core.SECTION_CODEX, "source": base + "/models",
                  "fetched_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                  "complete": True, "models": ["gpt-9.1"]}
        data = {OLD_HOST: {"site": {"credential_model_lists": {binding: record}}}}
        (self.base / "site_model_inventory.json").write_text(json.dumps(data), encoding="utf-8")

    def entries(self):
        document = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        return {entry["api-key"]: entry for entry in document[core.SECTION_CODEX]}

    def assert_old_models_untouched(self):
        text = self.output.read_text(encoding="utf-8")
        self.assertIn('    models:\n      # 站方只开了这一个\n      - name: "gpt-8.0-legacy"\n        alias: ""\n', text)
        self.assertEqual(self.entries()["synthetic-old-key"]["models"], [{"name": "gpt-8.0-legacy", "alias": ""}])

    def test_catalogue_only_candidates_are_disabled_in_normal_output(self):
        self.assertEqual(self.run_main(), 0)
        entries = self.entries()
        # Existing credentials absent from accounts.txt have no matching
        # per-key evidence and must keep their original model declaration.
        self.assertEqual(entries["synthetic-old-key"]["models"], [{"name": "gpt-8.0-legacy", "alias": ""}])
        candidate = entries["synthetic-new-key"]
        self.assertEqual([model["name"] for model in candidate["models"]], [core.DISABLED_MODEL_NAME])
        self.assertEqual(candidate["weight"], 0)
        self.assertEqual(candidate["excluded-models"], ["*"])

    def test_normal_output_keeps_existing_unproven_openai_keys_and_uses_typed_history(self):
        base = "https://anyrouter.top/v1"
        synthetic_keys = [f"synthetic-compat-{index}" for index in range(4)]
        source = yaml.safe_load(SOURCE)
        source[core.SECTION_OPENAI] = [{
            "name": "existing-compat", "base-url": base,
            "api-key-entries": [{"api-key": key} for key in synthetic_keys],
            "models": [{"name": "gpt-8.0-legacy", "alias": ""}],
        }]
        self.config.write_text(yaml.safe_dump(source), encoding="utf-8")
        stale = {"source": base + "/models", "fetched_at": "2026-12-09T12:00:00+08:00",
                 "complete": True, "models": ["gpt-9.1"]}
        binding = site_inventory.credential_model_binding(base, synthetic_keys[0])
        history = {"anyrouter.top": {"site": {"credential_model_lists": {binding: stale}}}}
        inventory = self.base / "site_model_inventory.json"
        inventory.write_text(json.dumps(history), encoding="utf-8")

        self.assertEqual(self.run_main(), 0)
        result = yaml.safe_load(self.output.read_text(encoding="utf-8"))[core.SECTION_OPENAI][0]
        self.assertEqual([row["api-key"] for row in result["api-key-entries"]], synthetic_keys)
        # An incomplete, untyped inventory record is not credential evidence.
        # Preserve existing models and per-key fields instead of disabling them.
        self.assertTrue(all("weight" not in row for row in result["api-key-entries"]))
        self.assertEqual(result["models"], [{"name": "gpt-8.0-legacy", "alias": ""}])

        stale["section"] = core.SECTION_OPENAI
        inventory.write_text(json.dumps(history), encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        groups = yaml.safe_load(self.output.read_text(encoding="utf-8"))[core.SECTION_OPENAI]
        # A typed, retained directory belongs to the first credential alone.
        rows = [(row, group["models"]) for group in groups for row in group["api-key-entries"]]
        self.assertEqual([row for row, _ in rows], source[core.SECTION_OPENAI][0]["api-key-entries"])
        self.assertEqual([m["name"] for m in rows[0][1]], ["gpt-9.1"])
        for _, models in rows[1:]:
            self.assertEqual(models, source[core.SECTION_OPENAI][0]["models"])

    def test_declared_property_reaches_an_unselected_site_and_models_stay_frozen(self):
        # 回归：这里曾经直接「站点属性未按声明生效」而拒绝写文件。
        self.declare(**{"proxy-url": "socks5://127.0.0.1:1080"})
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        entries = self.entries()
        self.assertEqual(entries["synthetic-old-key"]["proxy-url"], "socks5://127.0.0.1:1080")
        self.assertNotIn("proxy-url", entries["synthetic-new-key"])
        self.assert_old_models_untouched()

    def test_parameters_of_an_unselected_site_are_corrected_and_reported(self):
        self.assertEqual(self.run_main("--preserve-unselected"), 0)
        old = self.entries()["synthetic-old-key"]
        headers = {name.lower(): value for name, value in old["headers"].items()}
        for name, value in core.SECTION_HEADERS[core.SECTION_CODEX]:
            self.assertEqual(headers[name.lower()], value)
        self.assertEqual(headers["x-route"], "team-a")
        statuses = {rule["status"] for rule in old["request-scoped-errors"]}
        self.assertTrue({status for status, _matches, _action in core.COOLDOWN_RULES} <= statuses)
        self.assertEqual(old["priority"], 7)
        self.assertEqual(old["weight"], 1)
        self.assert_old_models_untouched()
        text = self.output.read_text(encoding="utf-8")
        self.assertIn("  # 这条备注属于旧站，位置不能动\n", text)
        self.assertIn("priority: 7 # 手工定的档位", text)
        # 计划里要如实写出改了什么，而不是只说「跳过」。
        self.assertTrue(any("更新既有条目 1 个" in line for line in self.logged))
        self.assertFalse(any("models:" in line and "移除" in line for line in self.logged))

    def test_repeat_run_on_own_output_is_byte_identical(self):
        self.declare(**{"proxy-url": "socks5://127.0.0.1:1080"})
        self.assertEqual(self.run_main(sites=True), 0)
        first = self.output.read_bytes()
        self.config.write_bytes(first)
        self.accounts.write_text(f"https://{NEW_HOST},synthetic-new-key,codex\n", encoding="utf-8")
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(self.output.read_bytes(), first)

    def test_update_site_puts_the_host_back_into_model_refresh(self):
        self.save_old_site_directory()
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        names = [model["name"] for model in self.entries()["synthetic-old-key"]["models"]]
        self.assertIn("gpt-9.1", names)
        self.assertNotIn("gpt-8.0-legacy", names)

    def test_update_all_still_refreshes_every_site(self):
        self.save_old_site_directory()
        self.assertEqual(self.run_main("--update-all"), 0)
        names = [model["name"] for model in self.entries()["synthetic-old-key"]["models"]]
        self.assertIn("gpt-9.1", names)

    def test_freeze_preserves_excluded_weight_without_reopening(self):
        text = SOURCE.replace('    priority:', '    weight: 1\n    excluded-models: ["*"]\n    priority:')
        self.config.write_text(text, encoding="utf8")
        self.assertEqual(self.run_main("--no-update-existing"), 0, self.logged[-3:])
        self.assertEqual(self.entries()["synthetic-old-key"], yaml.safe_load(text)["codex-api-key"][0])

    def test_no_update_existing_leaves_the_old_entry_alone(self):
        self.assertEqual(self.run_main("--no-update-existing"), 0)
        old = self.entries()["synthetic-old-key"]
        self.assertEqual(old["headers"], {"user-agent": "synthetic-stale-client/0.0.1", "X-Route": "team-a"})
        self.assertNotIn("request-scoped-errors", old)
        self.assert_old_models_untouched()

    def test_site_level_update_switch_refreshes_models_without_a_site_argument(self):
        # 保护未选站时，站点声明的 update: true 仍会刷新这个站，并保持其他站冻结。
        self.config.write_text(SOURCE + SOURCE.split("codex-api-key:\n", 1)[1]
                               .replace("synthetic-old-key", "synthetic-other-key")
                               .replace("old.invalid", "frozen.invalid"), encoding="utf-8")
        self.sites.write_text(yaml.safe_dump({"version": 1, "sites": [
            {"host": OLD_HOST, "update": True, "sections": {}},
            {"host": "frozen.invalid", "sections": {}}]}), encoding="utf-8")
        self.save_old_site_directory()
        self.assertEqual(self.run_main("--preserve-unselected", sites=True), 0)
        entries = self.entries()
        self.assertEqual([m["name"] for m in entries["synthetic-old-key"]["models"]], ["gpt-9.1"])
        self.assertEqual([m["name"] for m in entries["synthetic-other-key"]["models"]], ["gpt-8.0-legacy"])
        self.assertTrue(any("update: true" in line and OLD_HOST in line for line in self.logged))
        self.assertFalse(any("frozen.invalid" in line and "update: true" in line for line in self.logged))

    def test_site_level_update_switch_must_be_a_real_boolean(self):
        self.sites.write_text(yaml.safe_dump({"version": 1, "sites": [
            {"host": OLD_HOST, "update": "true", "sections": {}}]}), encoding="utf-8")
        with self.assertRaisesRegex(core.InjectorError, "update 必须为 true 或 false"):
            self.run_main(sites=True)
        self.assertFalse(self.output.exists())

    def test_saved_directory_is_not_live_reactivation_evidence_with_either_switch(self):
        closed = SOURCE + "    excluded-models:\n      - '*'\n"
        self.config.write_text(closed, encoding="utf-8")
        self.save_old_site_directory()
        self.assertEqual(self.run_main("--unsuppress"), 0)
        self.assertEqual(self.entries()["synthetic-old-key"]["excluded-models"], ["*"])
        self.assertTrue(any("保持停用" in line for line in self.logged))
        self.config.write_text(closed, encoding="utf-8")
        self.logged.clear()
        self.assertEqual(self.run_main("--no-unsuppress"), 0)
        self.assertEqual(self.entries()["synthetic-old-key"]["excluded-models"], ["*"])
        self.assertTrue(any("保持停用" in line for line in self.logged))

    def test_frozen_site_without_any_model_source_does_not_block_generation(self):
        # 未勾选的站不重算模型，所以「当前策略算不出模型」不该让整次生成失败。
        empty = {kind: [] for kind in MODELS}
        empty["codex"] = ["gpt-9.1"]
        with patch.object(core, "build_plan_models", return_value=empty):
            self.assertEqual(self.run_main("--preserve-unselected"), 0)
        self.assert_old_models_untouched()


class EntryBlockParsingTests(unittest.TestCase):
    ENTRY = ['  - api-key: "synthetic-key"',
             '    base-url: "https://fixture.invalid/v1"',
             "    headers:",
             '      user-agent: "synthetic-client"',
             "",
             '      X-Route: "team-a"',
             "    models:",
             "",
             '      - name: "gpt-9.1"',
             "",
             '        alias: ""',
             "",
             "    weight: 1"]

    def blocks(self, lines):
        return core._parse_entry_blocks(lines, 0, len(lines))[1]

    def test_blank_lines_inside_a_nested_block_stay_with_that_block(self):
        # 回归：空行曾把块截断，后面的续行成了无主块，条目重建时整段丢失
        # （自定义请求头、手工分组的模型都会这样消失）。
        blocks = self.blocks(self.ENTRY)
        self.assertEqual([name for name, _ in blocks], ["api-key", "base-url", "headers", "models", "weight"])
        by_name = dict(blocks)
        self.assertIn('      X-Route: "team-a"', by_name["headers"])
        self.assertIn('      - name: "gpt-9.1"', by_name["models"])
        self.assertIn('        alias: ""', by_name["models"])
        # 有内容的行一行不少、顺序不变；块内部的空行跟着所在的块走。
        flat = [line for _name, block in blocks for line in block]
        self.assertEqual([line for line in flat if line.strip()],
                         [line for line in self.ENTRY if line.strip()])
        self.assertEqual(by_name["headers"], self.ENTRY[2:6])
        self.assertEqual(by_name["models"], self.ENTRY[6:11])

    def test_blank_line_before_the_next_field_still_ends_the_block(self):
        lines = ['  - api-key: "synthetic-key"', "    headers:", '      X-Route: "team-a"', "",
                 "    # 属于 weight 的备注", "    weight: 1"]
        blocks = self.blocks(lines)
        by_name = {name: block for name, block in blocks if name}
        self.assertEqual(by_name["headers"], ["    headers:", '      X-Route: "team-a"'])
        self.assertNotIn("    # 属于 weight 的备注", by_name["headers"])

    def test_text_without_blank_lines_parses_exactly_as_before(self):
        compact = [line for line in self.ENTRY if line.strip()]
        blocks = self.blocks(compact)
        self.assertEqual([line for _name, block in blocks for line in block], compact)
        self.assertEqual([name for name, _ in blocks], ["api-key", "base-url", "headers", "models", "weight"])


class UpdateReasonTests(unittest.TestCase):
    """compute_entry_update 只在真有改动时才给出更新原因。"""

    def blocks(self, models):
        body = core.render_entry(core.SECTION_CODEX, "synthetic-key", "https://fixture.invalid/v1", 0,
                                 models, "fixture-stamp", "fixture")
        return core._parse_entry_blocks(body, 0, len(body))[1]

    def test_plain_and_alias_registrations_of_one_model_are_not_duplicates(self):
        # 回归：裸名 + 站点别名曾被当成「等效重复」，这类条目每次运行都被整条重建。
        paired = [core.ModelSpec("gpt-9.1"),
                  core.ModelSpec("gpt-9.1", alias="gpt-9.1-fix", force_mapping=True)]
        with patch.object(core, "ACTIVE_CATALOG", {}), patch.object(core, "SITE_SECTIONS", {}):
            self.assertIsNone(core.compute_entry_update(
                core.SECTION_CODEX, "fixture.invalid", self.blocks(paired), 0, paired, props={"weight": 1}))

    def test_real_duplicates_are_still_merged(self):
        doubled = [core.ModelSpec("gpt-9.1"), core.ModelSpec("gpt-9.1")]
        with patch.object(core, "ACTIVE_CATALOG", {}), patch.object(core, "SITE_SECTIONS", {}):
            result = core.compute_entry_update(
                core.SECTION_CODEX, "fixture.invalid", self.blocks(doubled), 0,
                [core.ModelSpec("gpt-9.1")], props={"weight": 1})
        self.assertIsNotNone(result)
        body, reasons = result
        self.assertTrue(any("等效重复" in reason for reason in reasons), reasons)
        self.assertEqual(sum(1 for line in body if line.strip() == '- name: "gpt-9.1"'), 1)

    def test_a_name_that_already_matches_the_wanted_list_is_not_reported_for_rewriting(self):
        # 回归：站点声明的真实模型 ID 与目录写法不同（4-5 / 4.5）时，
        # 每次运行都报「统一为目录写法」，实际一个字也不改。
        wanted = [core.ModelSpec("claude-haiku-9-5")]
        with patch.object(core, "ACTIVE_CATALOG", {}), patch.object(core, "SITE_SECTIONS", {}), \
                patch.object(core, "canonical_model_name", side_effect=lambda name: name.replace("9-5", "9.5")):
            self.assertIsNone(core.compute_entry_update(
                core.SECTION_CODEX, "fixture.invalid", self.blocks(wanted), 0, wanted, props={"weight": 1}))


if __name__ == "__main__":
    unittest.main()
