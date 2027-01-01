"""网站核对清单、站点分类文档、重开清单与保护模式的更新范围。

这些地方早先的实现出过问题，这里把正确的行为固定下来：清单拿别的站点的页面当依据、排在检测结果前面、
取到清单后跳过别名派生与过滤；写进 Word 报告的自动章节第二次运行起不再更新，还会删掉章节后面的内容；
重开已关闭的上游只有总数、看不出是哪些站。全部为合成数据：站点、密钥、模型名都是假的，不发任何网络请求。
"""
from fixture_generation import generate_fixture
import copy
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import site_docs
import site_inventory
import test_entry_rebuild_lossless as lossless

OLD_HOST, NEW_HOST = lossless.OLD_HOST, lossless.NEW_HOST
HEAD, STALE, MODELS = lossless.HEAD, lossless.STALE, lossless.MODELS
SOURCE = HEAD + "    headers:\n" + STALE + MODELS
LISTED = ["gpt-7.5-site", "gpt-7.5-site-pro", "gpt-7.4-site", "gpt-7.3-site"]


_TOKEN = re.compile(r'<(/?)([A-Za-z_][\w:.\-]*)((?:\s+[\w:.\-]+="[^"<]*")*)\s*(/?)>|<\?xml[^>]*\?>')


def well_formed(text):
    """生成出来的 WordprocessingML 标签是否成对、嵌套是否正确（不用 XML 解析器）。"""
    stack, position = [], 0
    for match in _TOKEN.finditer(text):
        between = text[position:match.start()]
        if "<" in between or ">" in between or re.search(r"&(?!(?:lt|gt|amp|quot|apos);)", between):
            return False
        position = match.end()
        if match.group(0).startswith("<?"):
            continue
        if match.group(1):
            if not stack or stack.pop() != match.group(2):
                return False
        elif not match.group(4):
            stack.append(match.group(2))
    return not stack and "<" not in text[position:]


def inventory_file(base, body, name="site_model_inventory.json"):
    path = Path(base) / name
    path.write_text(json.dumps(body, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def listed(models=LISTED, **extra):
    item = {"source": "合成数据", "fetched_at": "2026-11-27T04:47:00+08:00", "complete": True, "models": list(models)}
    item.update(extra)
    return item


class InventoryFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_missing_file_means_no_inventory(self):
        self.assertEqual(site_inventory.load(str(self.base / "absent.json")), ({}, []))

    def test_unreadable_content_is_an_error_not_an_empty_inventory(self):
        for text in ("{not json", "[]", '"text"'):
            with self.subTest(text=text):
                path = self.base / "broken.json"
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(site_inventory.InventoryError):
                    site_inventory.load(str(path))

    def test_only_complete_non_empty_sections_take_effect(self):
        path = inventory_file(self.base, {
            "HTTPS://Old.Invalid/v1": {
                "site": {"category": "a", "page": "https://old.invalid/models", "note": "合成"},
                core.SECTION_CODEX: listed(),
                core.SECTION_CLAUDE: listed(["claude-x"], complete=False),
                core.SECTION_GEMINI: listed([]),
            }})
        data, problems = site_inventory.load(str(path))
        self.assertEqual(site_inventory.section(data, OLD_HOST, core.SECTION_CODEX)["models"], LISTED)
        self.assertEqual(site_inventory.section(data, "OLD.invalid", core.SECTION_CODEX)["models"], LISTED)
        self.assertIsNone(site_inventory.section(data, OLD_HOST, core.SECTION_CLAUDE))
        self.assertEqual(site_inventory.section(data, OLD_HOST, core.SECTION_GEMINI)["models"], [])
        self.assertIsNone(site_inventory.section(data, OLD_HOST, "site"), "分类信息不是模型段")
        self.assertIsNone(site_inventory.section(data, "other.invalid", core.SECTION_CODEX))
        self.assertEqual(site_inventory.site_info(data, OLD_HOST),
                         {"category": "A", "page": "https://old.invalid/models", "note": "合成"})
        self.assertEqual(site_inventory.site_info(data, "other.invalid")["category"], "")
        self.assertEqual(site_inventory.checked_on(data[OLD_HOST][core.SECTION_CODEX]), "2026-11-27")
        self.assertEqual(problems, [])

    def test_donehub_catalog_records_keep_last_complete_result_and_latest_failure(self):
        path = self.base / "site_model_inventory.json"
        host = "ai.hybgzs.com"
        source = f"https://{host}/api/available_model"
        site_inventory.record_donehub_catalog(str(path), host, {
            "source": source, "fetched_at": "2026-12-16T10:00:00+08:00", "status": "complete",
            "complete": True, "reason": "donehub_available_model_signature", "http_status": 200,
            "transport": "direct", "model_count": 2, "models": ["gpt-6-astra", "claude-4-sonnet"],
        })
        site_inventory.record_donehub_catalog(str(path), host, {
            "source": source, "fetched_at": "2026-12-16T11:00:00+08:00", "status": "unavailable",
            "complete": False, "reason": "http_error", "http_status": 403,
            "transport": "direct", "model_count": 0, "models": [],
        })
        data, problems = site_inventory.load(str(path))
        info = site_inventory.site_info(data, host)
        self.assertEqual(problems, [])
        self.assertEqual(info["donehub_catalog"]["models"], ["gpt-6-astra", "claude-4-sonnet"])
        self.assertEqual(info["donehub_catalog_attempt"]["http_status"], 403)
        self.assertEqual(site_inventory.checked_on(info["donehub_catalog"]), "2026-12-16")

    def test_malformed_sections_are_skipped_and_named(self):
        path = inventory_file(self.base, {
            OLD_HOST: {core.SECTION_CODEX: {"complete": True, "models": "gpt-x"},
                       core.SECTION_CLAUDE: listed(["claude-x"], complete="yes")},
            "OLD.INVALID": {core.SECTION_CODEX: listed()},
            "": {core.SECTION_CODEX: listed()}})
        data, problems = site_inventory.load(str(path))
        self.assertIsNone(site_inventory.section(data, OLD_HOST, core.SECTION_CODEX))
        self.assertIsNone(site_inventory.section(data, OLD_HOST, core.SECTION_CLAUDE), "complete 写成字符串不算 true")
        self.assertEqual(len(problems), 4, problems)


class InventoryRefreshTests(unittest.TestCase):
    PAGE = ('<a data-model="gpt-7.6-site">x</a><a data-model="gpt-7.5-site">x</a>'
            '<a data-model="gpt-7.6-preview">x</a><a data-model="gpt-7.6-site">dup</a>'
            '<a data-model="bad name with spaces">x</a>').encode("utf-8")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.calls = []

    def recipe(self, **extra):
        body = {"url": "https://pages.invalid/models", "pattern": 'data-model="([^"]+)"',
                "exclude": ["gpt-7.6-preview"]}
        body.update(extra)
        return body

    def write(self, recipe, host=OLD_HOST):
        return inventory_file(self.base, {host: {core.SECTION_CODEX: listed(refresh=recipe)}})

    def fetch(self, url, user_agent, timeout):
        self.calls.append(url)
        return self.PAGE

    def test_models_come_from_the_registered_page(self):
        path = self.write(self.recipe())
        notes = site_inventory.refresh(str(path), fetch=self.fetch)
        item = json.loads(path.read_text(encoding="utf-8"))[OLD_HOST][core.SECTION_CODEX]
        self.assertEqual(item["models"], ["gpt-7.6-site", "gpt-7.5-site"])
        self.assertEqual(item["source"], "https://pages.invalid/models")
        self.assertNotEqual(item["fetched_at"], "2026-11-27T04:47:00+08:00")
        self.assertEqual(self.calls, ["https://pages.invalid/models"])
        self.assertTrue(any("新增 gpt-7.6-site" in note and "gpt-7.4-site" in note for note in notes), notes)

    def test_a_denied_site_or_page_host_is_never_fetched(self):
        for denied in (OLD_HOST, "pages.invalid"):
            with self.subTest(denied=denied):
                self.calls.clear()
                path = self.write(self.recipe())
                before = path.read_bytes()
                notes = site_inventory.refresh(
                    str(path), fetch=self.fetch,
                    allowed=lambda host: (host != denied, "合成的禁探原因"))
                self.assertEqual(self.calls, [])
                self.assertEqual(path.read_bytes(), before)
                self.assertTrue(any("不允许读取" in note for note in notes), notes)

    def test_unsafe_or_broken_recipes_are_not_fetched(self):
        cases = {"http": self.recipe(url="http://pages.invalid/models"),
                 "credentials": self.recipe(url="https://user:secret@pages.invalid/models"),
                 "bad pattern": self.recipe(pattern="data-model=\"([^\"]+"),
                 "no group": self.recipe(pattern="data-model")}
        for label, recipe in cases.items():
            with self.subTest(case=label):
                self.calls.clear()
                path = self.write(recipe)
                before = path.read_bytes()
                notes = site_inventory.refresh(str(path), fetch=self.fetch)
                self.assertEqual(self.calls, [])
                self.assertEqual(path.read_bytes(), before)
                self.assertFalse(any("secret" in note for note in notes), notes)

    def test_a_page_without_models_or_a_failed_request_keeps_the_old_list(self):
        def failing(url, user_agent, timeout):
            raise OSError("synthetic network failure")

        for label, fetch in (("empty", lambda *_a: b"<html>redesigned</html>"), ("error", failing)):
            with self.subTest(case=label):
                path = self.write(self.recipe())
                before = path.read_bytes()
                notes = site_inventory.refresh(str(path), fetch=fetch)
                self.assertEqual(path.read_bytes(), before)
                self.assertTrue(any("保留原清单" in note for note in notes), notes)

    def test_nothing_registered_means_nothing_is_fetched(self):
        path = inventory_file(self.base, {OLD_HOST: {core.SECTION_CODEX: listed()}})
        notes = site_inventory.refresh(str(path), fetch=self.fetch)
        self.assertEqual(self.calls, [])
        self.assertTrue(any("没有任何一段登记了读取配方" in note for note in notes), notes)

    def test_the_module_names_no_site_and_no_model(self):
        source = Path(site_inventory.__file__).read_text(encoding="utf-8")
        for module_source in (source, Path(site_docs.__file__).read_text(encoding="utf-8")):
            hosts = set(re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:top|org|dev|vip|lol|cc|xyz|me|cn|space|app|casa)\b",
                                   module_source))
            self.assertEqual(hosts - {"schemas.openxmlformats.org"}, set(), "站点名只能写在数据文件里")


class InventoryInGenerationTests(lossless.Base):
    def test_site_public_listing_is_reported_without_registering_its_models_for_a_credential(self):
        public = {"source": f"https://{OLD_HOST}/pricing", "fetched_at": "2026-11-29T13:32:23+08:00",
                  "complete": True, "models": ["gpt-99-public-only"]}
        self.inventory({OLD_HOST: {"site": {"public_listing": public}, core.SECTION_CODEX: listed()}})
        self.assertEqual(self.run_main("--preserve-unselected", "--update-site", OLD_HOST), 0)
        self.assertIn("gpt-99-public-only", self.names())
        data, problems = site_inventory.load(str(self.base / site_inventory.DEFAULT_NAME))
        self.assertEqual(problems, [])
        self.assertEqual(site_inventory.site_info(data, OLD_HOST)["public_listing"], public)
        output = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        rows = site_docs.collect_rows(output, data, declared={}, used={}, scope={},
                                      inventory_module=site_inventory, host_of=core.host_of)
        row = next(row for row in rows if row["host"] == OLD_HOST)
        self.assertIn("站方公布 1 个", row["inventory"])
        self.assertIn("2026-11-29", row["inventory"])
        self.assertIsNone(site_inventory.section({OLD_HOST: {"site": {"public_listing": public}}},
                                                  OLD_HOST, core.SECTION_CODEX))

    def test_site_authenticated_listing_is_reported_separately_with_login_time(self):
        authenticated = {"source": f"https://{OLD_HOST}/pricing", "fetched_at": "2026-12-30T02:47:43+08:00",
                         "complete": True, "models": ["gpt-auth-only"], "login_verified": True,
                         "account_fingerprint": "0123456789ab", "site_user_fingerprint": "abcdef012345",
                         "page_count": 1, "generation_scope": "site", "source_kind": "website_session"}
        self.inventory({OLD_HOST: {"site": {"authenticated_listing": authenticated}, core.SECTION_CODEX: listed()}})
        data, problems = site_inventory.load(str(self.base / site_inventory.DEFAULT_NAME))
        self.assertEqual(problems, [])
        self.assertEqual(site_inventory.site_info(data, OLD_HOST)["authenticated_listing"], authenticated)
        output = {core.SECTION_CODEX: [{"base-url": f"https://{OLD_HOST}", "models": []}]}
        rows = site_docs.collect_rows(output, data, declared={}, used={}, scope={},
                                      inventory_module=site_inventory, host_of=core.host_of)
        row = next(row for row in rows if row["host"] == OLD_HOST)
        self.assertIn("核验登录目录 1 个", row["inventory"])
        self.assertIn("2026-12-30T02:47:43+08:00", row["inventory"])

    def setUp(self):
        super().setUp()
        self.source(SOURCE)

    def inventory(self, body):
        return inventory_file(self.base, body)

    def names(self):
        return [model["name"] for model in self.old()["models"]]

    def summary(self):
        return json.loads((self.output.parent / "config.summary.json").read_text(encoding="utf-8"))

    def test_listed_range_decides_the_models_of_an_updated_site(self):
        self.inventory({OLD_HOST: {core.SECTION_CODEX: listed()}})
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        self.assertEqual(self.names(), ["gpt-7.5-site", "gpt-7.5-site-pro", "gpt-7.4-site"],
                         "清单范围内取最新与次新两段；目录里的型号和旧型号都不写")
        self.assertEqual(self.summary()["site_inventory_used"],
                         [{"host": OLD_HOST, "section": core.SECTION_CODEX, "checked_on": "2026-11-27"}])
        self.assertTrue(any("按核对清单定模型" in line and OLD_HOST in line for line in self.logged), self.logged)
        unchanged, logged = self.rerun_on_own_output("--update-site", OLD_HOST)
        self.assertTrue(unchanged)
        self.assertFalse([line for line in logged if "更新既有条目" in line], logged)

    def test_website_list_does_not_cross_different_bases_of_the_same_section(self):
        section = core.SECTION_CODEX
        base = f"https://{OLD_HOST}/v1"
        second = f"https://{OLD_HOST}/other/v1"
        config = yaml.safe_load(SOURCE)
        config[section].append({"api-key": "synthetic-second", "base-url": second,
                                "models": [{"name": "gpt-8.0-legacy", "alias": ""}]})
        self.source(yaml.safe_dump(config))
        for listing, expected_first in ((listed(generation_scope="site"), ["gpt-8.0-legacy"]),
                                        (listed(**{"base-url": base}), LISTED[:3])):
            with self.subTest(listing=listing):
                self.inventory({OLD_HOST: {section: listing}})
                self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
                entries = self.entries()
                self.assertEqual([m["name"] for m in entries["synthetic-old-key"]["models"]], expected_first)
                self.assertEqual([m["name"] for m in entries["synthetic-second"]["models"]], ["gpt-8.0-legacy"])

    def test_a_site_that_is_not_being_updated_keeps_its_models(self):
        self.inventory({OLD_HOST: {core.SECTION_CODEX: listed()}})
        self.assertEqual(self.run_main("--preserve-unselected"), 0)
        self.assertEqual(self.names(), ["gpt-8.0-legacy"])
        self.assertEqual(self.summary()["site_inventory_used"], [])

    def test_inventory_can_be_switched_off_or_left_incomplete(self):
        self.inventory({OLD_HOST: {core.SECTION_CODEX: listed()}})
        self.assertEqual(self.run_main("--update-site", OLD_HOST, "--no-site-inventory"), 0)
        self.assertEqual(self.names(), ["gpt-8.0-legacy"])
        self.source(SOURCE)
        self.inventory({OLD_HOST: {core.SECTION_CODEX: listed(complete=False)}})
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        self.assertEqual(self.names(), ["gpt-8.0-legacy"])

    def test_declared_custom_models_are_added_and_ordinary_declared_ones_give_way(self):
        self.inventory({OLD_HOST: {core.SECTION_CODEX: listed()}})
        self.declare_site(section={"mode": "defaults", "models": [
            "gpt-6.0-declared", {"name": "site-custom-format", "required": True, "verified": True}]})
        self.assertEqual(self.run_main("--update-site", OLD_HOST, sites=True), 0)
        self.assertEqual(self.names(), ["gpt-7.5-site", "gpt-7.5-site-pro", "gpt-7.4-site"])
        warning = next(line for line in self.logged if "不在网站核对清单的范围内" in line)
        self.assertIn("gpt-6.0-declared", warning)
        self.assertIn("site-custom-format", warning)
        self.assertNotIn("verified: true", warning)

    def test_required_keeps_a_listed_model_from_being_trimmed_but_does_not_reach_outside_the_list(self):
        section = core.SECTION_CODEX
        base = f"https://{OLD_HOST}/v1"
        binding = site_inventory.credential_model_binding(base, "synthetic-old-key", section)
        receipt = listed(source=f"https://{OLD_HOST}/pricing", section=section, source_kind="browser_session")
        self.inventory({OLD_HOST: {"site": {"browser_model_lists": {binding: receipt}}}})
        catalog = {"codex-free": [{"id": n} for n in LISTED]}
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value=catalog))
        self.declare_site(section={"mode": "replace", "models": [
            {"name": "gpt-7.3-site", "required": True},            # 第三新允许显式 required
            {"name": "gpt-6.5-elsewhere", "required": True},       # 清单里没有：不写，点名告警
            {"name": "gpt-6.4-checked", "verified": True}]})       # 只有人工确认、未列在清单：点名告警
        self.assertEqual(self.run_main("--update-site", OLD_HOST, sites=True), 0)
        self.assertEqual(self.names(), ["gpt-7.5-site", "gpt-7.5-site-pro", "gpt-7.4-site", "gpt-7.3-site"])
        warning = next(line for line in self.logged if "不在网站核对清单的范围内" in line)
        self.assertIn("gpt-6.5-elsewhere", warning)
        self.assertIn("gpt-6.4-checked", warning)
        self.assertNotIn("gpt-7.3-site", warning)
        unchanged, logged = self.rerun_on_own_output("--update-site", OLD_HOST, sites=True)
        self.assertTrue(unchanged)

    def test_an_inventory_of_only_low_tier_models_disables_the_entry_without_catalog_fallback(self):
        self.inventory({OLD_HOST: {core.SECTION_CODEX: listed(["gpt-7.5-mini", "gpt-7.5-fast"])}})
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        self.assertEqual(self.old()["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(self.old()["weight"], 0)
        self.assertEqual(self.old()["excluded-models"], ["*"])
        self.assertTrue(any("本类型和目录版本下限筛选后没有有效模型" in line for line in self.logged), self.logged)

    def test_names_without_a_version_number_are_written_as_listed(self):
        self.inventory({OLD_HOST: {core.SECTION_CODEX: listed(["site-own-model", "site-own-model-mini",
            "site-audio", "deepseek-chat", "proxy/deepseek-chat", core.DISABLED_MODEL_NAME])}})
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        self.assertEqual(self.names(), ["site-own-model", "site-audio"])

    def test_only_complete_web_section_authorizes_unversioned_private_name_with_probe(self):
        section = core.SECTION_CODEX
        private = "shop/private-text"
        with patch.object(core, "PROBE_SUCCESS_BY_HOST", {OLD_HOST: {"codex": True}}), \
             patch.object(core, "PROBE_EMPTY_SECTIONS", set()), \
             patch.object(core, "PROBE_REACHABLE_BY_HOST", {OLD_HOST: {"codex": {"probe-only", "deepseek-chat"}}}):
            for complete in (True, False):
                inventory = {OLD_HOST: {section: listed([private], complete=complete)}}
                with self.subTest(complete=complete), patch.object(core, "SITE_MODEL_INVENTORY", inventory):
                    expected = [private] if complete else [core.DISABLED_MODEL_NAME]
                    self.assertEqual(core.models_for({"codex": []}, section, OLD_HOST, track_inventory=False), expected)

    def test_declarations_do_not_extend_an_observed_union_or_replace_defaults_without_evidence(self):
        section = core.SECTION_CODEX
        declaration = core.SectionSpec(mode="defaults", declared=True, models=(
            core.ModelSpec("gpt-8.9-sol", required=True, verified=True),))
        plan = {"codex": ["gpt-10-sol"]}
        inventory = {OLD_HOST: {section: listed(["gpt-9.3-sol", "gpt-9.2-sol"])}}
        with patch.object(core, "SITE_SECTIONS", {(OLD_HOST, section): declaration}), \
                patch.object(core, "ACTIVE_CATALOG", {}), \
                patch.object(core, "PROBE_EMPTY_SECTIONS", set()), \
                patch.object(core, "PROBE_REACHABLE_BY_HOST", {OLD_HOST: {"codex": {"gpt-9.4-sol"}}}):
            with patch.object(core, "SITE_MODEL_INVENTORY", inventory), \
                    patch.object(core, "PROBE_SUCCESS_BY_HOST", {OLD_HOST: {"codex": True}}):
                self.assertEqual(core.models_for(plan, section, OLD_HOST), ["gpt-9.4-sol", "gpt-9.3-sol"])
            with patch.object(core, "SITE_MODEL_INVENTORY", {}), \
                    patch.object(core, "PROBE_REACHABLE_BY_HOST", {}), \
                    patch.object(core, "PROBE_SUCCESS_BY_HOST", {}):
                self.assertEqual(core.models_for(plan, section, OLD_HOST), ["gpt-8.9-sol"])

    def test_a_section_name_that_is_not_a_configuration_section_is_named(self):
        self.inventory({OLD_HOST: {"codex": listed(), core.SECTION_CODEX: listed(complete=False)}})
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        self.assertEqual(self.names(), ["gpt-8.0-legacy"])
        warning = next(line for line in self.logged if "不是配置段的名字" in line)
        self.assertIn(f"{OLD_HOST} 下面的 codex", warning)
        self.assertIn(core.SECTION_CODEX, warning)
        self.assertFalse(any("登记了核对过的型号" in line for line in self.logged), "写错段名的那一段不算数")

    def test_a_successful_probe_and_inventory_use_their_union(self):
        data, _problems = site_inventory.load(str(self.inventory({OLD_HOST: {core.SECTION_CODEX: listed()}})))
        plan_models = {"codex": ["gpt-9.1"]}
        with patch.object(core, "SITE_MODEL_INVENTORY", data), \
                patch.object(core, "PROBE_REACHABLE_BY_HOST", {OLD_HOST: {"codex": {"gpt-7.9-site"}}}), \
                patch.object(core, "PROBE_SUCCESS_BY_HOST", {OLD_HOST: {"codex": True}}):
            core.SITE_INVENTORY_USED.clear()
            self.assertEqual(core.models_for(plan_models, core.SECTION_CODEX, OLD_HOST),
                             ["gpt-7.9-site", "gpt-7.5-site", "gpt-7.5-site-pro"])
            self.assertEqual(core.SITE_INVENTORY_USED,
                             {(OLD_HOST, core.SECTION_CODEX): "2026-11-27"})
        with patch.object(core, "SITE_MODEL_INVENTORY", data):
            self.assertEqual(core.models_for(plan_models, core.SECTION_CODEX, OLD_HOST),
                             ["gpt-7.5-site", "gpt-7.5-site-pro", "gpt-7.4-site"])
            self.assertEqual(core.models_for(plan_models, core.SECTION_CODEX, NEW_HOST), ["gpt-9.1"])
        core.SITE_INVENTORY_USED.clear()

    def test_listed_models_still_go_through_alias_suffixes_and_low_tier_rules(self):
        data, _problems = site_inventory.load(str(self.inventory(
            {OLD_HOST: {core.SECTION_CLAUDE: listed(["claude-site-9", "claude-site-9-mini"])}})))
        with patch.object(core, "SITE_MODEL_INVENTORY", data), \
                patch.object(core, "ACTIVE_ALIAS_SUFFIXES", {"claude-site-9": ("thinking",)}):
            chosen = core.models_for({"claude": ["claude-opus-9-1"]}, core.SECTION_CLAUDE, OLD_HOST)
        core.SITE_INVENTORY_USED.clear()
        self.assertEqual(chosen, ["claude-site-9"])

    def test_an_unreadable_inventory_stops_the_run(self):
        path = self.base / "site_model_inventory.json"
        path.write_text("{broken", encoding="utf-8")
        with self.assertRaisesRegex(core.InjectorError, "不是合法的 JSON"):
            self.run_main("--update-site", OLD_HOST)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.run_main("--update-site", OLD_HOST, "--no-site-inventory"), 0)

    def test_an_explicit_path_must_exist_and_is_never_the_output(self):
        with self.assertRaisesRegex(core.InjectorError, "--site-inventory 指定的文件不存在"):
            self.run_main("--site-inventory", str(self.base / "absent.json"))
        self.assertFalse(self.output.exists())
        elsewhere = inventory_file(self.base, {OLD_HOST: {core.SECTION_CODEX: listed()}}, "elsewhere.json")
        self.assertEqual(self.run_main("--update-site", OLD_HOST, "--site-inventory", str(elsewhere)), 0)
        self.assertEqual(self.names()[0], "gpt-7.5-site")
        before = elsewhere.read_bytes()
        with self.assertRaises(core.InjectorError):
            generate_fixture(core, ["--target", "official", "--config", str(self.config), "--accounts", str(self.accounts),
                       "--out", str(elsewhere), "--offline", "--no-contracts", "--no-vendor-sources", "--no-sites",
                       "--site-inventory", str(elsewhere)])
        self.assertEqual(elsewhere.read_bytes(), before)

    def test_refresh_is_declined_offline_and_in_a_dry_run(self):
        path = self.inventory({OLD_HOST: {core.SECTION_CODEX: listed(
            refresh={"url": "https://pages.invalid/models", "pattern": 'data-model="([^"]+)"'})}})
        before = path.read_bytes()
        with patch.object(site_inventory, "refresh", side_effect=AssertionError("不应刷新")):
            self.assertEqual(self.run_main("--refresh-site-inventory"), 0)       # 测试基座固定带 --offline
        self.assertEqual(path.read_bytes(), before)
        self.assertTrue(any("没有刷新网站核对清单" in line and "离线模式" in line for line in self.logged), self.logged)

    def test_refresh_passes_the_deny_list_and_stops_when_the_list_is_unreadable(self):
        path = self.inventory({OLD_HOST: {core.SECTION_CODEX: listed()}})
        seen = {}

        def fake_refresh(target, *, allowed=None, **_kw):
            seen["builtin"] = [allowed(host)[0] for host in sorted(core._load_probe_module().PROBE_DENY)]
            seen["extra"] = allowed("blocked.invalid")[0]
            seen["other"] = allowed("pages.invalid")[0]
            return ["合成：已核对"]

        args = core.build_parser().parse_args(["--refresh-site-inventory"])
        with patch.object(site_inventory, "refresh", side_effect=fake_refresh), \
                patch.object(core, "PROBE_DENY_EXTRA", {"blocked.invalid"}), \
                patch.object(core, "PROBE_DENY_PROBLEM", ""):
            core._load_site_inventory(args)
        self.assertEqual(seen, {
            "builtin": [False] * len(core._load_probe_module().PROBE_DENY),
            "extra": False,
            "other": True,
        })
        self.logged.clear()
        with patch.object(site_inventory, "refresh", side_effect=AssertionError("名单读不出来时不应刷新")), \
                patch.object(core, "PROBE_DENY_PROBLEM", "合成的读取失败"):
            core._load_site_inventory(args)
        self.assertTrue(any("没有刷新网站核对清单" in line for line in self.logged), self.logged)
        self.assertEqual(path.exists(), True)
        core.SITE_MODEL_INVENTORY.clear()


class ReopenListAndScopeTests(lossless.Base):
    CLOSED = SOURCE + "    excluded-models:\n      - '*'\n"

    def summary(self):
        return json.loads((self.output.parent / "config.summary.json").read_text(encoding="utf-8"))

    def test_unsuppress_with_no_current_directory_does_not_report_a_reopening(self):
        self.source(self.CLOSED)
        self.assertEqual(self.run_main("--unsuppress"), 0)
        self.assertEqual(self.old()["excluded-models"], ["*"])
        self.assertEqual(self.old()["weight"], 0)
        self.assertFalse(any("重开清单" in line for line in self.logged))
        self.assertNotIn("synthetic-old-key", "\n".join(self.logged))
        closed = self.summary()["closed_upstreams"]
        self.assertEqual(closed["found"], 1)
        self.assertEqual((closed["reopened"], closed["reopened_final"]), ([], []))
        self.assertEqual((closed["kept_by_flag"], closed["kept_by_declaration"]), ([], []))
        self.assertNotIn("synthetic-old-key", json.dumps(closed))

    def test_entries_kept_closed_are_listed_with_the_reason(self):
        self.source(self.CLOSED)
        self.assertEqual(self.run_main("--no-unsuppress"), 0)
        closed = self.summary()["closed_upstreams"]
        self.assertEqual((closed["reopened"], closed["kept_by_flag"]),
                         ([], [{"section": core.SECTION_CODEX, "host": OLD_HOST, "entries": 1}]))
        self.assertFalse(any("重开清单" in line for line in self.logged))
        self.source(self.CLOSED)
        self.declare_site(section={"mode": "append", "props": {"excluded-models": ["*"]}})
        self.assertEqual(self.run_main("--unsuppress", sites=True), 0)
        closed = self.summary()["closed_upstreams"]
        self.assertEqual((closed["reopened"], closed["kept_by_declaration"]),
                         ([], [{"section": core.SECTION_CODEX, "host": OLD_HOST, "entries": 1}]))
        self.assertEqual(self.old()["excluded-models"], ["*"])
        self.assertTrue(any("按站点声明保持停用" in line and OLD_HOST in line for line in self.logged), self.logged)
        self.assertEqual(closed["opened_by_declaration"], [])

    def test_declared_exclusion_list_does_not_open_without_model_evidence(self):
        # 声明清单没有 * 仍不能代替模型目录证据；最终只有占位型号时保留停用。
        self.source(self.CLOSED)
        self.declare_site(section={"mode": "append", "props": {"excluded-models": ["gpt-nope"]}})
        self.assertEqual(self.run_main("--unsuppress", sites=True), 0)
        self.assertEqual(self.old()["excluded-models"], ["gpt-nope", "*"])
        self.assertEqual(self.old()["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(self.old()["weight"], 0)
        closed = self.summary()["closed_upstreams"]
        self.assertEqual((closed["reopened"], closed["kept_by_declaration"]), ([], []))
        self.assertEqual(closed["opened_by_declaration"], [])
        self.assertEqual(closed["inactive_after_declaration"],
                         [{"section": core.SECTION_CODEX, "host": OLD_HOST, "entries": 1}])
        self.assertFalse(any("按站点声明保持停用" in line for line in self.logged), self.logged)
        self.assertTrue(any("声明未排除全部型号，最终仍停用" in line and OLD_HOST in line
                            for line in self.logged), self.logged)

    def test_dry_run_reports_reopen_candidate_but_does_not_claim_it_was_reopened(self):
        self.source(HEAD + "    weight: 0\n    headers:\n" + STALE + MODELS)
        self.assertEqual(self.run_main("--unsuppress", "-n"), 0)
        self.assertFalse(self.output.exists())
        self.assertTrue(any("[恢复候选]" in line and "最终仍按目录证据复核" in line
                            for line in self.logged), self.logged)
        self.assertTrue(any(OLD_HOST in line and "weight=0 -> 1" in line for line in self.logged), self.logged)
        self.assertFalse(any("[重开清单] weight<=0 改回 1" in line for line in self.logged), self.logged)

    def test_all_weight_zero_entries_stay_closed_without_model_evidence(self):
        second = ('  - api-key: "synthetic-old-key"\n    base-url: "https://old.invalid/team-b/v1"\n    priority: 7\n'
                  "    weight: 0\n    headers:\n" + STALE + MODELS)
        self.source(HEAD + "    weight: 0\n    headers:\n" + STALE + MODELS + second)
        self.assertEqual(self.run_main("--unsuppress", "--allow-same-key-multi-host"), 0)
        document = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        weights = [entry.get("weight", 1) for entry in document[core.SECTION_CODEX] if entry["api-key"] == "synthetic-old-key"]
        self.assertEqual(weights, [0, 0])
        self.assertTrue(all(entry["models"] == [{"name": core.DISABLED_MODEL_NAME, "alias": ""}]
                            and "*" in entry.get("excluded-models", [])
                            for entry in document[core.SECTION_CODEX]
                            if entry["api-key"] == "synthetic-old-key"))
        self.assertEqual(self.summary()["closed_upstreams"]["reopened_weight"], [])

    def test_weight_zero_candidate_without_model_evidence_is_not_reported_as_reopened(self):
        self.source(HEAD + "    weight: 0\n    headers:\n" + STALE + MODELS)
        self.assertEqual(self.run_main("--unsuppress"), 0)
        self.assertEqual(self.old()["weight"], 0)
        self.assertEqual(self.old()["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertIn("*", self.old().get("excluded-models", []))
        self.assertEqual(self.summary()["closed_upstreams"]["reopened_weight"], [])

    def test_unsuppress_spells_out_the_default_and_cannot_be_combined_with_its_opposite(self):
        self.source(self.CLOSED)
        self.assertEqual(self.run_main("--unsuppress"), 0)
        self.assertEqual(self.old()["excluded-models"], ["*"])
        self.source(self.CLOSED)
        with self.assertRaisesRegex(core.InjectorError, "不能同时给出"):
            self.run_main("--unsuppress", "--no-unsuppress")

    def test_default_mode_says_which_sites_kept_their_models(self):
        self.source(SOURCE)
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.summary()["models_scope"],
                         {"mode": "update-all", "updated_sites": [OLD_HOST], "frozen_sites": []})

    def test_selected_and_full_updates_report_their_scope(self):
        self.source(SOURCE)
        self.assertEqual(self.run_main("--preserve-unselected", "--update-site", OLD_HOST), 0)
        self.assertEqual(self.summary()["models_scope"],
                         {"mode": "preserve-unselected", "updated_sites": [OLD_HOST], "frozen_sites": []})
        self.assertFalse(any(line.startswith("[保护]") for line in self.logged), "没有保持原样的站点时不占一行")
        self.source(SOURCE)
        self.assertEqual(self.run_main("--update-all"), 0)
        self.assertEqual(self.summary()["models_scope"],
                         {"mode": "update-all", "updated_sites": [OLD_HOST], "frozen_sites": []})

    def test_no_update_existing_is_reported_as_nothing_updated_in_either_mode(self):
        for flags in (("--update-all",), ()):
            with self.subTest(flags=flags):
                self.source(SOURCE)
                self.logged.clear()
                self.assertEqual(self.run_main("--no-update-existing", *flags), 0)
                self.assertEqual([model["name"] for model in self.old()["models"]], ["gpt-8.0-legacy"])
                scope = self.summary()["models_scope"]
                self.assertEqual((scope["updated_sites"], scope["frozen_sites"]), ([], [OLD_HOST]),
                                 "既有条目一个都没动，摘要不能说它们重算过")
                line = next(line for line in self.logged if line.startswith("[保护]"))
                self.assertIn("--no-update-existing", line)
                self.assertNotIn("或 --update-all", line)


def package(body, extra=None):
    parts = {"[Content_Types].xml": "<Types/>", "word/styles.xml": "<w:styles/>",
             "word/media/image1.bin": bytes(range(256)),
             "word/document.xml": ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                                   f"<w:document {site_docs.W_NS}><w:body>{body}</w:body></w:document>")}
    parts.update(extra or {})
    return parts


def write_package(path, parts):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in parts.items():
            archive.writestr(name, data if isinstance(data, bytes) else data.encode("utf-8"))


def body_of(path):
    with zipfile.ZipFile(path) as archive:
        return archive.read("word/document.xml").decode("utf-8")


P = "<w:p><w:r><w:t>%s</w:t></w:r></w:p>"
SECT = '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr>'
LEGACY = ('<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>2026-11-26 当前站点分类（自动生成）</w:t></w:r></w:p>'
          + P % "生成时间：2026-11-26 18:25:41" + P % "本次修改已同步：……" + P % "当前输出：{}"
          + "<w:tbl><w:tblPr/><w:tblGrid><w:gridCol/></w:tblGrid><w:tr><w:tc><w:p><w:r><w:t>旧表</w:t></w:r></w:p></w:tc></w:tr></w:tbl>")


class SiteDocsTests(unittest.TestCase):
    DOCUMENT = {core.SECTION_CODEX: [
        {"api-key": "synthetic-old-key", "base-url": "https://old.invalid/v1",
         "models": [{"name": "gpt-7.5-site", "alias": ""}, {"name": "gpt-7.4-site", "alias": ""}]},
        {"api-key": "synthetic-new-key", "base-url": "https://new.invalid/v1", "models": [{"name": "gpt-9.1"}]}]}
    INVENTORY = {OLD_HOST: {"site": {"category": "A", "page": "https://old.invalid/models", "note": "合成 <说明> & 备注"},
                            core.SECTION_CODEX: listed()}}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.docs = Path(self.tmp.name) / "docs"
        (self.docs / "reports").mkdir(parents=True)

    def update(self, document=None, scope=None):
        return site_docs.update_all(
            str(self.docs), document or self.DOCUMENT, self.INVENTORY, declared={OLD_HOST: 2},
            used={f"{OLD_HOST}/{core.SECTION_CODEX}": "2026-11-27"},
            scope=scope or {"mode": "preserve-unselected", "updated_sites": [OLD_HOST], "frozen_sites": []},
            inventory_module=site_inventory, host_of=core.host_of)

    def test_donehub_catalog_status_is_visible_in_site_matrix(self):
        host = "ai.hybgzs.com"
        source = f"https://{host}/api/available_model"
        inventory = {host: {"site": {
            "category": "D", "page": f"https://{host}/",
            "donehub_catalog": {"source": source, "fetched_at": "2026-12-16T10:00:00+08:00",
                                "complete": True, "status": "complete", "model_count": 2,
                                "models": ["gpt-6-astra", "claude-4-sonnet"]},
            "donehub_catalog_attempt": {"source": source, "fetched_at": "2026-12-16T11:00:00+08:00",
                                         "complete": False, "status": "unavailable", "model_count": 0,
                                         "models": [], "reason": "http_error", "http_status": 403},
        }}}
        document = {core.SECTION_CODEX: [{"base-url": f"https://{host}/v1", "models": []}]}
        rows = site_docs.collect_rows(document, inventory, declared={}, used={}, scope={},
                                      inventory_module=site_inventory, host_of=core.host_of)
        self.assertEqual(len(rows), 1)
        self.assertIn("DoneHub 匿名网站目录 2 个（2026-12-16）", rows[0]["inventory"])
        self.assertIn("最新尝试未完成（HTTP 403，2026-12-16）", rows[0]["inventory"])

    def test_markdown_and_word_are_written_from_the_output_configuration(self):
        notes = self.update()
        self.assertEqual(len(notes), 1, notes)
        text = (self.docs / site_docs.MD_NAME).read_text(encoding="utf-8")
        self.assertIn(f"| {OLD_HOST} | A | https://old.invalid/models | codex 1 条 / 2 个 | 2 | "
                      "codex 4 个（2026-11-27 核对，本次采用） | 已重算 | 合成 <说明> & 备注 |", text)
        self.assertIn(f"| {NEW_HOST} | 未登记 | 未登记 | codex 1 条 / 1 个 | 0 | 无 | 本次新增 | — |", text)
        self.assertNotIn("synthetic-old-key", text)
        xml_text = body_of(self.docs / site_docs.DOCX_NAME)
        self.assertTrue(well_formed(xml_text))
        for rendered in (text, site_docs._plain(xml_text)):
            self.assertIn("网页模型清单、在线检测模型清单和两者按原名去重的并集", rendered)
            self.assertNotIn("目录 A、成功目录 B", rendered)
        self.assertIn("合成 &lt;说明&gt; &amp; 备注", xml_text)
        self.assertIn('w:orient="landscape"', xml_text)
        self.assertNotIn("synthetic-old-key", xml_text)

    def test_unchanged_content_touches_no_file(self):
        self.update()
        before = {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in self.docs.iterdir() if path.is_file()}
        self.assertEqual(self.update(), [])
        after = {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in self.docs.iterdir() if path.is_file()}
        self.assertEqual(after, before)

    def report(self, body, name="report.docx", folder="reports"):
        path = self.docs / folder / name
        write_package(path, package(body))
        return path

    def test_only_the_chapter_is_replaced_and_everything_after_it_survives(self):
        path = self.report(P % "前文" + LEGACY + P % "后面的手写内容" + SECT)
        original = {name: data for name, data in package("").items() if name != "word/document.xml"}
        notes = self.update()
        self.assertTrue(any("report.docx" in note and "已更新" in note for note in notes), notes)
        text = body_of(path)
        self.assertTrue(well_formed(text))
        self.assertEqual(text.count("当前站点分类（自动生成）"), 1)
        self.assertNotIn("2026-11-26 当前站点分类", text)
        self.assertNotIn("旧表", text)
        self.assertNotIn("本次修改已同步", text)
        self.assertIn('<w:pStyle w:val="Heading1"/>', text, "沿用报告里原来的标题样式")
        self.assertLess(text.index("前文"), text.index(site_docs.BOOKMARK))
        self.assertLess(text.index(OLD_HOST), text.index("后面的手写内容"))
        self.assertTrue(text.endswith(P % "后面的手写内容" + SECT + "</w:body></w:document>"))
        with zipfile.ZipFile(path) as archive:
            for name, data in original.items():
                self.assertEqual(archive.read(name), data if isinstance(data, bytes) else data.encode("utf-8"))

    def test_repeated_runs_keep_working(self):
        path = self.report(P % "前文" + LEGACY + SECT)
        self.update()
        first = path.read_bytes()
        self.assertEqual(self.update(), [], "内容没变：第二次不改文件")
        self.assertEqual(path.read_bytes(), first)
        changed = copy.deepcopy(self.DOCUMENT)
        changed[core.SECTION_CODEX][0]["models"].append({"name": "gpt-7.6-site"})
        notes = self.update(changed)
        self.assertTrue(any("report.docx" in note and "已更新" in note for note in notes), notes)
        text = body_of(path)
        self.assertTrue(well_formed(text))
        self.assertEqual((text.count(site_docs.BOOKMARK), text.count("<w:sectPr"), text.count("<w:tbl>")), (1, 1, 1))
        self.assertIn("codex 1 条 / 3 个", text)
        self.assertTrue(text.endswith(SECT + "</w:body></w:document>"))

    def test_a_bookmark_end_that_word_moved_into_the_table_is_handled(self):
        self.update()
        chapter = site_docs.chapter_xml([], {}, "2026-11-27 00:00:00", "Heading1")
        end_mark = f'<w:bookmarkEnd w:id="{site_docs.BOOKMARK_ID}"/>'
        moved = chapter.replace(f"<w:p>{end_mark}</w:p>", "").replace("</w:p></w:tc></w:tr></w:tbl>",
                                                                       end_mark + "</w:p></w:tc></w:tr></w:tbl>")
        self.assertIn(end_mark, moved)
        path = self.report(P % "前文" + moved + P % "后面的手写内容" + SECT)
        self.update()
        text = body_of(path)
        self.assertTrue(well_formed(text))
        self.assertEqual((text.count("<w:tbl>"), text.count("后面的手写内容")), (1, 1))
        self.assertIn(OLD_HOST, text)

    def test_reports_without_the_chapter_and_backup_copies_are_left_alone(self):
        plain = self.report(P % "没有自动章节的报告" + SECT, "plain.docx")
        backup = self.report(P % "前文" + LEGACY + SECT, "report.bak-20261120.docx")
        lock = self.report(P % "前文" + LEGACY + SECT, "~$report.docx")
        mentioned = self.report(P % "正文里提到了当前站点分类（自动生成）这几个字" + SECT, "mentioned.docx")
        before = {path: path.read_bytes() for path in (plain, backup, lock, mentioned)}
        notes = self.update()
        self.assertEqual(len(notes), 1, notes)
        for path, data in before.items():
            self.assertEqual(path.read_bytes(), data, path.name)

    def test_the_table_is_scaled_to_the_page_of_the_report_it_sits_in(self):
        portrait = '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1800" w:bottom="1440" w:left="1800"/></w:sectPr>'
        self.assertEqual(site_docs.text_width("<w:body>" + portrait + "</w:body>"), 11906 - 3600)
        self.assertEqual(site_docs.text_width("<w:body>" + SECT + "</w:body>"), site_docs.FALLBACK_WIDTH, "没写边距时用常见值")
        self.assertEqual(site_docs.text_width("<w:body></w:body>"), site_docs.FALLBACK_WIDTH)
        path = self.report(P % "前文" + LEGACY + portrait)
        self.update()
        text = body_of(path)
        total = int(re.search(r'<w:tblW w:w="(\d+)" w:type="dxa"/>', text[text.index(site_docs.BOOKMARK):]).group(1))
        self.assertLessEqual(total, 11906 - 3600, "表格不能比报告的版心宽")
        self.assertGreater(total, 11906 - 3600 - len(site_docs.WIDTHS), "也不该无故变窄")
        chapter = text[text.index(site_docs.BOOKMARK):]
        columns = [int(value) for value in re.findall(r'<w:gridCol w:w="(\d+)"/>', chapter)]
        self.assertEqual((len(columns), sum(columns)), (len(site_docs.COMPACT_HEADERS), total), "窄版心用五列的排法")
        self.assertIn("A 类 · 已重算", site_docs._plain(chapter))
        self.assertIn("未登记 · 本次新增", site_docs._plain(chapter))
        self.assertGreaterEqual(min(columns), 1200, "每一列都放得下四个汉字不折行")
        standalone = body_of(self.docs / site_docs.DOCX_NAME)
        wide = int(re.search(r'<w:tblW w:w="(\d+)" w:type="dxa"/>', standalone).group(1))
        self.assertLessEqual(wide, site_docs.LANDSCAPE_A4[0] - 2 * site_docs.LANDSCAPE_A4[2])
        self.assertEqual(len(re.findall(r'<w:gridCol w:w="\d+"/>', standalone)), len(site_docs.HEADERS), "整份文档仍是八列")

    def test_closed_entries_are_called_out_per_section(self):
        document = copy.deepcopy(self.DOCUMENT)
        document[core.SECTION_CODEX][0]["excluded-models"] = ["*"]
        document[core.SECTION_CODEX].append({"api-key": "synthetic-third-key", "base-url": "https://new.invalid/v1",
                                             "models": [{"name": "gpt-9.1"}], "excluded-models": ["*", "gpt-x"]})
        self.update(document)
        text = (self.docs / site_docs.MD_NAME).read_text(encoding="utf-8")
        self.assertIn("codex 1 条 / 2 个（全部停用）", text)
        self.assertIn("codex 2 条 / 1 个（1 条停用）", text)

    def test_a_plain_heading_paragraph_opts_a_report_in(self):
        heading = ('<w:p><w:pPr><w:pStyle w:val="1"/></w:pPr><w:r><w:t>当前站点分类（自动生成）</w:t></w:r></w:p>')
        path = self.report(P % "前文" + heading + P % "后面的手写内容" + SECT, "new-report.docx")
        notes = self.update()
        self.assertTrue(any("new-report.docx" in note and "已更新" in note for note in notes), notes)
        text = body_of(path)
        self.assertTrue(well_formed(text))
        self.assertEqual((text.count("当前站点分类（自动生成）"), text.count(site_docs.BOOKMARK), text.count("<w:tbl>")),
                         (1, 1, 1))
        self.assertIn('<w:pStyle w:val="1"/>', text)
        self.assertLess(text.index(OLD_HOST), text.index("后面的手写内容"))
        first = path.read_bytes()
        self.assertEqual(self.update(), [])
        self.assertEqual(path.read_bytes(), first)

    def test_a_chapter_whose_range_is_broken_is_reported_and_not_touched(self):
        broken = ('<w:p><w:r><w:t>2026-11-26 当前站点分类（自动生成）</w:t></w:r></w:p>' + P % "没有表格" + SECT)
        path = self.report(broken)
        before = path.read_bytes()
        notes = self.update()
        self.assertEqual(path.read_bytes(), before)
        self.assertTrue(any("没有改动" in note for note in notes), notes)


class SiteDocsInGenerationTests(lossless.Base):
    def setUp(self):
        super().setUp()
        self.source(SOURCE)
        self.docs = self.base / "docs"

    def test_documents_follow_an_output_written_inside_the_project(self):
        self.docs.mkdir()
        self.assertEqual(self.run_main(), 0)
        text = (self.docs / site_docs.MD_NAME).read_text(encoding="utf-8")
        self.assertIn(f"| {OLD_HOST} |", text)
        self.assertIn(f"| {NEW_HOST} |", text)
        self.assertIn("全部站点的模型都按最新规则重算", text)
        self.assertTrue((self.docs / site_docs.DOCX_NAME).is_file())
        self.assertTrue(any(line.startswith("[文档]") for line in self.logged), self.logged)

    def test_generated_markdown_and_word_explain_current_and_failed_directory_evidence(self):
        self.docs.mkdir()
        self.assertEqual(self.run_main(), 0)
        markdown = (self.docs / site_docs.MD_NAME).read_text(encoding="utf-8")
        with zipfile.ZipFile(self.docs / site_docs.DOCX_NAME) as doc:
            word = doc.read("word/document.xml").decode("utf-8")
        for text in (markdown, word):
            for phrase in ("本凭据本批完整目录优先", "同端点、同协议、同权限范围",
                           "代表目录的交集", "503 或不完整回执", "本凭据的合规历史或原有启用型号",
                           "不跨凭据借用历史", "全量排除不据此重开"):
                self.assertIn(phrase, text)

    def test_nothing_is_written_without_a_docs_folder_or_when_switched_off(self):
        self.assertEqual(self.run_main(), 0)
        self.assertFalse(self.docs.exists(), "不替使用者新建 docs 目录")
        self.docs.mkdir()
        self.source(SOURCE)
        self.assertEqual(self.run_main("--no-site-docs"), 0)
        self.assertEqual(list(self.docs.iterdir()), [])
        self.source(SOURCE)
        self.assertEqual(self.run_main("-n"), 0)
        self.assertEqual(list(self.docs.iterdir()), [], "预演不写任何文件")

    def test_an_output_written_elsewhere_leaves_the_project_documents_alone(self):
        self.docs.mkdir()
        with tempfile.TemporaryDirectory() as elsewhere:
            self.output = Path(elsewhere) / "config.yaml"
            self.assertEqual(self.run_main(), 0)
            self.assertTrue(self.output.is_file())
        self.assertEqual(list(self.docs.iterdir()), [])

    def test_switching_the_inventory_off_keeps_the_site_classification_in_the_documents(self):
        # 带 --no-site-inventory 跑一次，不能把文档里各站的分类、网址写成「未登记」。
        self.docs.mkdir()
        inventory_file(self.base, {OLD_HOST: {"site": {"category": "A", "page": "https://old.invalid/models", "note": "合成"},
                                              core.SECTION_CODEX: listed()}})
        self.assertEqual(self.run_main("--update-site", OLD_HOST, "--no-site-inventory"), 0)
        self.assertEqual([model["name"] for model in self.old()["models"]], ["gpt-8.0-legacy"], "应保留源配置的历史模型证据")
        text = (self.docs / site_docs.MD_NAME).read_text(encoding="utf-8")
        self.assertIn(f"| {OLD_HOST} | A | https://old.invalid/models |", text)
        self.assertIn("codex 4 个（2026-11-27 核对）", text)
        self.assertNotIn("本次采用", text)
        self.assertIn("本次运行加了 --no-site-inventory", text)
        summary = json.loads((self.output.parent / "config.summary.json").read_text(encoding="utf-8"))
        self.assertNotIn("inventory_off", summary["models_scope"], "这个标记只给文档用，不进摘要")

    def test_a_failing_document_step_never_fails_the_generation(self):
        self.docs.mkdir()
        with patch.object(site_docs, "update_all", side_effect=RuntimeError("synthetic failure")):
            self.assertEqual(self.run_main(), 0)
        self.assertTrue(self.output.is_file())
        self.assertTrue(any("站点分类文档没有更新" in line for line in self.logged), self.logged)


class PreviewMatchesGenerationTests(lossless.Base):
    """界面的模型预览走 core.preview_write：它要和实际生成算出同样的结果，而且不留痕迹。"""

    def setUp(self):
        super().setUp()
        self.source(SOURCE)
        self.plan_models = {"codex": ["gpt-9.1"]}
        core.SITE_INVENTORY_USED.clear()
        self.addCleanup(core.clear_site_inventory)
        self.addCleanup(core.SITE_INVENTORY_USED.clear)

    def test_preview_uses_the_inventory_once_loaded_and_says_so(self):
        inventory_file(self.base, {OLD_HOST: {core.SECTION_CODEX: listed()}})
        before = core.preview_write(core.SECTION_CODEX, OLD_HOST, self.plan_models, existing_models=["gpt-8.0-legacy"])
        self.assertEqual(before.models, ["gpt-9.1"], "清单还没读进来时按目录算")
        self.assertEqual(core.load_site_inventory_quietly(), "")
        preview = core.preview_write(core.SECTION_CODEX, OLD_HOST, self.plan_models, existing_models=["gpt-8.0-legacy"])
        self.assertEqual(preview.models, ["gpt-7.5-site", "gpt-7.5-site-pro", "gpt-7.4-site"])
        self.assertIn("按网站核对清单（2026-11-27 核对）", preview.note)
        declared = core.preview_write(core.SECTION_CODEX, OLD_HOST, self.plan_models, existing_models=[],
                                      mode="defaults", declared_names=["gpt-6.0-declared"])
        self.assertEqual(declared.models, preview.models, "声明里的普通型号以清单为准")
        self.assertIn("按网站核对清单", declared.note)
        other = core.preview_write(core.SECTION_CODEX, NEW_HOST, self.plan_models, existing_models=[])
        self.assertEqual((other.models, "核对清单" in other.note), (["gpt-9.1"], False))
        self.assertEqual(core.SITE_INVENTORY_USED, {}, "预览不登记「本次用了清单的站点」")
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        self.assertEqual([model["name"] for model in self.old()["models"]], preview.models, "预览与实际写出的一致")

    def test_switching_the_inventory_off_changes_the_preview_back(self):
        inventory_file(self.base, {OLD_HOST: {core.SECTION_CODEX: listed()}})
        core.load_site_inventory_quietly()
        core.clear_site_inventory()
        preview = core.preview_write(core.SECTION_CODEX, OLD_HOST, self.plan_models, existing_models=[])
        self.assertEqual(preview.models, ["gpt-9.1"])
        self.assertIsNone(core.inventory_checked_on(OLD_HOST, core.SECTION_CODEX))

    def test_an_unreadable_inventory_gives_a_reason_and_an_inventory_free_preview(self):
        (self.base / "site_model_inventory.json").write_text("{broken", encoding="utf-8")
        reason = core.load_site_inventory_quietly()
        self.assertIn("不是合法的 JSON", reason)
        preview = core.preview_write(core.SECTION_CODEX, OLD_HOST, self.plan_models, existing_models=[])
        self.assertEqual(preview.models, ["gpt-9.1"])

    def test_a_successful_probe_keeps_the_date_of_the_inventory_in_the_union(self):
        inventory_file(self.base, {OLD_HOST: {core.SECTION_CODEX: listed()}})
        core.load_site_inventory_quietly()
        self.assertEqual(core.inventory_checked_on(OLD_HOST, core.SECTION_CODEX), "2026-11-27")
        with patch.object(core, "PROBE_SUCCESS_BY_HOST", {OLD_HOST: {"codex": True}}):
            self.assertEqual(core.inventory_checked_on(OLD_HOST, core.SECTION_CODEX), "2026-11-27")


class StaticIdentityDisclosureTests(unittest.TestCase):
    """哪些身份头没有线上来源，要照实说；有线上来源的不能混进这份名单。"""

    def test_note_names_exactly_the_baselines_without_an_online_source(self):
        note = core.static_identity_note()
        self.assertEqual(note, f"{core.SECTION_GEMINI} 的 user-agent、x-goog-api-client；"
                               f"{core.SECTION_OPENAI} 的 user-agent；{core.SECTION_XAI} 的 user-agent")
        for section, names in core.STATIC_IDENTITY_HEADERS:
            self.assertNotIn(section, (core.SECTION_CODEX, core.SECTION_CLAUDE), "这两段每次按线上源码刷新")
            for name in names:
                self.assertIn(name, dict(core.SECTION_HEADERS[section]), "名单里的头必须真的在内置基线里")

    def test_a_header_dropped_from_the_baseline_is_no_longer_listed(self):
        trimmed = dict(core.SECTION_HEADERS)
        trimmed[core.SECTION_GEMINI] = (("accept", "application/json"),)
        trimmed[core.SECTION_XAI] = ()
        with patch.object(core, "SECTION_HEADERS", trimmed):
            self.assertEqual(core.static_identity_note(), f"{core.SECTION_OPENAI} 的 user-agent")

    def test_every_version_bearing_baseline_is_either_refreshed_online_or_disclosed(self):
        disclosed = {(section, name) for section, names in core.STATIC_IDENTITY_HEADERS for name in names}
        refreshed = {core.SECTION_CODEX, core.SECTION_CLAUDE}
        for section, headers in core.SECTION_HEADERS.items():
            for name, value in headers:
                if section in refreshed or not re.search(r"\d+\.\d+", str(value)):
                    continue
                self.assertIn((section, name), disclosed, f"{section} 的 {name} 带版本号却既不刷新也没有说明")


if __name__ == "__main__":
    unittest.main()
