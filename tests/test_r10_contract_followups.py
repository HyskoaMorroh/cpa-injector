"""线上参数来源的几处收尾：部分读得出的清单、离线时缺的文件、缓存写不进去、被拒收的完整缓存、
API 的 404 结论跨轮保留。全部为合成数据；不发任何网络请求（沿用 test_r8_upstream_follow 的假 opener）。
"""
import json
from pathlib import Path
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import contracts
import test_r8_upstream_follow as r8

READABLE, SPECS, T0, DAY = r8.READABLE, r8.SPECS, r8.T0, r8.DAY


class Base(r8.Base):
    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(contracts, "_SOURCE_API_FAILURE_STATUS", {})
        patcher.start()
        self.addCleanup(patcher.stop)


class PartlyReadableListsTests(unittest.TestCase):
    """四类 models 元素、四个管理端字段清单里只丢一个时，同样要点名并只补缺的那一个。"""

    def test_one_missing_model_struct_is_named_and_only_that_one_is_carried(self):
        newer = READABLE["config_types"].replace("type GeminiModel struct", "type GeminiModelEntry struct")
        full = contracts.parse_contracts(READABLE)
        alone = contracts.parse_contracts(dict(READABLE, config_types=newer))
        self.assertEqual(sorted(alone["model_entry_fields"]), ["claude", "codex", "openai"])
        labels = alone["unreadable_source_facts"]["config_types"]
        self.assertEqual(len(labels), 1)
        self.assertIn("GeminiModel", labels[0])
        self.assertNotIn("ClaudeModel", labels[0])
        carried = contracts.parse_contracts(dict(READABLE, config_types=newer), {"config_types": READABLE["config_types"]})
        self.assertEqual(carried["model_entry_fields"], full["model_entry_fields"])
        self.assertEqual(list(carried["model_entry_fields"]), list(full["model_entry_fields"]))
        self.assertEqual(carried["config_structs"]["GeminiModel"], full["config_structs"]["GeminiModel"])
        self.assertEqual(carried["carried_source_facts"], {"config_types": labels})
        self.assertNotIn("unreadable_source_facts", carried)

    def test_one_missing_manager_list_is_named_and_only_that_one_is_carried(self):
        newer = READABLE["cpamp_providers"].replace("GEMINI_KEY_FIELDS", "GEMINI_FIELDS")
        fresh = newer.replace("['api-key', 'priority'] as const;\nexport const CODEX",
                              "['api-key', 'priority', 'fresh'] as const;\nexport const CODEX")
        alone = contracts.parse_contracts(dict(READABLE, cpamp_providers=fresh))
        self.assertEqual(sorted(alone["manager_section_fields"]),
                         ["claude-api-key", "codex-api-key", "openai-compatibility"])
        labels = alone["unreadable_source_facts"]["cpamp_providers"]
        self.assertEqual(len(labels), 1)
        self.assertIn("GEMINI_KEY_FIELDS", labels[0])
        self.assertNotIn("CLAUDE_KEY_FIELDS", labels[0])
        carried = contracts.parse_contracts(dict(READABLE, cpamp_providers=fresh),
                                            {"cpamp_providers": READABLE["cpamp_providers"]})
        # 读得出的段用新内容（多了 fresh），缺的那一段取旧文本的清单。
        self.assertIn("fresh", carried["manager_section_fields"]["claude-api-key"])
        self.assertEqual(carried["manager_section_fields"]["gemini-api-key"],
                         contracts.parse_contracts(READABLE)["manager_section_fields"]["gemini-api-key"])
        self.assertIn("gemini-api-key", carried["manager_only_fields"])
        self.assertNotIn("unreadable_source_facts", carried)

    def test_fully_readable_sources_are_not_named(self):
        parsed = contracts.parse_contracts(READABLE)
        self.assertNotIn("unreadable_source_facts", parsed)
        self.assertNotIn("carried_source_facts", parsed)

    def test_older_texts_fill_only_what_newer_ones_could_not(self):
        # 由新到旧给两份旧文本：最近一份补得上的不再去更早的一份里取。
        newest = READABLE["config_types"].replace("type GeminiKey struct", "type GeminiCredential struct") \
                                         .replace("type CodexKey struct", "type CodexCredential struct")
        recent = READABLE["config_types"].replace("type CodexKey struct", "type CodexCredential struct")
        parsed = contracts.parse_contracts({"config_types": newest}, {"config_types": [recent, READABLE["config_types"]]})
        self.assertEqual(sorted(parsed["section_fields"]),
                         ["claude-api-key", "codex-api-key", "gemini-api-key", "openai-compatibility"])
        self.assertNotIn("unreadable_source_facts", parsed)
        label = next(iter(parsed["carried_source_index"]["config_types"]))
        self.assertEqual(parsed["carried_source_index"]["config_types"][label], 0, "记的是最近一份补上内容的旧文本")


class OfflinePartialCacheTests(Base):
    def test_files_absent_from_the_cache_are_named_when_running_offline(self):
        partial = {alias: body for alias, body in READABLE.items() if alias != "cooldown"}
        self.write_cache(partial)
        _files, note = self.fetch(T0 + 60, offline=True)
        issues = contracts.last_source_issues()
        absent = [line for line in issues if "缓存里没有以下文件" in line]
        self.assertEqual(len(absent), 1, issues)
        repo, path = SPECS["cooldown"]
        self.assertIn(repo + " 的 " + path, absent[0])
        self.assertIn("内置的基线值", absent[0])
        self.assertIn("缺 1 个源文件", note)

    def test_a_complete_cache_adds_nothing_offline(self):
        self.write_cache(READABLE)
        self.fetch(T0 + 60, offline=True)
        self.assertEqual(contracts.last_source_issues(), [])


class CacheWriteRobustnessTests(Base):
    def test_cached_text_that_cannot_be_encoded_does_not_stop_the_run(self):
        # 缓存被外部改坏：文本里有写不成 UTF-8 的孤立代理字符。部分在线时旧文本要原样回写。
        broken = dict(READABLE, cooldown=READABLE["cooldown"] + "// \ud83d\n")
        self.write_cache(broken)
        before = self.cache.read_bytes()
        self.serve(READABLE, cooldown=404)
        files, note = self.fetch(T0 + DAY)
        self.assertIn("codex_request", files)
        self.assertIn("在线复核", note)
        self.assertEqual(self.cache.read_bytes(), before, "写不进去就保持原样，不留半截文件")
        self.assertEqual([p.name for p in self.folder.iterdir()], [self.cache.name])

    def test_a_complete_cache_rejected_for_its_clock_is_not_overwritten_by_a_partial_refresh(self):
        # 缓存内容完整，只是时间比本机超前（本机时间被回调）。这次又只取到一部分文件。
        self.write_cache(READABLE, fetched_at=T0 + 30 * DAY)
        before = self.cache.read_bytes()
        self.serve(READABLE, cooldown=urllib.error.URLError("no route"))
        files, _note = self.fetch(T0 + DAY)
        self.assertNotIn("cooldown", files)
        self.assertEqual(self.cache.read_bytes(), before)
        # 全部取到时照常重建。
        self.serve(READABLE)
        self.fetch(T0 + DAY + 600)
        self.assertEqual(set(self.stored()["files"]), set(SPECS))
        self.assertLess(self.stored()["fetched_at"], T0 + 30 * DAY)

    def test_a_cache_that_is_not_usable_at_all_is_still_rebuilt_from_a_partial_refresh(self):
        self.cache.write_text("{not json", encoding="utf-8")
        self.serve(READABLE, cooldown=404)
        self.fetch(T0 + DAY)
        self.assertEqual(set(self.stored()["files"]), set(SPECS) - {"cooldown"})


class MissingAnswerAcrossRefreshesTests(Base):
    RAW = "https://raw.githubusercontent.com/example/project/main/gone.go"

    def test_a_missing_answer_from_the_api_is_still_known_in_the_next_refresh(self):
        self.routes[self.RAW] = urllib.error.URLError("no route")
        self.assertIsNone(contracts._get(self.RAW))
        self.assertTrue(contracts.source_not_found(self.RAW))
        asked = len(self.api_requests())
        # 同一进程里紧接着的下一轮：失败缓存还在、不会重新请求，结论不能因此变成「没连上」。
        contracts.begin_source_refresh()
        self.assertIsNone(contracts._get(self.RAW))
        self.assertEqual(len(self.api_requests()), asked, "30 秒内不重复请求 API")
        self.assertTrue(contracts.source_not_found(self.RAW))

    def test_other_api_failures_are_not_turned_into_missing(self):
        self.routes[self.RAW] = urllib.error.URLError("no route")
        self.routes["https://api.github.com/repos/example/project/contents/gone.go?ref=main"] = 503
        self.assertIsNone(contracts._get(self.RAW))
        contracts.begin_source_refresh()
        self.assertIsNone(contracts._get(self.RAW))
        self.assertFalse(contracts.source_not_found(self.RAW))


if __name__ == "__main__":
    unittest.main()
