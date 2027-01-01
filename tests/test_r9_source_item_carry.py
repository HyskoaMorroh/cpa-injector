"""上游改了某一项的写法之后：只有那一项沿用上次读懂的取值，同一文件里其它项继续跟随线上。

此前的处理以整个文件为单位：新内容里只要有一项读不出来、而缓存里那份读得出，就整份不采用
新内容。上游真的移除或改名了某一项之后，这个文件永远停在旧快照上，文件里其它项的更新也跟着
冻结，直到有人更新本工具——与“上游更新后自动跟随”相反。

这里要求的行为：
  - 合法源码一律采用，读得出的项全部跟随线上；
  - 只有“新内容读不出、上次读懂的那份读得出”的项沿用旧值，并且每次运行都点名
    （哪个仓库的哪个文件、哪一项、沿用的是哪一天的快照）；
  - “新内容读不出、也没有读懂过的旧内容”的项，点名使用程序内置的基线值；
  - 离线、断网回落、打包进 exe 的快照同样读得出沿用的值；上游恢复可读后旧快照被清掉。

全部为合成数据；不发任何网络请求（沿用 test_r8_upstream_follow 里的假 opener）。
"""
import json
from pathlib import Path
import sys
import time
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import contracts
import test_r8_upstream_follow as r8

READABLE, SPECS, T0, DAY = r8.READABLE, r8.SPECS, r8.T0, r8.DAY
GENERIC_GO = r8.GENERIC_GO

UA_LABEL = "Codex User-Agent（常量 codexUserAgent）"
ORIGINATOR_LABEL = "Codex originator（常量 codexOriginator）"
# 上游给 User-Agent 常量改了名，同一文件里 originator 换了新值。
CODEX_UA_RENAMED = ('package executor\n\nconst (\n\tcodexClientUserAgent = "codex-tui/10.0.0 (synthetic)"\n'
                    '\tcodexOriginator = "codex-next"\n)\n')
# 之后 originator 也被改名。
CODEX_BOTH_RENAMED = CODEX_UA_RENAMED.replace("codexOriginator", "codexClientOriginator")


def where(alias):
    repo, path = SPECS[alias]
    return repo + " 的 " + path


def day(stamp):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))


class ItemCarryRefreshTests(r8.Base):
    def rename_day(self):
        self.write_cache(READABLE)
        self.serve(READABLE, codex_request=CODEX_UA_RENAMED)
        return self.fetch(T0 + DAY)

    def test_a_renamed_constant_keeps_its_value_while_the_rest_of_the_file_follows_upstream(self):
        files, note = self.rename_day()
        parsed = contracts.parse_contracts(files)
        # 新内容被采用：同一文件里读得出的项跟随线上。
        self.assertEqual(files["codex_request"], CODEX_UA_RENAMED)
        self.assertEqual(parsed["codex_originator"], "codex-next")
        # 改名的那一项沿用上次读懂的取值，而不是变成“没有”。
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertEqual(parsed["carried_source_facts"], {"codex_request": [UA_LABEL]})
        self.assertNotIn("unreadable_source_facts", parsed)
        # 点名：哪个仓库的哪个文件、哪一项、沿用的是哪一天的快照。
        issues = contracts.last_source_issues()
        self.assertEqual(len(issues), 1, issues)
        for text in (note, issues[0]):
            self.assertIn(where("codex_request"), text)
            self.assertIn(UA_LABEL, text)
            self.assertIn("沿用", text)
            self.assertIn(day(T0), text)
            self.assertNotIn("内置的基线值", text)
            self.assertNotIn(ORIGINATOR_LABEL, text)
        # 缓存：files 里是新内容和新时间；上次读懂的那份另存，带它自己的时间。
        stored = self.stored()
        self.assertEqual(stored["files"]["codex_request"], CODEX_UA_RENAMED)
        self.assertEqual(stored["file_times"]["codex_request"], T0 + DAY)
        self.assertEqual(stored["last_understood"],
                         {"codex_request": {"text": READABLE["codex_request"], "time": T0}})
        # 整份快照的时间含义不变：全部文件本次都在线取到。
        self.assertEqual((stored["fetched_at"], stored["online_verified_at"]), (T0 + DAY, T0 + DAY))
        self.assertEqual(stored["verification_status"], "verified-online")
        self.assertEqual(self.api_requests(), [f"https://api.github.com/repos/{contracts.CPAMP_REPO}/releases/latest"])

    def test_other_files_keep_following_upstream_on_every_later_run(self):
        self.rename_day()
        newer = READABLE["gemini_executor"].replace("v1beta", "v2synthetic")
        still_renamed = CODEX_UA_RENAMED.replace("codex-next", "codex-later")
        self.serve(READABLE, codex_request=still_renamed, gemini_executor=newer)
        files, _note = self.fetch(T0 + 2 * DAY)
        parsed = contracts.parse_contracts(files)
        self.assertEqual(parsed["gemini_api_version"], "v2synthetic")
        # 改名一直没有恢复：这个文件里其它项的更新不被冻结。
        self.assertEqual(parsed["codex_originator"], "codex-later")
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        stored = self.stored()
        self.assertEqual(stored["files"]["codex_request"], still_renamed)
        self.assertEqual(stored["last_understood"]["codex_request"], {"text": READABLE["codex_request"], "time": T0})

    def test_offline_and_outage_runs_still_read_the_carried_value(self):
        self.rename_day()
        before = self.cache.read_bytes()
        with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            offline_files, offline_note = self.fetch(T0 + DAY + 60, offline=True)
        with mock.patch.object(contracts, "_get", return_value=None):
            outage_files, outage_note = self.fetch(T0 + DAY + 120)
        for files, note in ((offline_files, offline_note), (outage_files, outage_note)):
            parsed = contracts.parse_contracts(files)
            self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
            self.assertEqual(parsed["codex_originator"], "codex-next")
            self.assertEqual(parsed["carried_source_facts"], {"codex_request": [UA_LABEL]})
            self.assertIn("本次未在线复核", note)
            self.assertIn(where("codex_request"), note)
            self.assertIn(UA_LABEL, note)
            self.assertIn(day(T0), note)
        # 两种运行都没有取到新东西，不改写缓存。
        self.assertEqual(self.cache.read_bytes(), before)

    def test_upstream_becoming_readable_again_is_adopted_and_the_kept_snapshot_is_dropped(self):
        self.rename_day()
        self.serve(READABLE, codex_request=r8.codex_request("11.0.0"))
        files, note = self.fetch(T0 + 2 * DAY)
        parsed = contracts.parse_contracts(files)
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/11.0.0 (synthetic)")
        self.assertNotIn("carried_source_facts", parsed)
        self.assertNotIn("unreadable_source_facts", parsed)
        self.assertTrue(note.endswith("本次在线复核完成"), note)
        self.assertEqual(contracts.last_source_issues(), [])
        stored = self.stored()
        self.assertNotIn("codex_request", stored.get("last_understood") or {})
        self.assertNotIn("codex-tui/9.9.9", self.cache.read_text(encoding="utf-8"))

    def test_an_item_that_was_never_understood_is_named_with_the_builtin_baseline(self):
        self.serve(READABLE, codex_request=CODEX_UA_RENAMED)
        for run in (0, 1):
            files, note = self.fetch(T0 + run * DAY)
            parsed = contracts.parse_contracts(files)
            self.assertIsNone(parsed["codex_user_agent"])
            self.assertEqual(parsed["unreadable_source_facts"], {"codex_request": [UA_LABEL]})
            self.assertNotIn("carried_source_facts", parsed)
            self.assertIn(where("codex_request"), note)
            self.assertIn(UA_LABEL, note)
            self.assertIn("内置的基线值", note)
            self.assertNotIn("last_understood", self.stored())

    def test_carried_and_never_understood_items_of_one_file_are_reported_separately(self):
        # 缓存里那份读得出 User-Agent、读不出 originator；线上两项都读不出。
        self.write_cache(dict(READABLE, codex_request=READABLE["codex_request"].replace(
            "codexOriginator", "codexClientOriginator")))
        self.serve(READABLE, codex_request=CODEX_BOTH_RENAMED)
        files, _note = self.fetch(T0 + DAY)
        parsed = contracts.parse_contracts(files)
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertIsNone(parsed["codex_originator"])
        self.assertEqual(parsed["carried_source_facts"], {"codex_request": [UA_LABEL]})
        self.assertEqual(parsed["unreadable_source_facts"], {"codex_request": [ORIGINATOR_LABEL]})
        issues = contracts.last_source_issues()
        self.assertEqual(len(issues), 2, issues)
        carried = next(line for line in issues if UA_LABEL in line)
        baseline = next(line for line in issues if ORIGINATOR_LABEL in line)
        self.assertIn("沿用", carried)
        self.assertIn(day(T0), carried)
        self.assertNotIn("内置的基线值", carried)
        self.assertIn("内置的基线值", baseline)
        for line in issues:
            self.assertIn(where("codex_request"), line)

    def test_two_consecutive_runs_give_the_same_result(self):
        _files, first_note = self.rename_day()
        first_issues = contracts.last_source_issues()
        first_kept = self.stored()["last_understood"]
        files, second_note = self.fetch(T0 + 2 * DAY)
        self.assertEqual(second_note, first_note)
        self.assertEqual(contracts.last_source_issues(), first_issues)
        # 沿用的始终是最初读懂的那份及其时间，不会被后来读不懂的内容顶掉。
        self.assertEqual(self.stored()["last_understood"], first_kept)
        self.assertEqual(contracts.parse_contracts(files)["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")

    def test_a_second_rename_in_the_same_file_takes_each_item_from_the_latest_text_that_had_it(self):
        # 第 1 天：User-Agent 改名，originator 的值变成 codex-next（读得出，当天就采用）。
        self.rename_day()
        # 第 2 天：originator 也改名。它最近一次读得出是第 1 天（codex-next），不是第 0 天（codex-tui）。
        self.serve(READABLE, codex_request=CODEX_BOTH_RENAMED)
        files, note = self.fetch(T0 + 2 * DAY)
        parsed = contracts.parse_contracts(files)
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertEqual(parsed["codex_originator"], "codex-next")
        self.assertEqual(parsed["carried_source_facts"], {"codex_request": [UA_LABEL, ORIGINATOR_LABEL]})
        self.assertNotIn("unreadable_source_facts", parsed)
        # 两项各自留着最后一次读得出它的那份文本，由新到旧；说明里各写各的快照时间。
        self.assertEqual(self.stored()["last_understood"]["codex_request"],
                         {"text": CODEX_UA_RENAMED, "time": T0 + DAY,
                          "older": [{"text": READABLE["codex_request"], "time": T0}]})
        self.assertEqual(note.count("〔快照取自 "), 2)
        # 离线、以及连着再跑一次，取值不变。
        offline_files, _note = self.fetch(T0 + 2 * DAY + 60, offline=True)
        again = contracts.parse_contracts(offline_files)
        self.assertEqual((again["codex_user_agent"], again["codex_originator"]),
                         ("codex-tui/9.9.9 (synthetic)", "codex-next"))
        # 其中一项恢复后，只剩另一项沿用，用不上的那份旧文本不再留着。
        self.serve(READABLE, codex_request=CODEX_BOTH_RENAMED.replace("codexClientUserAgent", "codexUserAgent"))
        files, _note = self.fetch(T0 + 3 * DAY)
        parsed = contracts.parse_contracts(files)
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/10.0.0 (synthetic)")
        self.assertEqual(parsed["codex_originator"], "codex-next")
        self.assertEqual(parsed["carried_source_facts"], {"codex_request": [ORIGINATOR_LABEL]})
        self.assertEqual(self.stored()["last_understood"]["codex_request"], {"text": CODEX_UA_RENAMED, "time": T0 + DAY})

    def test_an_item_read_only_in_between_is_not_dropped_to_the_builtin_baseline(self):
        # 第 0 天的缓存读得出 User-Agent、读不出 originator；第 1 天反过来；第 2 天两项都读不出。
        # 两项都曾读懂过，都应沿用各自最近读懂的值，而不是有一项掉到内置基线。
        day0 = READABLE["codex_request"].replace("codexOriginator", "codexClientOriginator")
        self.write_cache(dict(READABLE, codex_request=day0))
        self.serve(READABLE, codex_request=CODEX_UA_RENAMED)
        self.fetch(T0 + DAY)
        self.serve(READABLE, codex_request=CODEX_BOTH_RENAMED)
        files, _note = self.fetch(T0 + 2 * DAY)
        parsed = contracts.parse_contracts(files)
        self.assertEqual((parsed["codex_user_agent"], parsed["codex_originator"]),
                         ("codex-tui/9.9.9 (synthetic)", "codex-next"))
        self.assertNotIn("unreadable_source_facts", parsed)

    def test_the_kept_snapshot_survives_a_run_in_which_that_file_cannot_be_fetched(self):
        self.rename_day()
        failure = urllib.error.URLError("no route")
        repo, path = SPECS["codex_request"]
        self.routes[contracts.RAW_HOSTS[1].format(repo=repo, ref="main", path=path)] = failure
        self.routes["https://api.github.com/repos/" + repo + "/contents/" + path + "?ref=main"] = failure
        for outcome in (404, failure):
            with self.subTest(outcome=outcome):
                contracts._SOURCE_API_CACHE.clear()
                self.serve(READABLE, codex_request=outcome)
                files, note = self.fetch(T0 + 2 * DAY)
                parsed = contracts.parse_contracts(files)
                self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
                self.assertEqual(parsed["codex_originator"], "codex-next")
                self.assertIn(UA_LABEL, note)
                stored = self.stored()
                self.assertEqual(stored["files"]["codex_request"], CODEX_UA_RENAMED)
                self.assertEqual(stored["file_times"]["codex_request"], T0 + DAY)
                self.assertEqual(stored["last_understood"]["codex_request"],
                                 {"text": READABLE["codex_request"], "time": T0})

    def test_one_device_profile_constant_is_carried_and_the_others_follow_upstream(self):
        self.write_cache(READABLE)
        newer = (READABLE["device_profile"]
                 .replace("defaultClaudeFingerprintPackageVersion", "defaultClaudePackageVersion")
                 .replace("v99.0.0", "v100.0.0").replace("0.99.0", "1.0.0"))
        self.serve(READABLE, device_profile=newer)
        files, note = self.fetch(T0 + DAY)
        profile = contracts.parse_contracts(files)["claude_device_profile"]
        self.assertEqual(profile, {"os": "MacOS", "arch": "arm64", "runtime_version": "v100.0.0",
                                   "package_version": "0.99.0", "user_agent": "claude-cli/9.9.9 (synthetic)"})
        self.assertIn(where("device_profile"), note)
        self.assertIn("x-stainless-package-version", note)
        self.assertNotIn("x-stainless-runtime-version", note)

    def test_one_definition_files_share_of_the_global_keys_is_carried_and_the_rest_follows_upstream(self):
        self.write_cache(READABLE)
        newer_root = ('package config\n\ntype Config struct {\n\tDebug bool `yaml:"debug"`\n'
                      '\tFresh bool `yaml:"fresh-key"`\n}\n')
        # sdk_config 仍是合法源码，但一个 yaml 标签都读不出来了。
        self.serve(READABLE, config_root=newer_root, sdk_config=GENERIC_GO)
        files, note = self.fetch(T0 + DAY)
        parsed = contracts.parse_contracts(files)
        self.assertEqual(files["sdk_config"], GENERIC_GO)
        self.assertLessEqual({"streaming", "fresh-key", "debug"}, set(parsed["global_yaml_tags"]))
        self.assertEqual(parsed["carried_source_facts"], {"sdk_config": ["全局配置键名（yaml 标签）"]})
        self.assertIn(where("sdk_config"), note)
        self.assertNotIn(where("config_root"), note)
        self.assertEqual(set(self.stored()["last_understood"]), {"sdk_config"})

    def test_an_unreadable_download_still_never_enters_the_cache(self):
        self.rename_day()
        page = "<html><body>synthetic error page</body></html>"
        self.serve(READABLE, codex_request=page)
        files, _note = self.fetch(T0 + 2 * DAY)
        self.assertEqual(files["codex_request"], CODEX_UA_RENAMED)
        self.assertNotIn("<html>", self.cache.read_text(encoding="utf-8"))
        self.assertEqual(contracts.parse_contracts(files)["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        # 解析失败的文件同样点名仓库与路径，并说明沿用的是哪天的快照；不再另算一条“没能取到”。
        failed = next(line for line in contracts.last_source_issues() if "解析失败" in line)
        self.assertIn(where("codex_request"), failed)
        self.assertIn(day(T0 + DAY), failed)
        self.assertFalse([line for line in contracts.last_source_issues() if "没能取到" in line])

    def test_the_schema_fallback_is_unchanged_and_carries_what_the_cache_carried(self):
        self.rename_day()
        before = self.cache.read_bytes()
        self.serve(READABLE, codex_request=r8.codex_request("12.0.0"),
                   config_types="package config\ntype ProviderV99 struct {}\n")
        files, note = self.fetch(T0 + 2 * DAY)
        # 整份回落到缓存里的快照，不写缓存；快照里沿用的那一项照样读得出并被点名。
        self.assertIn("legacy", note)
        self.assertEqual(self.cache.read_bytes(), before)
        self.assertEqual(files["config_types"], READABLE["config_types"])
        self.assertEqual(files["codex_request"], CODEX_UA_RENAMED)
        self.assertEqual(contracts.parse_contracts(files)["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertIn(UA_LABEL, note)

    def test_a_cache_without_the_new_key_reads_as_before(self):
        self.write_cache(dict(READABLE, codex_request=CODEX_UA_RENAMED))
        with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            files, note = self.fetch(T0 + 60, offline=True)
        self.assertEqual(files, dict(READABLE, codex_request=CODEX_UA_RENAMED))
        self.assertEqual(getattr(files, "understood", {}), {})
        parsed = contracts.parse_contracts(files)
        self.assertIsNone(parsed["codex_user_agent"])
        self.assertNotIn("carried_source_facts", parsed)
        self.assertIn("内置的基线值", note)

    def test_a_malformed_kept_snapshot_is_ignored_without_stopping_the_run(self):
        good = {"text": READABLE["codex_request"], "time": T0 - DAY}
        for kept in (5, "text", ["codex_request"], {"codex_request": "text"}, {"codex_request": {"text": 7}},
                     {"codex_request": {"text": "  ", "time": T0}}, {"unknown_alias": good},
                     {"codex_request": None}):
            with self.subTest(kept=kept):
                self.write_cache(dict(READABLE, codex_request=CODEX_UA_RENAMED), last_understood=kept)
                with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
                    files, _note = self.fetch(T0 + 60, offline=True)
                self.assertIsNone(contracts.parse_contracts(files)["codex_user_agent"])
        # 文本可用、只是时间不合法：照常沿用，日期写成未知，不中断。
        for stamp in (1795547493062, 1e300, -3, "soon", None, True, T0 + 30 * DAY):
            with self.subTest(stamp=stamp):
                self.write_cache(dict(READABLE, codex_request=CODEX_UA_RENAMED),
                                 last_understood={"codex_request": {"text": READABLE["codex_request"], "time": stamp}})
                with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
                    files, note = self.fetch(T0 + 60, offline=True)
                self.assertEqual(contracts.parse_contracts(files)["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
                self.assertIn("时间未知", note)

    def test_a_snapshot_bundled_into_the_executable_carries_too(self):
        bundle = self.folder / "bundle"
        bundle.mkdir()
        (bundle / "contracts-cache.json").write_text(json.dumps({
            "fetched_at": T0, "source": contracts.CPA_REPO + "@main via raw.githubusercontent.com", "ref": "main",
            "files": dict(READABLE, codex_request=CODEX_UA_RENAMED),
            "last_understood": {"codex_request": {"text": READABLE["codex_request"], "time": T0 - DAY}}}),
            encoding="utf-8")
        with mock.patch.object(sys, "_MEIPASS", str(bundle), create=True), \
                mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            files, note = self.fetch(T0 + 60, offline=True)
        parsed = contracts.parse_contracts(files)
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertEqual(parsed["codex_originator"], "codex-next")
        self.assertIn(day(T0 - DAY), note)
        self.assertFalse(self.cache.exists())

    def test_files_that_are_gone_or_out_of_reach_are_named_by_repository_and_path(self):
        failure = urllib.error.URLError("no route")
        repo, path = SPECS["rse"]
        self.routes[contracts.RAW_HOSTS[1].format(repo=repo, ref="main", path=path)] = failure
        self.routes["https://api.github.com/repos/" + repo + "/contents/" + path + "?ref=main"] = failure
        self.write_cache({"gemini_executor": READABLE["gemini_executor"]})
        self.serve(READABLE, cooldown=404, gemini_executor=404, rse=failure)
        files, note = self.fetch(T0 + DAY)
        self.assertNotIn("cooldown", files)
        self.assertNotIn("rse", files)
        issues = contracts.last_source_issues()
        removed = next(line for line in issues if "已经没有这些文件" in line)
        self.assertIn(where("cooldown"), removed)
        self.assertIn(where("gemini_executor"), removed)
        self.assertNotIn(where("rse"), removed)
        # 被移除的文件：有快照的说明沿用哪天的，没有快照的说明没有。
        self.assertIn(day(T0), removed)
        self.assertIn("没有快照", removed)
        unreachable = next(line for line in issues if "没能取到" in line)
        self.assertIn(where("rse"), unreachable)
        self.assertNotIn(where("cooldown"), unreachable)
        self.assertIn("内置的基线值", unreachable)
        for line in issues:
            self.assertIn(line, note)


class ParseCarryTests(unittest.TestCase):
    """parse_contracts 本身：给了上次读懂的那份，就只把读不出来的那几项补上。"""

    def test_without_an_earlier_text_nothing_changes(self):
        files = dict(READABLE, codex_request=CODEX_UA_RENAMED)
        for parsed in (contracts.parse_contracts(files), contracts.parse_contracts(files, None),
                       contracts.parse_contracts(files, {}),
                       contracts.parse_contracts(files, {"cloaking": READABLE["cloaking"]})):
            self.assertIsNone(parsed["codex_user_agent"])
            self.assertEqual(parsed["unreadable_source_facts"], {"codex_request": [UA_LABEL]})
            self.assertNotIn("carried_source_facts", parsed)
        # 全部读得懂时，旧文本一个字都不参与。
        older = {alias: GENERIC_GO for alias in READABLE}
        self.assertEqual(contracts.parse_contracts(READABLE, older), contracts.parse_contracts(READABLE))

    def test_the_earlier_text_can_be_passed_in_or_ride_along_with_the_files(self):
        files = dict(READABLE, codex_request=CODEX_UA_RENAMED)
        explicit = contracts.parse_contracts(files, {"codex_request": READABLE["codex_request"]})
        riding = contracts.SourceFiles(files, {"codex_request": READABLE["codex_request"]}, {"codex_request": T0})
        self.assertEqual(riding, files)
        attached = contracts.parse_contracts(riding)
        self.assertEqual(explicit, attached)
        self.assertEqual(explicit["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertEqual(explicit["codex_originator"], "codex-next")
        self.assertEqual(explicit["carried_source_facts"], {"codex_request": [UA_LABEL]})
        self.assertNotIn("unreadable_source_facts", explicit)
        # 显式传入的优先于随文件带来的；传空字典就是不沿用。
        self.assertIsNone(contracts.parse_contracts(riding, {})["codex_user_agent"])

    def test_an_earlier_text_that_cannot_read_the_item_either_leaves_it_unreadable(self):
        files = dict(READABLE, codex_request=CODEX_UA_RENAMED)
        for older in (CODEX_BOTH_RENAMED, GENERIC_GO, "", 7, None):
            with self.subTest(older=older):
                parsed = contracts.parse_contracts(files, {"codex_request": older})
                self.assertIsNone(parsed["codex_user_agent"])
                self.assertEqual(parsed["unreadable_source_facts"], {"codex_request": [UA_LABEL]})
                self.assertNotIn("carried_source_facts", parsed)

    def test_a_file_that_is_absent_is_not_filled_in_from_the_earlier_text(self):
        files = {alias: text for alias, text in READABLE.items() if alias != "codex_request"}
        parsed = contracts.parse_contracts(files, {"codex_request": READABLE["codex_request"]})
        self.assertNotIn("codex_user_agent", parsed)
        self.assertNotIn("carried_source_facts", parsed)

    def test_every_single_valued_item_is_carried_from_the_earlier_text(self):
        full = contracts.parse_contracts(READABLE)
        cases = {"claude_request": ["claude_identity_defaults"], "codex_request": ["codex_user_agent", "codex_originator"],
                 "gemini_executor": ["gemini_api_version"], "fingerprint": ["fingerprint_profiles"],
                 "rse": ["rse_actions"], "cloaking": ["cloak_modes"], "cooldown": ["cloudflare_keywords"],
                 "model_definitions": ["catalog_groups"], "credential_weight": ["credential_weight_max"],
                 "proxyutil": ["proxy_schemes"], "device_profile": ["claude_device_profile", "claude_user_agent"],
                 "cpamp_providers": ["manager_section_fields", "manager_only_fields"]}
        for alias, keys in cases.items():
            with self.subTest(alias=alias):
                blank = "export const unrelated = true;\n" if alias.startswith("cpamp_") else GENERIC_GO
                files = dict(READABLE, **{alias: blank})
                without = contracts.parse_contracts(files)
                self.assertIn(alias, without["unreadable_source_facts"])
                parsed = contracts.parse_contracts(files, {alias: READABLE[alias]})
                for key in keys:
                    self.assertEqual(parsed[key], full[key], key)
                self.assertEqual(parsed["carried_source_facts"], {alias: without["unreadable_source_facts"][alias]})
                self.assertNotIn("unreadable_source_facts", parsed)

    def test_registry_structs_are_carried_without_touching_the_configuration_structs(self):
        newer_types = READABLE["config_types"].replace('yaml:"api-key"`\n}', 'yaml:"api-key"`\n\tNote string `yaml:"note"`\n}', 1)
        files = dict(READABLE, config_types=newer_types, model_registry=GENERIC_GO)
        parsed = contracts.parse_contracts(files, {"model_registry": READABLE["model_registry"],
                                                   "config_types": READABLE["config_types"]})
        self.assertEqual(parsed["config_structs"]["registry.ThinkingSupport"], {"min": "int"})
        self.assertIn("note", parsed["config_structs"]["ClaudeKey"])
        self.assertEqual(parsed["carried_source_facts"],
                         {"model_registry": ["模型注册表里带 yaml 标签的 struct 字段"]})

    def test_only_the_missing_section_is_carried_and_the_other_sections_follow_upstream(self):
        older = READABLE["config_types"].replace(
            'type GeminiKey struct {\n\tAPIKey string `yaml:"api-key"`\n}',
            'type GeminiKey struct {\n\tAPIKey string `yaml:"api-key"`\n\tOldOnly string `yaml:"old-only"`\n}')
        self.assertIn("old-only", older)
        newer = (READABLE["config_types"]
                 .replace("type GeminiKey struct", "type GeminiCredential struct")
                 .replace('type ClaudeKey struct {\n\tAPIKey string `yaml:"api-key"`\n}',
                          'type ClaudeKey struct {\n\tAPIKey string `yaml:"api-key"`\n\tFresh bool `yaml:"fresh"`\n}'))
        self.assertIn("fresh", newer)
        parsed = contracts.parse_contracts(dict(READABLE, config_types=newer), {"config_types": older})
        self.assertEqual(parsed["section_fields"], {
            "claude-api-key": ["api-key", "fresh"], "codex-api-key": ["api-key"],
            "gemini-api-key": ["api-key", "old-only"], "openai-compatibility": ["name"]})
        self.assertEqual(list(parsed["section_fields"]), ["claude-api-key", "codex-api-key", "gemini-api-key",
                                                          "openai-compatibility"])
        self.assertEqual(parsed["section_field_types"]["gemini-api-key"], {"api-key": "string", "old-only": "string"})
        self.assertEqual(parsed["section_field_types"]["claude-api-key"], {"api-key": "string", "fresh": "bool"})
        self.assertEqual(parsed["config_structs"]["GeminiKey"], {"api-key": "string", "old-only": "string"})
        self.assertEqual(len(parsed["carried_source_facts"]["config_types"]), 1)
        self.assertNotIn("unreadable_source_facts", parsed)
        # 架构是否兼容只看新内容：沿用字段表不会把不兼容说成兼容。
        self.assertIs(parsed["schema_compatible"], False)
        # 管理端独有字段是相对各段字段算出来的：沿用之后按合并后的结果算。
        manager = "export const GEMINI_KEY_FIELDS = ['api-key', 'old-only', 'ui-only'] as const;\n"
        parsed = contracts.parse_contracts(dict(READABLE, config_types=newer, cpamp_providers=manager),
                                           {"config_types": older})
        self.assertEqual(parsed["manager_only_fields"], {"gemini-api-key": ["ui-only"]})

    def test_a_section_missing_from_both_texts_stays_unreadable_while_the_other_is_carried(self):
        older = READABLE["config_types"].replace("type CodexKey struct", "type CodexCredential struct")
        newer = (older.replace("type GeminiKey struct", "type GeminiCredential struct"))
        parsed = contracts.parse_contracts({"config_types": newer}, {"config_types": older})
        self.assertEqual(set(parsed["section_fields"]), {"claude-api-key", "gemini-api-key", "openai-compatibility"})
        label = "各段条目的合法字段（ClaudeKey / CodexKey / GeminiKey / OpenAICompatibility）"
        self.assertEqual(parsed["carried_source_facts"], {"config_types": [label]})
        self.assertEqual(parsed["unreadable_source_facts"], {"config_types": [label]})

    def test_model_and_key_entry_fields_are_carried_with_their_structs(self):
        # 四个段的 struct 都在（架构兼容），models 元素与 api-key-entries 的 struct 被上游改了名。
        newer = (READABLE["config_types"].replace("Model struct", "ModelEntry struct")
                 .replace("type OpenAICompatibilityAPIKey struct", "type OpenAICompatibilityCredential struct"))
        self.assertTrue(contracts._supports_legacy_provider_schema(newer))
        full = contracts.parse_contracts(READABLE)
        without = contracts.parse_contracts(dict(READABLE, config_types=newer))
        self.assertNotIn("model_entry_fields", without)
        self.assertNotIn("openai_key_entry_fields", without)
        parsed = contracts.parse_contracts(dict(READABLE, config_types=newer),
                                           {"config_types": READABLE["config_types"]})
        self.assertEqual(parsed["model_entry_fields"], full["model_entry_fields"])
        self.assertEqual(parsed["openai_key_entry_fields"], full["openai_key_entry_fields"])
        self.assertEqual(parsed["section_fields"], full["section_fields"])
        for struct in ("ClaudeModel", "CodexModel", "GeminiModel", "OpenAICompatibilityModel",
                       "OpenAICompatibilityAPIKey"):
            self.assertEqual(parsed["config_structs"][struct], full["config_structs"][struct])
        self.assertEqual(len(parsed["carried_source_facts"]["config_types"]), 2)
        self.assertNotIn("unreadable_source_facts", parsed)

    def test_global_keys_take_only_the_unreadable_files_share_from_the_earlier_text(self):
        newer_root = ('package config\n\ntype Config struct {\n\tDebug bool `yaml:"debug"`\n'
                      '\tFresh bool `yaml:"fresh-key"`\n}\n')
        older_root = ('package config\n\ntype Config struct {\n\tDebug bool `yaml:"debug"`\n'
                      '\tGone bool `yaml:"removed-upstream"`\n}\n')
        older_sdk = ('package config\n\ntype SDKConfig struct {\n\tStreaming bool `yaml:"streaming"`\n'
                     '\tKeepAlive int `yaml:"keepalive-seconds"`\n}\n')
        files = dict(READABLE, config_root=newer_root, sdk_config=GENERIC_GO)
        without = contracts.parse_contracts(files)
        self.assertNotIn("streaming", without["global_yaml_tags"])
        self.assertEqual(without["unreadable_source_facts"], {"sdk_config": ["全局配置键名（yaml 标签）"]})
        parsed = contracts.parse_contracts(files, {"sdk_config": older_sdk, "config_root": older_root})
        tags = set(parsed["global_yaml_tags"])
        # 读不出的那个文件的部分来自旧文本；读得出的文件只认新内容（新增的键在，移除的键不回来）。
        self.assertLessEqual({"streaming", "keepalive-seconds", "fresh-key", "debug", "api-key", "name"}, tags)
        self.assertNotIn("removed-upstream", tags)
        self.assertEqual(parsed["global_yaml_tags"], sorted(tags))
        self.assertEqual(parsed["carried_source_facts"], {"sdk_config": ["全局配置键名（yaml 标签）"]})
        self.assertNotIn("unreadable_source_facts", parsed)
        # 三个定义文件缺一个就不给清单：沿用旧文本也不能凑出一份不完整的清单。
        partial = {alias: text for alias, text in files.items() if alias != "config_root"}
        parsed = contracts.parse_contracts(partial, {"sdk_config": older_sdk})
        self.assertNotIn("global_yaml_tags", parsed)
        self.assertNotIn("carried_source_facts", parsed)

    def test_carrying_does_not_modify_the_inputs(self):
        files = dict(READABLE, codex_request=CODEX_UA_RENAMED)
        older = {"codex_request": READABLE["codex_request"]}
        snapshot = (dict(files), dict(older))
        first = contracts.parse_contracts(files, older)
        second = contracts.parse_contracts(files, older)
        self.assertEqual((files, older), snapshot)
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
