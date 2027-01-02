"""跟随上游源码变化时的四类情形：取到了却读不懂、只有一部分文件取到、厂商源文件被移除、
缓存里的时间不合法。

共同的要求是“说明要与事实一致”：读不出来的项要点名并说清用的是哪份值；取到的文件要落盘，
不能因为别的文件出问题就一起作废；被移除与连不上要分开说；一条坏的时间戳不能让整次运行中断。

全部为合成数据；不发任何网络请求（用假的 opener 代替）。
"""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import client_contracts as clients
import contracts

SPECS = {alias: (contracts.CPA_REPO, path) for alias, path in contracts.CPA_FILES.items()}
SPECS.update({alias: (contracts.CPAMP_REPO, path) for alias, path in contracts.CPAMP_FILES.items()})

T0 = 1793000000.0          # 第一天
DAY = 86400.0

GENERIC_GO = "package fixture\nconst publicSource = true\n"
CONFIG_TYPES = "package config\n" + "\n".join(
    "type " + name + " struct {\n\t" + field + " string `yaml:\"" + tag + "\"`\n}"
    for name, field, tag in (
        ("ClaudeKey", "APIKey", "api-key"), ("CodexKey", "APIKey", "api-key"),
        ("GeminiKey", "APIKey", "api-key"), ("OpenAICompatibility", "Name", "name"),
        ("ClaudeModel", "Name", "name"), ("CodexModel", "Name", "name"),
        ("GeminiModel", "Name", "name"), ("OpenAICompatibilityModel", "Name", "name"),
        ("OpenAICompatibilityAPIKey", "APIKey", "api-key"))) + "\n"


def codex_request(version):
    return ('package executor\n\nconst (\n\tcodexUserAgent = "codex-tui/' + version + ' (synthetic)"\n'
            '\tcodexOriginator = "codex-tui"\n)\n')


# 每个别名一份“本工具读得懂”的合成源码：写法与线上一致，取值是假的。
READABLE = {
    "claude_request": ('package executor\n\nconst (\n\tclaudeCodeBeta = "claude-code-synthetic"\n)\n\n'
                       'func applyIdentity() {\n\tidentityHeader("X-App", "cli")\n}\n'),
    "codex_request": codex_request("9.9.9"),
    "gemini_executor": 'package executor\n\nconst (\n\tglAPIVersion = "v1beta"\n)\n',
    "openai_compat": GENERIC_GO,
    "utls_client": ('package helps\n\nvar claudeCodeMessagesHeaderOrder = []string{\n\t"host",\n'
                    '\t"user-agent",\n}\n'),
    "config_types": CONFIG_TYPES,
    "fingerprint": ('package config\n\nconst (\n\tClaudeFingerprintProfileNode = "node"\n)\n\n'
                    'func NormalizeClaudeFingerprintProfile(value string) string {\n\tswitch value {\n'
                    '\tcase ClaudeFingerprintProfileNode:\n\t\treturn value\n\t}\n\treturn ""\n}\n'),
    "rse": ('package auth\n\nconst (\n\tRequestScopedActionStop = "stop"\n'
            '\tRequestScopedActionContinue = "continue"\n)\n'),
    "device_profile": ('package helps\n\nconst (\n\tdefaultClaudeFingerprintOS = "MacOS"\n'
                       '\tdefaultClaudeFingerprintArch = "arm64"\n'
                       '\tdefaultClaudeFingerprintRuntimeVersion = "v99.0.0"\n'
                       '\tdefaultClaudeFingerprintPackageVersion = "0.99.0"\n'
                       '\tdefaultClaudeFingerprintUserAgent = "claude-cli/9.9.9 (synthetic)"\n)\n'),
    "model_definitions": ('package registry\n\ntype staticModelsJSON struct {\n'
                          '\tClaude []string `json:"claude"`\n\tCodexPro []string `json:"codex-pro"`\n}\n'),
    "codex_modelcatalog": ('package modelcatalog\n\n'
                           'type CodexPlans[T any, M CodexPlanModel[T]] struct {\n'
                           '\tCodexFree []M `json:"codex-free"`\n'
                           '\tCodexTeam []M `json:"codex-team"`\n'
                           '\tCodexPlus []M `json:"codex-plus"`\n'
                           '\tCodexPro  []M `json:"codex-pro"`\n}\n\n'
                           'func WithCodexBuiltins(models []*ModelInfo) []*ModelInfo {\n'
                           '\treturn upsertModelInfos(models, &ModelInfo{ID: "gpt-image-2.6"})\n}\n'),
    "cooldown": ('package auth\n\nfunc isCloudflareChallengeErrorMessage(message string) bool {\n'
                 '\tlower := strings.ToLower(message)\n\treturn strings.Contains(lower, "just a moment")\n}\n'),
    "cloaking": ('package executor\n\nfunc resolveCloak(cloakMode string) {\n'
                 '\tswitch strings.ToLower(strings.TrimSpace(cloakMode)) {\n\tcase "always":\n'
                 '\t\tpolicy.Cloak = true\n\tcase "never":\n\t\tpolicy.Cloak = false\n\tdefault:\n'
                 '\t\tpolicy.Cloak = !isClaudeCode\n\t}\n}\n'),
    "model_registry": 'package registry\n\ntype ThinkingSupport struct {\n\tMin int `yaml:"min,omitempty"`\n}\n',
    "credential_weight": "package credentialweight\n\nconst (\n\tMax int64 = 1_000_000\n)\n",
    "proxyutil": ('package proxyutil\n\nfunc check(parsedURL *url.URL) error {\n\tswitch parsedURL.Scheme {\n'
                  '\tcase "http", "https", "socks5":\n\t\treturn nil\n\tdefault:\n\t\treturn errUnsupported\n\t}\n}\n'),
    "config_root": 'package config\n\ntype Config struct {\n\tDebug bool `yaml:"debug"`\n}\n',
    "sdk_config": 'package config\n\ntype SDKConfig struct {\n\tStreaming bool `yaml:"streaming"`\n}\n',
    "cpamp_providers": ("export const CLAUDE_KEY_FIELDS = ['api-key', 'priority'] as const;\n"
                        "export const CODEX_KEY_FIELDS = ['api-key', 'priority'] as const;\n"
                        "export const GEMINI_KEY_FIELDS = ['api-key', 'priority'] as const;\n"
                        "export const OPENAI_PROVIDER_FIELDS = ['name', 'priority'] as const;\n"),
    "cpamp_provider_types": "export interface ProviderKeyConfig {\n  apiKey: string;\n}\n",
}
CODEX_RENAMED = (READABLE["codex_request"].replace("codexUserAgent", "codexClientUserAgent")
                 .replace("codexOriginator", "codexClientOriginator"))
CLOAKING_RENAMED = READABLE["cloaking"].replace("policy.Cloak =", "policy.Enabled =")
RSE_RENAMED = READABLE["rse"].replace("RequestScopedAction", "ScopedAction")


def raw_url(alias):
    repo, path = SPECS[alias]
    return contracts.RAW_HOSTS[0].format(repo=repo, ref="main", path=path)


class FakeResponse:
    status = 200

    def __init__(self, body):
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.headers = {}

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def read(self, _limit=-1):
        return self.body


class FakeOpener:
    """按地址给出结果：整数 = HTTP 错误码，异常 = 连接失败，其它 = 响应正文。没登记的地址一律 404。"""

    def __init__(self, routes, seen):
        self.routes, self.seen = routes, seen

    def open(self, request, timeout=None):
        url = request.full_url
        self.seen.append(url)
        outcome = self.routes.get(url, 404)
        if isinstance(outcome, int):
            raise urllib.error.HTTPError(url, outcome, "error", {}, io.BytesIO(b""))
        if isinstance(outcome, Exception):
            raise outcome
        return FakeResponse(outcome)


class Base(unittest.TestCase):
    def setUp(self):
        self.seen = []
        self.routes = {}
        for name, value in (("_UNAVAILABLE_SOURCE_HOSTS", set()), ("_LAST_FETCH_PROVENANCE", {}),
                            ("_SOURCE_HTTP_FAILURES", {}), ("_SOURCE_API_CACHE", {}), ("_SOURCE_HTTP_CACHE", {}),
                            ("_SOURCE_API_BLOCKED_UNTIL", 0.0)):
            patcher = mock.patch.object(contracts, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(contracts.urllib.request, "build_opener",
                                    side_effect=lambda *_handlers: FakeOpener(self.routes, self.seen))
        patcher.start()
        self.addCleanup(patcher.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.cache = self.folder / "contracts-cache.json"

    def serve(self, files, **outcomes):
        """把 files 挂到各自的线上地址；outcomes 里按别名另给结果（404、连接失败、别的正文）。"""
        for alias in SPECS:
            self.routes[raw_url(alias)] = outcomes.get(alias, files[alias])

    def write_cache(self, files, fetched_at=T0, **extra):
        blob = {"fetched_at": fetched_at, "source": contracts.CPA_REPO + "@main via raw.githubusercontent.com",
                "ref": "main", "files": files}
        blob.update(extra)
        self.cache.write_text(json.dumps(blob), encoding="utf-8")

    def stored(self):
        return json.loads(self.cache.read_text(encoding="utf-8"))

    def fetch(self, now, **kwargs):
        with mock.patch.object(contracts.time, "time", return_value=now):
            return contracts.fetch_sources(str(self.cache), **kwargs)

    def api_requests(self):
        return [url for url in self.seen if "api.github.com" in url]


class FixtureSanityTests(unittest.TestCase):
    def test_the_readable_fixtures_are_fully_understood(self):
        parsed = contracts.parse_contracts(READABLE)
        self.assertNotIn("unreadable_source_facts", parsed)
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertEqual(set(parsed["cloak_modes"]), {"always", "auto", "never"})
        self.assertEqual(parsed["rse_actions"], ["stop", "continue"])
        for alias, text in READABLE.items():
            self.assertIsNone(contracts._parameter_source_error(alias, text), alias)


class DownloadedButNotUnderstoodTests(Base):
    """“下载到了”不等于“读懂了”：上游给常量改名后，不能悄悄退回程序里写死的值。"""

    def test_renamed_constants_keep_the_last_understood_snapshot_and_are_named(self):
        self.write_cache(READABLE)
        self.serve(READABLE, codex_request=CODEX_RENAMED, cloaking=CLOAKING_RENAMED, rse=RSE_RENAMED)
        files, note = self.fetch(T0 + DAY)
        parsed = contracts.parse_contracts(files)
        # 取值来自上次读懂的那份，而不是变成“没有”。
        self.assertEqual(parsed["codex_user_agent"], "codex-tui/9.9.9 (synthetic)")
        self.assertEqual(parsed["codex_originator"], "codex-tui")
        self.assertEqual(set(parsed["cloak_modes"]), {"always", "auto", "never"})
        self.assertEqual(parsed["rse_actions"], ["stop", "continue"])
        # 沿用是按项的：文件本身采用新内容，只有读不出来的项去上次读懂的那份里取值。
        self.assertEqual(files["codex_request"], CODEX_RENAMED)
        # 说明不能看起来一切正常：点名文件、点名读不出来的项、说清沿用的是哪份。
        self.assertIn("本次在线复核完成", note)
        self.assertFalse(note.endswith("本次在线复核完成"), note)
        for alias in ("codex_request", "cloaking", "rse"):
            self.assertIn(contracts.CPA_FILES[alias], note)
        self.assertIn("Codex User-Agent", note)
        self.assertIn("Codex originator", note)
        self.assertIn("cloak.mode", note)
        self.assertIn("沿用", note)
        self.assertIn("上次读懂的快照", note)
        self.assertNotIn("内置的基线值", note)
        # 缓存里是新内容，上次读懂的那份另存；之后离线运行仍读得出上次的值。
        stored = self.stored()
        self.assertEqual(stored["files"]["codex_request"], CODEX_RENAMED)
        self.assertEqual(set(stored["last_understood"]), {"codex_request", "cloaking", "rse"})
        self.assertEqual(stored["last_understood"]["codex_request"], {"text": READABLE["codex_request"], "time": T0})
        expected = [f"https://api.github.com/repos/{contracts.CPAMP_REPO}/releases/latest"]
        self.assertEqual(self.api_requests(), expected)
        before_offline = list(self.seen)
        offline_files, _note = self.fetch(T0 + DAY + 60, offline=True)
        self.assertEqual(contracts.parse_contracts(offline_files)["codex_user_agent"],
                         "codex-tui/9.9.9 (synthetic)")
        self.assertEqual(self.seen, before_offline)

    def test_the_other_files_of_that_run_are_still_taken_online_and_saved(self):
        self.write_cache(READABLE)
        newer = READABLE["gemini_executor"].replace("v1beta", "v2synthetic")
        self.serve(READABLE, codex_request=CODEX_RENAMED, gemini_executor=newer)
        files, _note = self.fetch(T0 + DAY)
        self.assertEqual(contracts.parse_contracts(files)["gemini_api_version"], "v2synthetic")
        stored = self.stored()
        self.assertEqual(stored["files"]["gemini_executor"], newer)
        self.assertEqual(stored["file_times"]["gemini_executor"], T0 + DAY)
        # 有一项读不出来的那个文件同样采用了新内容和新时间；留着的旧文本带它自己的时间。
        self.assertEqual(stored["file_times"]["codex_request"], T0 + DAY)
        self.assertEqual(stored["last_understood"]["codex_request"]["time"], T0)

    def test_without_an_understood_snapshot_the_file_and_item_are_named_with_the_baseline(self):
        self.serve(READABLE, codex_request=CODEX_RENAMED)
        files, note = self.fetch(T0)
        # 没有更好的旧快照：只能用这份新内容，但要说清哪一项读不出来、实际用的是什么。
        self.assertEqual(files["codex_request"], CODEX_RENAMED)
        self.assertIsNone(contracts.parse_contracts(files)["codex_user_agent"])
        self.assertIn(contracts.CPA_FILES["codex_request"], note)
        self.assertIn("Codex User-Agent", note)
        self.assertIn("读不出", note)
        self.assertIn("内置的基线值", note)
        self.assertNotIn("没有采用新内容", note)
        # 其它文件都读得懂，不该被一起点名。
        self.assertNotIn(contracts.CPA_FILES["cloaking"], note)

    def test_an_offline_snapshot_with_an_unreadable_item_says_so_too(self):
        self.write_cache(dict(READABLE, codex_request=CODEX_RENAMED))
        with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            _files, note = self.fetch(T0 + 60, offline=True)
        self.assertIn("本次未在线复核", note)
        self.assertIn(contracts.CPA_FILES["codex_request"], note)
        self.assertIn("Codex User-Agent", note)
        self.assertIn("内置的基线值", note)

    def test_a_snapshot_that_was_never_understood_is_replaced_by_the_newer_content(self):
        # 缓存里那份本来就读不出这一项：新内容没有“变差”，照常采用，但仍然点名。
        self.write_cache(dict(READABLE, codex_request=CODEX_RENAMED))
        renamed_again = CODEX_RENAMED.replace("codexClientUserAgent", "codexAgentString")
        self.serve(READABLE, codex_request=renamed_again)
        files, note = self.fetch(T0 + DAY)
        self.assertEqual(files["codex_request"], renamed_again)
        self.assertEqual(self.stored()["files"]["codex_request"], renamed_again)
        self.assertIn("Codex User-Agent", note)
        self.assertNotIn("没有采用新内容", note)

    def test_upstream_becoming_readable_again_is_adopted(self):
        self.write_cache(dict(READABLE, codex_request=CODEX_RENAMED))
        self.serve(READABLE, codex_request=codex_request("10.0.0"))
        files, note = self.fetch(T0 + DAY)
        self.assertEqual(contracts.parse_contracts(files)["codex_user_agent"], "codex-tui/10.0.0 (synthetic)")
        self.assertTrue(note.endswith("本次在线复核完成"), note)
        self.assertEqual(self.stored()["files"]["codex_request"], codex_request("10.0.0"))

    def test_fully_understood_sources_add_nothing_to_the_note(self):
        self.serve(READABLE)
        _files, note = self.fetch(T0)
        self.assertTrue(note.endswith("本次在线复核完成"), note)
        self.assertNotIn("读不出", note)
        self.assertEqual(contracts.last_source_issues(), [])

    def test_what_needs_attention_is_also_available_line_by_line(self):
        # 返回的说明是一整行；调用方要能把其中需要留意的几条单独按警告输出。
        self.write_cache(READABLE)
        self.serve(READABLE, codex_request=CODEX_RENAMED, cooldown=404,
                   gemini_executor="<html><body>synthetic error page</body></html>")
        _files, note = self.fetch(T0 + DAY)
        issues = contracts.last_source_issues()
        self.assertEqual(len(issues), 3, issues)
        self.assertTrue(any("上次读懂的快照" in line and "Codex User-Agent" in line for line in issues))
        self.assertTrue(any("已经没有这些文件" in line and contracts.CPA_FILES["cooldown"] in line for line in issues))
        self.assertTrue(any("解析失败" in line and "gemini_executor" in line for line in issues))
        for line in issues:
            self.assertIn(line, note)
        # 每次调用重新计：下一次一切正常时不残留上一次的内容。
        self.serve(READABLE)
        self.fetch(T0 + 2 * DAY)
        self.assertEqual(contracts.last_source_issues(), [])
        # 没有旧快照、只能用读不出来的新内容时，同样算一条。
        self.cache.unlink()
        self.serve(READABLE, codex_request=CODEX_RENAMED)
        self.fetch(T0 + 3 * DAY)
        self.assertEqual(len(contracts.last_source_issues()), 1)
        self.assertIn("内置的基线值", contracts.last_source_issues()[0])

    def test_parse_contracts_lists_what_it_could_not_read_per_file(self):
        parsed = contracts.parse_contracts({"codex_request": CODEX_RENAMED, "rse": RSE_RENAMED,
                                            "cloaking": READABLE["cloaking"],
                                            "device_profile": READABLE["device_profile"].replace(
                                                "defaultClaudeFingerprintPackageVersion", "renamedPackageVersion")})
        unreadable = parsed["unreadable_source_facts"]
        self.assertEqual(set(unreadable), {"codex_request", "rse", "device_profile"})
        self.assertEqual(len(unreadable["codex_request"]), 2)
        self.assertTrue(any("x-stainless-package-version" in label for label in unreadable["device_profile"]))
        self.assertEqual(len(unreadable["device_profile"]), 1)
        # 没给的文件不算“读不出来”；什么都没给时结果里不出现这个键。
        self.assertNotIn("unreadable_source_facts", contracts.parse_contracts({}))

    def test_an_incompatible_schema_still_takes_the_dedicated_fallback(self):
        self.write_cache(READABLE)
        original = self.cache.read_bytes()
        self.serve(READABLE, config_types="package config\ntype ProviderV99 struct {}\n")
        files, note = self.fetch(T0 + DAY)
        self.assertEqual(files["config_types"], READABLE["config_types"])
        self.assertIn("legacy", note)
        self.assertEqual(self.cache.read_bytes(), original)


class PartialRefreshCacheTests(Base):
    """一个文件出问题只影响它自己：其余文件本次取到的内容要落盘，离线时才用得上。"""

    def day_one(self):
        self.serve(READABLE, codex_request=codex_request("1.0.0"))
        self.fetch(T0)
        return self.stored()

    def assert_later_days_are_saved(self, broken):
        first = self.day_one()
        self.assertEqual(first["verification_status"], "verified-online")
        for day, version in ((1, "2.0.0"), (2, "3.0.0")):
            self.serve(READABLE, codex_request=codex_request(version), openai_compat=broken)
            files, note = self.fetch(T0 + day * DAY)
            self.assertEqual(contracts.parse_contracts(files)["codex_user_agent"],
                             "codex-tui/%s (synthetic)" % version)
            stored = self.stored()
            self.assertEqual(stored["files"]["codex_request"], codex_request(version))
            # 出问题的那个文件保留原来的内容和原来的时间。
            self.assertEqual(stored["files"]["openai_compat"], READABLE["openai_compat"])
            self.assertEqual(stored["file_times"]["openai_compat"], T0)
            self.assertEqual(stored["file_times"]["codex_request"], T0 + day * DAY)
            self.assertIn("在线复核 %d 个文件" % (len(SPECS) - 1), note)
            self.assertIn("openai_compat", note)
        return stored

    def test_a_removed_file_does_not_freeze_the_cache_of_the_others(self):
        stored = self.assert_later_days_are_saved(404)
        # 整份快照的时间按最旧的文件算，状态如实写成“部分复核”：只看这两个字段的旧版程序
        # 不会把旧内容说成刚核对过。
        self.assertEqual(stored["fetched_at"], T0)
        self.assertEqual(stored["online_verified_at"], T0)
        self.assertEqual(stored["verification_status"], "partially-verified-online")
        with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            files, note = self.fetch(T0 + 3 * DAY, offline=True)
        self.assertEqual(contracts.parse_contracts(files)["codex_user_agent"], "codex-tui/3.0.0 (synthetic)")
        # 离线说明里点名哪个文件是更早的快照。
        self.assertIn("本次未在线复核", note)
        self.assertIn("更早的快照", note)
        self.assertIn("openai_compat", note)
        self.assertNotIn("codex_request（", note)

    def test_an_unreadable_body_does_not_freeze_the_cache_of_the_others(self):
        self.assert_later_days_are_saved("<html><body>synthetic error page</body></html>")
        self.assertNotIn("<html>", self.cache.read_text(encoding="utf-8"))

    def test_a_network_outage_afterwards_falls_back_to_the_newest_saved_content(self):
        self.assert_later_days_are_saved(404)
        before = self.cache.read_bytes()
        with mock.patch.object(contracts, "_get", return_value=None):
            files, note = self.fetch(T0 + 4 * DAY)
        self.assertEqual(contracts.parse_contracts(files)["codex_user_agent"], "codex-tui/3.0.0 (synthetic)")
        self.assertIn("本次未在线复核", note)
        # 什么都没取到的一次运行不改写缓存。
        self.assertEqual(self.cache.read_bytes(), before)

    def test_a_first_run_with_one_missing_file_still_builds_a_cache(self):
        self.serve(READABLE, cooldown=404)
        files, note = self.fetch(T0)
        self.assertNotIn("cooldown", files)
        self.assertIn(contracts.CPA_FILES["cooldown"], note)
        self.assertTrue(self.cache.is_file(), "取到的 %d 个文件应当落盘" % (len(SPECS) - 1))
        stored = self.stored()
        self.assertEqual(set(stored["files"]), set(SPECS) - {"cooldown"})
        self.assertEqual(stored["verification_status"], "partially-verified-online")
        with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            offline_files, offline_note = self.fetch(T0 + 60, offline=True)
        self.assertEqual(set(offline_files), set(SPECS) - {"cooldown"})
        self.assertIn("缺 1 个源文件", offline_note)

    def test_a_corrupt_cache_is_rebuilt_from_what_was_fetched(self):
        self.cache.write_text("{not json", encoding="utf-8")
        self.serve(READABLE, cooldown=404)
        self.fetch(T0)
        self.assertEqual(set(self.stored()["files"]), set(SPECS) - {"cooldown"})

    def test_a_complete_refresh_keeps_the_whole_snapshot_fields(self):
        self.serve(READABLE)
        self.fetch(T0)
        stored = self.stored()
        self.assertEqual((stored["fetched_at"], stored["online_verified_at"]), (T0, T0))
        self.assertEqual(stored["verification_status"], "verified-online")
        self.assertEqual(stored["ref"], "main")
        self.assertEqual(set(stored["file_times"].values()), {T0})

    def test_a_cache_without_per_file_times_still_reads_as_before(self):
        self.write_cache(READABLE)
        with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            files, note = self.fetch(T0 + 60, offline=True)
        self.assertEqual(files, READABLE)
        self.assertTrue(note.startswith("缓存（"), note)
        self.assertIn("抓取自 " + contracts.CPA_REPO, note)
        self.assertIn("本次未在线复核", note)
        self.assertNotIn("更早的快照", note)
        # 旧格式没有按文件的时间：之后的部分刷新把整份快照的时间当作每个旧文件的时间。
        self.serve(READABLE, openai_compat=404)
        self.fetch(T0 + DAY)
        stored = self.stored()
        self.assertEqual(stored["file_times"]["openai_compat"], T0)
        self.assertEqual(stored["file_times"]["codex_request"], T0 + DAY)

    def test_invalid_per_file_times_fall_back_to_the_snapshot_time(self):
        bad = {"openai_compat": 1795547493062, "codex_request": "yesterday", "rse": -5,
               "cloaking": 1e300, "cooldown": None, "fingerprint": [1], "proxyutil": T0 + 10 * DAY}
        self.write_cache(READABLE, file_times=bad)
        with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            files, note = self.fetch(T0 + 60, offline=True)
        self.assertEqual(files, READABLE)
        self.assertNotIn("更早的快照", note)
        with mock.patch.object(contracts, "_get", return_value=None):
            files, note = self.fetch(T0 + 120)
        self.assertEqual(files, READABLE)
        self.assertIn("本次未在线复核", note)


class VendorSourceReportTests(Base):
    """厂商源：文件被上游移除、写法变了、本次没连上，三种情况分开说，并点名文件。"""
    MODELS = json.dumps({"models": [{"slug": "gpt-9.1-synthetic", "visibility": "list"}]})
    SPEC = contracts.VENDOR_SOURCES["codex_models"]

    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(contracts, "VENDOR_SOURCES", {"codex_models": self.SPEC})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.vendor_cache = self.folder / "vendor-cache.json"
        self.url = contracts.RAW_HOSTS[0].format(repo=self.SPEC["repo"], ref="main", path=self.SPEC["path"])
        self.mirror = contracts.RAW_HOSTS[1].format(repo=self.SPEC["repo"], ref="main", path=self.SPEC["path"])
        self.api = ("https://api.github.com/repos/" + self.SPEC["repo"] + "/contents/" + self.SPEC["path"]
                    + "?ref=main")

    def run_twice(self, second):
        self.routes[self.url] = self.MODELS
        contracts.fetch_vendor_sources(str(self.vendor_cache))
        del self.seen[:]
        if isinstance(second, dict):
            self.routes.update(second)
        else:
            self.routes[self.url] = second
        return contracts.fetch_vendor_sources(str(self.vendor_cache))

    def test_a_removed_file_with_a_snapshot_is_named_as_removed(self):
        files, notes = self.run_twice(404)
        note = notes["codex_models"]
        self.assertEqual(files["codex_models"], self.MODELS)
        self.assertIn("已经没有", note)
        self.assertIn(self.SPEC["path"], note)
        self.assertIn("被移除或改名", note)
        self.assertNotIn("不可达", note)
        self.assertIn("本次未在线复核", note)
        self.assertEqual(self.api_requests(), [])

    def test_a_removed_file_without_a_snapshot_is_named_as_removed(self):
        files, notes = contracts.fetch_vendor_sources(str(self.vendor_cache))
        note = notes["codex_models"]
        self.assertEqual(files, {})
        self.assertIn("已经没有", note)
        self.assertIn(self.SPEC["path"], note)
        self.assertNotIn("不可达", note)
        self.assertIn("本次未在线复核", note)

    def test_a_connection_failure_is_not_reported_as_removed(self):
        failure = urllib.error.URLError("no route")
        _files, notes = self.run_twice({self.url: failure, self.mirror: failure, self.api: failure})
        note = notes["codex_models"]
        self.assertNotIn("已经没有", note)
        self.assertIn("没能取到", note)
        self.assertIn(self.SPEC["path"], note)
        self.assertIn("本次未在线复核", note)

    def test_content_that_is_fetched_but_not_understood_is_reported_as_such(self):
        files, notes = self.run_twice(json.dumps({"catalog": {"renamed": True}}))
        note = notes["codex_models"]
        self.assertEqual(files["codex_models"], self.MODELS)
        self.assertIn("读不懂", note)
        self.assertIn(self.SPEC["path"], note)
        self.assertNotIn("已经没有", note)
        self.assertNotIn("没能取到", note)

    def test_an_out_of_range_snapshot_time_does_not_break_the_report(self):
        for stamp in (1795547493062, 1e300, -3, "soon", None):
            with self.subTest(stamp=stamp):
                self.vendor_cache.write_text(json.dumps({
                    "fetched_at": stamp, "files": {"codex_models": self.MODELS},
                    "sources": {"codex_models": {"fetched_at": stamp, "source": "synthetic"}}}), encoding="utf-8")
                with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
                    files, notes = contracts.fetch_vendor_sources(str(self.vendor_cache), offline=True)
                self.assertEqual(files["codex_models"], self.MODELS)
                self.assertIn("未知", notes["codex_models"])
                self.routes[self.url] = 404
                files, notes = contracts.fetch_vendor_sources(str(self.vendor_cache))
                self.assertEqual(files["codex_models"], self.MODELS)
                self.assertIn("已经没有", notes["codex_models"])


class MissingFileQuotaTests(Base):
    RAW = "https://raw.githubusercontent.com/example/project/main/gone.go"
    MIRROR = "https://cdn.jsdelivr.net/gh/example/project@main/gone.go"

    def test_a_file_the_origin_reports_missing_is_not_asked_again_through_the_api(self):
        # 源站已经明确回答没有这个文件；镜像连不上时再去问 API 只会白白消耗匿名配额。
        for outcome in (urllib.error.URLError("mirror timed out"), 403):
            with self.subTest(outcome=outcome):
                del self.seen[:]
                contracts.begin_source_refresh()
                contracts._SOURCE_API_CACHE.clear()
                self.routes[self.MIRROR] = outcome
                self.assertIsNone(contracts._get(self.RAW))
                self.assertIsNone(contracts._get(self.MIRROR))
                self.assertEqual(self.api_requests(), [])
                self.assertTrue(contracts.source_not_found(self.RAW))

    def test_the_api_is_still_used_when_the_origin_did_not_say_missing(self):
        self.routes[self.RAW] = urllib.error.URLError("no route")
        self.routes[self.MIRROR] = urllib.error.URLError("no route")
        self.assertIsNone(contracts._get(self.RAW))
        self.assertIsNone(contracts._get(self.MIRROR))
        self.assertTrue(self.api_requests())

    def test_a_missing_answer_from_the_api_counts_as_removed_not_unreachable(self):
        # 源站连不上、改问 API，API 明确回答没有：同样是被移除或改名。
        api = "https://api.github.com/repos/example/project/contents/"
        self.routes[self.RAW] = urllib.error.URLError("no route")
        self.assertIsNone(contracts._get(self.RAW))
        self.assertTrue(contracts.source_not_found(self.RAW))
        # 同一轮里别的文件由 API 取到时不受影响；之后取到了就不再算缺失。
        kept = self.RAW.replace("gone.go", "kept.go")
        self.routes[api + "kept.go?ref=main"] = json.dumps({
            "encoding": "base64", "content": "cGFja2FnZSBrZXB0", "sha": "a" * 40})
        self.assertEqual(contracts._get(kept), "package kept")
        self.assertFalse(contracts.source_not_found(kept))

    def test_an_api_failure_that_is_not_a_missing_answer_stays_unreachable(self):
        self.routes[self.RAW] = urllib.error.URLError("no route")
        self.routes["https://api.github.com/repos/example/project/contents/gone.go?ref=main"] = 503
        self.assertIsNone(contracts._get(self.RAW))
        self.assertFalse(contracts.source_not_found(self.RAW))


class DescribeRefreshRobustnessTests(Base):
    """describe_refresh 只是把结果写成话：缓存里一条坏的时间或形状不对的清单不该让运行中断。"""
    REGISTRY = {"codex": {"repo": "openai/codex", "ref": "main",
                          "files": {"codex_models": "codex-rs/models-manager/models.json"}}}
    URL = "https://raw.githubusercontent.com/openai/codex/main/codex-rs/models-manager/models.json"
    MODELS = json.dumps({"models": [{"slug": "gpt-9.1-synthetic", "visibility": "list"}]})

    def refresh_with_stored_time(self, stamp, second):
        cache = self.folder / "client-contracts-cache.json"
        self.routes[self.URL] = self.MODELS
        clients.refresh_client_contracts(cache, source_overrides=self.REGISTRY)
        blob = json.loads(cache.read_text(encoding="utf-8"))
        blob["projects"]["codex"]["files"]["codex_models"]["fetched_at"] = stamp
        cache.write_text(json.dumps(blob), encoding="utf-8")
        self.routes[self.URL] = second
        return clients.refresh_client_contracts(cache, source_overrides=self.REGISTRY)

    def test_out_of_range_snapshot_times_are_reported_as_unknown_dates(self):
        # “没连上”要连 API 也一起不通；API 明确回答没有时算作被移除。
        self.routes["https://api.github.com/repos/openai/codex/contents/codex-rs/models-manager/models.json"
                    "?ref=main"] = urllib.error.URLError("no route")
        for stamp in (1795547493062, 1e18, 1e300):
            for label, second, keyword in (("removed", 404, "沿用此前取到的快照"),
                                           ("unreadable", "<html>synthetic</html>", "改了写法"),
                                           ("unreachable", urllib.error.URLError("no route"), "没能取到")):
                with self.subTest(stamp=stamp, case=label):
                    contracts._SOURCE_API_CACHE.clear()
                    result = self.refresh_with_stored_time(stamp, second)
                    self.assertEqual(result["projects"]["codex"]["files"]["codex_models"]["status"], "stale-cache")
                    notes, warnings = clients.describe_refresh(result)
                    line = next(text for text in warnings if keyword in text)
                    self.assertIn("日期未知", line)
                    self.assertIn("models.json", line)

    def test_a_valid_snapshot_time_is_still_shown_as_a_date(self):
        result = self.refresh_with_stored_time(T0, 404)
        _notes, warnings = clients.describe_refresh(result)
        self.assertEqual(len(warnings), 1)
        self.assertRegex(warnings[0], r"快照取自 \d{4}-\d{2}-\d{2}")

    def test_manifests_of_the_wrong_shape_do_not_raise(self):
        for manifest in ({"removed_upstream": 5}, {"removed_upstream": "abc"}, {"removed_upstream": {"a": 1}},
                         {"projects": {"p": {"repo": "o/r", "files": ["x"]}}},
                         {"projects": {"p": {"repo": "o/r", "files": "abc"}}},
                         {"projects": {"p": 5}}, {"projects": ["p"]}, {"projects": {"p": {"files": 7}}},
                         {"errors": 3}, {}):
            with self.subTest(manifest=manifest):
                notes, warnings = clients.describe_refresh(manifest)
                self.assertIsInstance(notes, list)
                self.assertIsInstance(warnings, list)


class RemovedReferenceFileTests(Base):
    """参考契约里被上游移除的文件：是否“还在用旧快照”、是否影响产物，要按实际情况说。"""

    def registry(self, alias):
        for key, spec in clients.SOURCE_REGISTRY.items():
            if alias in spec["files"]:
                url = ("https://raw.githubusercontent.com/" + spec["repo"] + "/" + spec["ref"] + "/"
                       + spec["files"][alias])
                return {key: {"repo": spec["repo"], "ref": spec["ref"], "files": {alias: spec["files"][alias]}}}, url
        raise KeyError(alias)

    def test_a_removed_version_file_whose_snapshot_still_supplies_the_version_counts_as_in_use(self):
        registry, url = self.registry("codex_version")
        cache = self.folder / "client-contracts-cache.json"
        self.routes[url] = '[workspace.package]\nversion = "0.200.0"\n'
        clients.refresh_client_contracts(cache, source_overrides=registry)
        self.routes[url] = 404
        result = clients.refresh_client_contracts(cache, source_overrides=registry)
        # 版本号仍然取自旧快照，所以不能说“本次没有用到它”。
        self.assertEqual(result["projects"]["codex"]["version"], "0.200.0")
        self.assertEqual([item["snapshot_in_use"] for item in result["removed_upstream"]], [True])
        notes, warnings = clients.describe_refresh(result)
        self.assertEqual(notes, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("沿用此前取到的快照", warnings[0])
        self.assertIn("Cargo.toml", warnings[0])

    def test_a_removed_model_catalog_without_a_snapshot_is_a_warning(self):
        # 这个文件用来给模型清单补型号：没有它产物会少型号，不能只写进普通日志。
        registry, _url = self.registry("codex_models")
        result = clients.refresh_client_contracts(self.folder / "client-contracts-cache.json",
                                                  source_overrides=registry)
        self.assertEqual([item["snapshot_in_use"] for item in result["removed_upstream"]], [False])
        notes, warnings = clients.describe_refresh(result)
        self.assertEqual(notes, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("models.json", warnings[0])
        self.assertIn("型号", warnings[0])

    def test_a_removed_file_that_feeds_nothing_stays_an_ordinary_note(self):
        registry, _url = self.registry("claude_helper")
        result = clients.refresh_client_contracts(self.folder / "client-contracts-cache.json",
                                                  source_overrides=registry)
        notes, warnings = clients.describe_refresh(result)
        self.assertEqual(warnings, [])
        self.assertEqual(len(notes), 1)
        self.assertIn("本次没有用到", notes[0])

    def test_an_unreachable_file_without_a_snapshot_is_recorded_once(self):
        registry, url = self.registry("codex_models")
        failure = urllib.error.URLError("no route")
        self.routes[url] = failure
        self.routes["https://api.github.com/repos/openai/codex/contents/codex-rs/models-manager/models.json"
                    "?ref=main"] = failure
        result = clients.refresh_client_contracts(self.folder / "client-contracts-cache.json",
                                                  source_overrides=registry)
        self.assertEqual(len(result["errors"]), 1, result["errors"])
        record = result["projects"]["codex"]["files"]["codex_models"]
        self.assertEqual((record["status"], record["download_status"]), ("unavailable", "unavailable"))
        self.assertFalse(record["facts_usable"])
        _notes, warnings = clients.describe_refresh(result)
        self.assertEqual(len(warnings), 1)
        self.assertIn("没有快照", warnings[0])

    def test_a_failure_note_from_an_earlier_run_is_not_carried_into_an_offline_run(self):
        registry, url = self.registry("codex_models")
        cache = self.folder / "client-contracts-cache.json"
        self.routes[url] = json.dumps({"models": [{"slug": "gpt-9.1-synthetic", "visibility": "list"}]})
        clients.refresh_client_contracts(cache, source_overrides=registry)
        self.routes[url] = "<html>synthetic error page</html>"
        failed = clients.refresh_client_contracts(cache, source_overrides=registry)
        self.assertIn("error", failed["projects"]["codex"]["files"]["codex_models"])
        with mock.patch.object(contracts, "_get", side_effect=AssertionError("network forbidden")):
            offline = clients.refresh_client_contracts(cache, offline=True, source_overrides=registry)
        record = offline["projects"]["codex"]["files"]["codex_models"]
        self.assertEqual(record["status"], "cache")
        self.assertNotIn("error", record)
        self.assertIn("gpt-9.1-synthetic", offline["facts"]["codex"]["models"])


if __name__ == "__main__":
    unittest.main()
