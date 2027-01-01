"""上游仓库移除、改名或改写一个参考文件时：不拖累其它文件的线上取数，并说清楚是哪一个。

回归（2026-11-24 实测）：上游删掉一个参考文件后，raw.githubusercontent.com 对它返回 404，
本工具把整台主机记成不可用，这一轮里排在后面的十几个文件全部改走 GitHub API。匿名访问
每小时只有 60 次配额，连着运行几次就被限流，模型目录和参数契约随后只能回落到旧缓存。

全部为合成数据；不发任何网络请求（用假的 opener 代替）。
"""
import base64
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

RAW = "https://raw.githubusercontent.com/example/project/main/"
API = "https://api.github.com/repos/example/project/contents/"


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
    """按地址给出结果：整数 = HTTP 错误码，异常 = 连接失败，其它 = 响应正文。"""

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
        patcher = mock.patch.object(contracts, "_latest_release_tag", return_value="main")
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def api_body(text):
        return json.dumps({"encoding": "base64", "content": base64.b64encode(text.encode()).decode(), "sha": "a" * 40})


class MissingFileTests(Base):
    def test_a_missing_file_does_not_mark_the_host_unavailable_or_ask_the_api(self):
        self.routes[RAW + "kept.go"] = "package kept"
        self.assertIsNone(contracts._get(RAW + "gone.go"))
        self.assertTrue(contracts.source_not_found(RAW + "gone.go"))
        self.assertEqual(self.seen, [RAW + "gone.go"], "不该为了一个不存在的文件再去问 API")
        self.assertNotIn("raw.githubusercontent.com", contracts._UNAVAILABLE_SOURCE_HOSTS)
        # 同一轮里排在它后面的文件照常从原主机取，不改走有配额限制的 API。
        self.assertEqual(contracts._get(RAW + "kept.go"), "package kept")
        self.assertEqual(self.seen, [RAW + "gone.go", RAW + "kept.go"])
        self.assertFalse(contracts.source_not_found(RAW + "kept.go"))
        self.assertEqual(contracts._LAST_FETCH_PROVENANCE[RAW + "kept.go"]["transport"], "raw.githubusercontent.com")

    def test_gone_status_is_treated_like_not_found(self):
        self.routes[RAW + "gone.go"] = 410
        self.assertIsNone(contracts._get(RAW + "gone.go"))
        self.assertTrue(contracts.source_not_found(RAW + "gone.go"))
        self.assertEqual(self.seen, [RAW + "gone.go"])

    def test_a_connection_failure_still_falls_back_to_the_api(self):
        self.routes[RAW + "file.go"] = urllib.error.URLError("timed out")
        self.routes[API + "file.go?ref=main"] = self.api_body("package viaapi")
        self.assertEqual(contracts._get(RAW + "file.go"), "package viaapi")
        self.assertFalse(contracts.source_not_found(RAW + "file.go"))
        self.assertIn("raw.githubusercontent.com", contracts._UNAVAILABLE_SOURCE_HOSTS)
        self.assertEqual(self.seen, [RAW + "file.go", API + "file.go?ref=main"])

    def test_server_errors_and_rate_limits_are_not_mistaken_for_a_missing_file(self):
        for status in (403, 429, 500, 502, 503):
            with self.subTest(status=status):
                del self.seen[:]
                contracts._UNAVAILABLE_SOURCE_HOSTS.clear()
                contracts._SOURCE_HTTP_FAILURES.clear()
                contracts._SOURCE_API_CACHE.clear()
                self.routes[RAW + "file.go"] = status
                self.routes[API + "file.go?ref=main"] = self.api_body("package viaapi")
                self.assertEqual(contracts._get(RAW + "file.go"), "package viaapi")
                self.assertFalse(contracts.source_not_found(RAW + "file.go"))
                self.assertIn("raw.githubusercontent.com", contracts._UNAVAILABLE_SOURCE_HOSTS)

    def test_a_later_success_clears_the_earlier_miss(self):
        self.assertIsNone(contracts._get(RAW + "file.go"))
        self.assertTrue(contracts.source_not_found(RAW + "file.go"))
        self.routes[RAW + "file.go"] = "package back"
        self.assertEqual(contracts._get(RAW + "file.go"), "package back")
        self.assertFalse(contracts.source_not_found(RAW + "file.go"))

    def test_a_new_refresh_forgets_earlier_misses(self):
        self.assertIsNone(contracts._get(RAW + "gone.go"))
        contracts.begin_source_refresh()
        self.assertFalse(contracts.source_not_found(RAW + "gone.go"))


class ParameterSourceReportTests(Base):
    """CPA 参数源：被上游移除的文件单独点名，其余文件照常在线取到。"""
    SCHEMA = "\n".join("type " + name + " struct {\n APIKey string `yaml:\"api-key\"`\n}"
                       for name in ("ClaudeKey", "CodexKey", "GeminiKey", "OpenAICompatibility"))

    def serve_everything_except(self, missing_alias):
        specs = {alias: (contracts.CPA_REPO, path) for alias, path in contracts.CPA_FILES.items()}
        specs.update({alias: (contracts.CPAMP_REPO, path) for alias, path in contracts.CPAMP_FILES.items()})
        for alias, (repo, path) in specs.items():
            if alias == missing_alias:
                continue
            body = (self.SCHEMA if alias == "config_types"
                    else "export const publicSource = true;" if path.endswith(".ts")
                    else "package fixture\nconst publicSource = true\n")
            self.routes[contracts.RAW_HOSTS[0].format(repo=repo, ref="main", path=path)] = body
        return specs

    def test_removed_parameter_source_is_named_and_the_rest_stay_online(self):
        specs = self.serve_everything_except("cooldown")
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder, "contracts-cache.json")
            cache.write_text(json.dumps({"fetched_at": 1793000000.0, "source": contracts.CPA_REPO + "@main", "ref": "main",
                                         "files": {"cooldown": "package cached\n"}}), encoding="utf-8")
            with mock.patch.object(contracts, "_parameter_source_error", return_value=None), \
                    mock.patch.object(contracts.time, "time", return_value=1793000100.0):
                files, note = contracts.fetch_sources(str(cache))
        self.assertEqual(files["cooldown"], "package cached\n")
        self.assertEqual(set(files), set(specs))
        self.assertIn("上游仓库里已经没有这些文件", note)
        self.assertIn(contracts.CPA_FILES["cooldown"], note)
        self.assertIn("在线复核 %d 个文件" % (len(specs) - 1), note)
        self.assertFalse([url for url in self.seen if "api.github.com" in url], "不该动用 API 配额")
        self.assertNotIn("raw.githubusercontent.com", contracts._UNAVAILABLE_SOURCE_HOSTS)

    def test_latest_release_ref_is_resolved_once_per_refresh(self):
        self.serve_everything_except("cooldown")
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(contracts, "_latest_release_tag", return_value="main") as latest, \
                mock.patch.object(contracts, "_parameter_source_error", return_value=None):
            contracts.fetch_sources(str(Path(folder, "contracts-cache.json")))
        self.assertEqual(latest.call_count, 1)

    def test_unreachable_source_is_not_reported_as_removed(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder, "contracts-cache.json")
            cache.write_text(json.dumps({"fetched_at": 1793000000.0, "source": contracts.CPA_REPO + "@main", "ref": "main",
                                         "files": {"config_types": self.SCHEMA}}), encoding="utf-8")
            with mock.patch.object(contracts, "_get", return_value=None), \
                    mock.patch.object(contracts.time, "time", return_value=1793000100.0):
                _files, note = contracts.fetch_sources(str(cache))
        self.assertNotIn("已经没有这些文件", note)


class ReferenceRefreshTests(Base):
    def registry(self, *aliases):
        result = {}
        for key, spec in clients.SOURCE_REGISTRY.items():
            files = {alias: path for alias, path in spec["files"].items() if alias in aliases}
            if files:
                result[key] = {"repo": spec["repo"], "ref": spec["ref"], "files": files}
        return result

    def url(self, alias):
        for spec in clients.SOURCE_REGISTRY.values():
            if alias in spec["files"]:
                return "https://raw.githubusercontent.com/" + spec["repo"] + "/" + spec["ref"] + "/" + spec["files"][alias]
        raise KeyError(alias)

    def test_a_removed_reference_file_leaves_later_files_online_without_the_api(self):
        self.routes[self.url("claude_changelog")] = "# Changelog\n\n## 2.5.0\n- fix\n"
        self.routes[self.url("codex_version")] = '[workspace.package]\nversion = "0.200.0"\n'
        registry = self.registry("claude_helper", "claude_changelog", "codex_version")
        with tempfile.TemporaryDirectory() as folder:
            result = clients.refresh_client_contracts(Path(folder, "cache.json"), source_overrides=registry)
        files = {alias: record for project in result["projects"].values() for alias, record in project["files"].items()}
        self.assertEqual(files["claude_helper"]["status"], "removed-upstream")
        self.assertEqual(files["claude_helper"]["download_status"], "not-found")
        self.assertEqual(files["claude_changelog"]["status"], "online")
        self.assertEqual(files["codex_version"]["status"], "online")
        self.assertFalse([url for url in self.seen if "api.github.com" in url], self.seen)
        self.assertEqual(result["errors"], [])
        self.assertEqual([(item["alias"], item["snapshot_in_use"]) for item in result["removed_upstream"]],
                         [("claude_helper", False)])
        notes, warnings = clients.describe_refresh(result)
        self.assertEqual(warnings, [])
        self.assertEqual(len(notes), 1)
        self.assertIn(clients.SOURCE_REGISTRY["claude"]["files"]["claude_helper"], notes[0])
        self.assertIn("本次没有用到", notes[0])

    def test_a_removed_file_with_a_snapshot_keeps_the_snapshot_and_warns(self):
        registry = self.registry("codex_models")
        self.routes[self.url("codex_models")] = json.dumps({"models": [{"slug": "gpt-9.1", "visibility": "list"}]})
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder, "cache.json")
            first = clients.refresh_client_contracts(cache, source_overrides=registry)
            self.assertEqual(first["projects"]["codex"]["files"]["codex_models"]["status"], "online")
            self.routes[self.url("codex_models")] = 404
            second = clients.refresh_client_contracts(cache, source_overrides=registry)
        record = second["projects"]["codex"]["files"]["codex_models"]
        self.assertEqual((record["status"], record["download_status"]), ("stale-cache", "not-found"))
        self.assertIn("gpt-9.1", second["facts"]["codex"]["models"])
        self.assertEqual(second["errors"], [])
        notes, warnings = clients.describe_refresh(second)
        self.assertEqual(notes, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("沿用此前取到的快照", warnings[0])
        self.assertIn("models.json", warnings[0])

    def test_unreachable_and_unreadable_files_are_reported_separately(self):
        registry = self.registry("codex_models", "codex_provider")
        self.routes[self.url("codex_models")] = urllib.error.URLError("no route")
        # “没连上”要连备用的 API 也不通；API 明确回答没有这个文件时算作被上游移除，不算没连上。
        self.routes["https://api.github.com/repos/openai/codex/contents/"
                    + clients.SOURCE_REGISTRY["codex"]["files"]["codex_models"] + "?ref=main"] = \
            urllib.error.URLError("no route")
        self.routes[self.url("codex_provider")] = "pub struct Renamed {}"
        with tempfile.TemporaryDirectory() as folder:
            result = clients.refresh_client_contracts(Path(folder, "cache.json"), source_overrides=registry)
        self.assertEqual(result["removed_upstream"], [])
        self.assertTrue(any("parse failed" in error for error in result["errors"]), result["errors"])
        self.assertTrue(any("unavailable" in error for error in result["errors"]), result["errors"])
        notes, warnings = clients.describe_refresh(result)
        self.assertEqual(notes, [])
        self.assertEqual(len(warnings), 2)
        unreadable = next(line for line in warnings if "改了写法" in line)
        unreachable = next(line for line in warnings if "没能取到" in line)
        self.assertIn("model-provider-info", unreadable)
        self.assertIn("models.json", unreachable)
        self.assertIn("没有快照", unreachable)

    def test_a_clean_refresh_reports_nothing(self):
        registry = self.registry("codex_version")
        self.routes[self.url("codex_version")] = '[workspace.package]\nversion = "0.200.0"\n'
        with tempfile.TemporaryDirectory() as folder:
            result = clients.refresh_client_contracts(Path(folder, "cache.json"), source_overrides=registry)
        self.assertEqual(clients.describe_refresh(result), ([], []))

    def test_other_errors_keep_the_general_warning(self):
        notes, warnings = clients.describe_refresh({"projects": {}, "errors": ["public reference cache could not be saved"]})
        self.assertEqual(notes, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("未能在线核验", warnings[0])


class RestructuredSourceTests(unittest.TestCase):
    """cc-switch 的 Claude 供应商文件改了结构：不再写端点路径，改为声明接口格式。两种写法都要读懂。"""
    NEW_SHAPE = '''
pub fn get_claude_api_format(provider: &Provider) -> &'static str {
    if let Some(meta) = provider.meta.as_ref() {
        if matches!(meta.provider_type.as_deref(), Some("codex_oauth" | "xai_oauth")) {
            return "openai_responses";
        }
        if let Some(api_format) = meta.api_format.as_deref() {
            return match api_format {
                "openai_chat" => "openai_chat",
                "gemini_native" => "gemini_native",
                _ => "anthropic",
            };
        }
    }
    if enabled {
        "openai_chat"
    } else {
        "anthropic"
    }
}

pub fn unrelated() -> &'static str {
    return "not_a_format";
}
'''

    def test_new_shape_is_understood_and_formats_come_from_the_source(self):
        facts = clients._extract_file("cc_switch_claude", self.NEW_SHAPE)
        self.assertEqual(facts["cc_switch"]["api_formats"], ["anthropic", "gemini_native", "openai_chat", "openai_responses"])
        self.assertEqual(facts["cc_switch"]["endpoint_paths"], [])
        self.assertIsNone(clients._extraction_error("cc_switch_claude", self.NEW_SHAPE, facts))

    def test_old_shape_is_still_understood(self):
        text = 'const ENDPOINT: &str = "/v1/messages";'
        facts = clients._extract_file("cc_switch_claude", text)
        self.assertEqual(facts["cc_switch"]["endpoint_paths"], ["/v1/messages"])
        self.assertNotIn("api_formats", facts["cc_switch"])
        self.assertIsNone(clients._extraction_error("cc_switch_claude", text, facts))

    def test_a_file_with_neither_shape_is_still_a_parse_failure(self):
        text = "pub fn something_else() -> u8 { 1 }"
        facts = clients._extract_file("cc_switch_claude", text)
        self.assertIsNotNone(clients._extraction_error("cc_switch_claude", text, facts))

    def test_the_other_cc_switch_file_keeps_its_stricter_rule(self):
        facts = clients._extract_file("cc_switch_codex", self.NEW_SHAPE)
        self.assertIsNotNone(clients._extraction_error("cc_switch_codex", self.NEW_SHAPE, facts))


if __name__ == "__main__":
    unittest.main()
