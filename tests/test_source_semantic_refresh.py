"""Source refresh regressions using synthetic public data and blocked sockets."""
import copy
import json
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import client_contracts as clients
import contracts
import cpa_account_injector as core


class Response:
    status = 200

    def __init__(self, data):
        self.payload = json.dumps(data).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.payload


class OfflineFixture(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory(prefix="cpa-semantic-refresh-"))
        self.enterContext(mock.patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")))
        self.enterContext(mock.patch.object(socket.socket, "connect_ex", side_effect=AssertionError("network forbidden")))
        self.enterContext(mock.patch.object(contracts, "_latest_release_tag", return_value="fixture-release"))
        self.enterContext(mock.patch.object(sys, "_MEIPASS", None, create=True))
        self.enterContext(mock.patch.object(core, "log"))
        self.enterContext(mock.patch.object(core, "warn"))


class CatalogSemanticRefreshTests(OfflineFixture):
    def test_required_xai_family_accepts_the_official_xai_group(self):
        catalog = {"xai": [{"id": "grok-5"}]}
        with mock.patch.object(core, "CATALOG_URLS", ("https://catalog.invalid/models.json",)), \
             mock.patch.object(core.urllib.request, "build_opener") as opener:
            opener.return_value.open.side_effect = lambda *args, **kwargs: Response(catalog)
            result = core.fetch_catalog(None, False, required_families={"xai"})
        self.assertEqual(core.catalog_kind_ids(result, "grok"), ["grok-5"])

    def test_openai_compatible_sites_do_not_require_an_unrelated_provider_group(self):
        catalog = {"claude": [{"id": "claude-opus-5"}]}
        with mock.patch.object(core, "CATALOG_URLS", ("https://catalog.invalid/models.json",)), \
             mock.patch.object(core.urllib.request, "build_opener") as opener:
            opener.return_value.open.side_effect = lambda *args, **kwargs: Response(catalog)
            result = core.fetch_catalog(None, False, required_families={"openai"})
        self.assertEqual(result["claude"], catalog["claude"])

    def test_formal_generation_retries_partial_sources_and_protects_cache(self):
        cache = Path(self.temp, "models.json")
        old = {"codex-pro": [{"id": "gpt-8"}], "claude": [{"id": "claude-opus-8"}]}
        cache.write_text(json.dumps(old), encoding="utf-8")
        partial = {"claude": [{"id": "claude-opus-9"}]}
        with mock.patch.object(core.urllib.request, "build_opener") as opener:
            opener.return_value.open.side_effect = lambda *a, **kw: Response(partial)
            with self.assertRaisesRegex(core.InjectorError, "正式"):
                core.fetch_catalog(str(cache), False, required_families={"codex"})
        self.assertEqual(json.loads(cache.read_text(encoding="utf-8")), old)
        with mock.patch.object(core.urllib.request, "build_opener") as opener:
            opener.return_value.open.side_effect = [
                Response(partial), Response({"codex-pro": [], "claude": partial["claude"]})]
            result = core.fetch_catalog(str(cache), False, required_families={"codex"})
        self.assertEqual(result["codex-pro"], [])
        self.assertEqual(opener.return_value.open.call_count, 2)

    def test_formal_generation_requires_live_catalog_even_with_valid_offline_cache(self):
        cache = Path(self.temp, "models.json")
        cache.write_text(json.dumps({"codex-pro": [{"id": "gpt-8"}]}), encoding="utf-8")
        with mock.patch.object(core.urllib.request, "build_opener") as opener:
            opener.return_value.open.side_effect = OSError("offline fixture")
            with self.assertRaisesRegex(core.InjectorError, "正式"):
                core.fetch_catalog(str(cache), False, required_families={"codex"})
        self.assertEqual(core.fetch_catalog(str(cache), True)["codex-pro"], [{"id": "gpt-8"}])

    def test_catalog_snapshot_messages_identify_the_source_date_or_missing_provenance(self):
        old = {"codex-pro": [{"id": "gpt-9"}], "claude": [{"id": "claude-opus-8"}],
               "__catalog_provenance__": {"codex-pro": {"fetched_at": "2001-01-01T02:03:04+00:00"}}}
        for offline in (False, True):
            with self.subTest(offline=offline):
                core.warn.reset_mock()
                core.log.reset_mock()
                result, _ = self.refresh({}, old, offline)
                self.assertEqual(result["codex-pro"], old["codex-pro"])
                messages = " ".join(call.args[0] for sink in (core.log, core.warn) for call in sink.call_args_list)
                self.assertIn("2001-01-01T02:03:04+00:00", messages)
                self.assertIn("日期未知", messages)

    def refresh(self, source, previous=None, offline=False):
        cache = Path(self.temp, "models.json")
        if previous is not None:
            cache.write_text(json.dumps(previous), encoding="utf-8")
        opener = mock.Mock()
        opener.open.side_effect = lambda *_args, **_kwargs: Response(source)
        with mock.patch.object(core.urllib.request, "build_opener", return_value=opener):
            result = core.fetch_catalog(str(cache), offline)
        return result, json.loads(cache.read_text(encoding="utf-8"))

    def test_bad_group_cannot_overwrite_good_cache_or_its_provenance(self):
        old_origin = {"source": "old-public-source", "fetched_at": "2001-01-01", "sha256": "old"}
        old = {"codex-pro": [{"id": "gpt-8.0"}], "claude": [{"id": "claude-opus-8"}],
               "__catalog_provenance__": {"codex-pro": old_origin}}
        result, persisted = self.refresh({"claude": [{"id": "claude-opus-9"}],
                                          "codex-pro": "unexpected format"}, old)
        self.assertEqual(result["codex-pro"], old["codex-pro"])
        self.assertEqual(result["claude"], [{"id": "claude-opus-9"}])
        self.assertEqual(result["__catalog_provenance__"]["codex-pro"], old_origin)
        self.assertEqual(persisted, result)

    def test_every_entry_requires_nonblank_id_and_whole_bad_group_is_rejected(self):
        for bad in ([{"id": "gpt-9.0"}, {"id": ""}], [{"id": "   "}], ["gpt-9.0"],
                    [{"id": None}], {"models": [{"id": "gpt-9.0"}]}):
            with self.subTest(bad=bad):
                old = {"codex-pro": [{"id": "gpt-8.0"}]}
                result, _ = self.refresh({"claude": [{"id": "claude-opus-9"}], "codex-pro": bad}, old)
                self.assertEqual(result["codex-pro"], old["codex-pro"])
                self.assertNotIn("codex-pro", result["__catalog_provenance__"])

    def test_explicit_empty_known_group_replaces_old_models_even_when_only_group(self):
        result, persisted = self.refresh({"codex-pro": []}, {"codex-pro": [{"id": "gpt-8.0"}]})
        self.assertEqual(result["codex-pro"], [])
        self.assertEqual(persisted["codex-pro"], [])
        self.assertIn("codex-pro", result["__catalog_provenance__"])
        offline, _ = self.refresh(None, offline=True)
        self.assertEqual(offline["codex-pro"], [])

    def test_new_nonempty_group_remains_dynamic_and_can_be_explicitly_cleared(self):
        result, _ = self.refresh({"future-provider": [{"id": "future-9"}]})
        self.assertEqual(result["future-provider"], [{"id": "future-9"}])
        emptied, _ = self.refresh({"future-provider": []}, result)
        self.assertEqual(emptied["future-provider"], [])

    def test_missing_group_preserves_previous_models_and_metadata_does_not_become_group(self):
        old = {"codex-pro": [{"id": "gpt-8.0"}], "__source_note__": {"format": 1},
               "__catalog_provenance__": {"codex-pro": {"source": "old", "fetched_at": "old"}}}
        result, _ = self.refresh({"claude": [{"id": "claude-opus-9"}], "metadata": [],
                                  "__catalog_provenance__": {"claude": {"source": "untrusted"}}}, old)
        self.assertEqual(result["codex-pro"], old["codex-pro"])
        self.assertEqual(result["__source_note__"], old["__source_note__"])
        self.assertNotIn("metadata", result["__catalog_provenance__"])
        self.assertNotEqual(result["__catalog_provenance__"]["claude"]["source"], "untrusted")

    def test_corrupt_snapshot_group_is_filtered_while_valid_groups_remain_available(self):
        old = {"claude": [{"id": "claude-opus-8"}], "codex-pro": "bad old format",
               "__catalog_provenance__": {"claude": {"fetched_at": "old"}, "codex-pro": {"fetched_at": "bad"}}}
        result, _ = self.refresh(None, old, offline=True)
        self.assertNotIn("codex-pro", result)
        self.assertNotIn("codex-pro", result["__catalog_provenance__"])
        self.assertEqual(result["claude"], old["claude"])

    def test_duplicate_valid_ids_keep_existing_selection_deduplication(self):
        result, _ = self.refresh({"codex-pro": [{"id": "gpt-9.0"}, {"id": "gpt-9.0"}]})
        self.assertEqual(core.catalog_ids(result, ["codex-pro"]), ["gpt-9.0"])

    def test_malformed_github_envelope_falls_back_without_attribute_error(self):
        api = "https://api.github.com/repos/router-for-me/models/contents/models.json?ref=main"
        for bad in ([], "error", {"encoding": "none", "git_url": "https://api.github.com/repos/router-for-me/models/git/blobs/fixture"}):
            with self.subTest(envelope=bad):
                old = {"codex-pro": [{"id": "gpt-8.0"}]}
                with mock.patch.object(core, "CATALOG_URLS", (api,)):
                    result, _ = self.refresh(bad, old)
                self.assertEqual(result["codex-pro"], old["codex-pro"])

    def test_supplement_replaces_nonlist_target_without_appending_to_it(self):
        original = {"codex-pro": "bad", "__catalog_provenance__": {"claude": {"source": "old"}}}
        manifest = {"facts": {"codex": {"models": {"gpt-9.0": {"visibility": "list"}}}}}
        result = clients.supplement_model_catalog(original, manifest)
        self.assertEqual(result["codex-pro"], [{"id": "gpt-9.0", "owned_by": "openai"}])
        self.assertEqual(original["codex-pro"], "bad")
        self.assertEqual(result["__catalog_provenance__"], original["__catalog_provenance__"])

    def test_supplement_ignores_nonmapping_model_facts(self):
        for models in ([{"slug": "gpt-9.0"}], "bad", 1):
            with self.subTest(models=models):
                original = {"codex-pro": []}
                self.assertEqual(clients.supplement_model_catalog(original,
                                 {"facts": {"codex": {"models": models}}}), original)


VALID_SOURCES = {
    "codex_provider": 'pub enum WireApi { Responses, }\npub struct ModelProviderInfo { pub base_url: String, }',
    "codex_models": json.dumps({"models": [{"slug": "gpt-9.0", "visibility": "list"}]}),
    "codex_request": 'let req = ResponsesApiRequest { input: input };',
    "codex_proxy": 'const PROXY: &str = "HTTPS_PROXY";',
    "codex_ca": 'const CA: &str = "CODEX_CA_CERTIFICATE";',
    "codex_identity": 'const ORIGIN: &str = "CODEX_INTERNAL_ORIGINATOR_OVERRIDE";',
    "codex_version": '[workspace.package]\nversion = "0.200.0"\n',
    "vscode_custom_endpoint": "type CustomEndpointApiType = 'responses';\ninterface _CustomEndpointModelConfig {\n apiType: string;\n}",
    "vscode_openai_endpoint": "headers['Authorization'] = token;",
    "vscode_anthropic": 'const body = { messages: messages };',
    "vscode_converter": "const part = { type: 'tool_use' };",
    "vscode_version": '{"version": "1.200.0"}',
    "claude_helper": "headers['x-api-key'] = os.getenv('ANTHROPIC_API_KEY')",
    "claude_changelog": '## 2.5.0\nFix initialization without introducing a model.',
    "cpa_schema": '\n'.join('type ' + n + ' struct {\n APIKey string `yaml:"api-key"`\n}'
                             for n in ('ClaudeKey', 'CodexKey', 'GeminiKey', 'OpenAICompatibility')),
    "cpa_claude_request": 'package executor\nconst (\n claudeExampleBeta = "example-20260101"\n)',
    "cpa_codex_request": 'package executor\nconst codexUserAgent = "codex/0.200.0"\n',
    "cpa_proxy": 'package proxyutil\nfunc Parse(raw string) {\n switch parsedURL.Scheme {\n case "http", "https", "socks5":\n }\n}',
    "cpamp_provider": 'export interface ProviderKeyConfig {\n apiKey: string;\n}',
    "cpamp_serializer": 'export interface Request {\n apiKey: string;\n}',
    "cpamp_version": '{"version": "9.0.0"}',
    "cc_switch_claude": 'const ENDPOINT: &str = "/v1/messages";',
    "cc_switch_codex": 'const ENDPOINT: &str = "/v1/responses";',
    "cc_switch_version": '[package]\nversion = "9.0.0"\n',
    "sub2api_identity": 'package service\nconst header = "User-Agent"',
    "sub2api_tls": 'package tlsfingerprint\nimport "github.com/refraction-networking/utls"',
}


class ClientSemanticRefreshTests(OfflineFixture):
    def registry(self, alias):
        for key, spec in clients.SOURCE_REGISTRY.items():
            if alias in spec["files"]:
                result = copy.deepcopy(spec)
                result["files"] = {alias: spec["files"][alias]}
                return key, {key: result}
        self.fail("unregistered test alias " + alias)

    def cached_refresh(self, alias, source):
        key, registry = self.registry(alias)
        spec = registry[key]
        old_facts = {key: {"models": {"old-9": {"visibility": "list"}}}}
        old = {"path": spec["files"][alias], "facts": old_facts,
               "facts_sha256": clients._digest(old_facts), "sha256": "a" * 64,
               "source_url": "old-public-source", "fetched_at": 123, "online_verified_at": 122,
               "version": "1.0.0"}
        cache_ref = "fixture-release" if spec["ref"] == "latest" else spec["ref"]
        cache = Path(self.temp, alias + ".json")
        cache.write_text(json.dumps({"schema_version": 1, "projects": {key: {
            "repo": spec["repo"], "ref": cache_ref, "files": {alias: old}}}}), encoding="utf-8")
        with mock.patch.object(contracts, "_get", return_value=source), \
             mock.patch.object(contracts, "_LAST_FETCH_PROVENANCE", {}):
            result = clients.refresh_client_contracts(cache, source_overrides=registry)
        return result, result["projects"][key]["files"][alias], old, cache

    def test_offline_latest_reuses_verified_cache_without_resolving_or_fetching(self):
        key, registry = self.registry("cpamp_provider")
        result, record, _old, cache = self.cached_refresh("cpamp_provider", VALID_SOURCES["cpamp_provider"])
        self.assertEqual(result["projects"][key]["ref"], "fixture-release")
        with mock.patch.object(contracts, "_latest_release_tag", side_effect=AssertionError("offline release lookup")), \
             mock.patch.object(contracts, "_get", side_effect=AssertionError("offline source fetch")):
            offline = clients.refresh_client_contracts(cache, offline=True, source_overrides=registry)
        cached = offline["projects"][key]["files"]["cpamp_provider"]
        self.assertEqual(offline["projects"][key]["ref"], "fixture-release")
        self.assertEqual(cached["facts"], record["facts"])
        self.assertEqual(cached["verification_status"], "not-verified-this-run")
        self.assertEqual(offline["errors"], [])

    def test_registry_has_a_semantic_fixture_for_every_registered_alias(self):
        self.assertEqual(set(VALID_SOURCES), {a for s in clients.SOURCE_REGISTRY.values() for a in s["files"]})

    def test_html_download_retains_each_alias_snapshot_and_marks_parse_failure(self):
        for alias in VALID_SOURCES:
            with self.subTest(alias=alias):
                result, record, old, cache = self.cached_refresh(alias, "<html><body>temporary source error</body></html>")
                self.assertEqual(record["facts"], old["facts"])
                self.assertEqual(record["status"], "stale-cache")
                self.assertEqual(record["download_status"], "downloaded")
                self.assertEqual(record["parse_status"], "parse-failed")
                for field in ("fetched_at", "online_verified_at", "sha256", "source_url"):
                    self.assertEqual(record[field], old[field])
                self.assertTrue(result["errors"])
                self.assertEqual(json.loads(cache.read_text(encoding="utf-8"))["facts"], old["facts"])

    def test_registered_valid_files_accept_small_or_explicitly_empty_facts(self):
        for alias, source in VALID_SOURCES.items():
            with self.subTest(alias=alias):
                result, record, _old, _cache = self.cached_refresh(alias, source)
                self.assertEqual(record["status"], "online", result["errors"])
                self.assertEqual(record["parse_status"], "parsed")
                self.assertFalse(result["errors"])
                if alias.endswith("_version"):
                    self.assertEqual(record["facts"], {})
                    self.assertFalse(record["facts_usable"])

    def test_declaration_renames_and_invalid_json_keep_old_facts(self):
        changed = {
            "codex_provider": VALID_SOURCES["codex_provider"].replace("ModelProviderInfo", "RenamedProviderInfo"),
            "vscode_custom_endpoint": VALID_SOURCES["vscode_custom_endpoint"].replace("CustomEndpointApiType", "RenamedApiType").replace("_CustomEndpointModelConfig", "RenamedConfig"),
            "codex_request": VALID_SOURCES["codex_request"].replace("ResponsesApiRequest", "RenamedRequest"),
            "codex_models": '{"models": invalid}',
        }
        for alias, source in changed.items():
            with self.subTest(alias=alias):
                _result, record, old, _cache = self.cached_refresh(alias, source)
                self.assertEqual(record["facts"], old["facts"])
                self.assertEqual(record["parse_status"], "parse-failed")

    def test_explicit_empty_codex_model_catalog_removes_old_model_facts(self):
        result, record, _old, _cache = self.cached_refresh("codex_models", '{"models": []}')
        self.assertEqual(record["status"], "online")
        self.assertEqual(record["facts"], {"codex": {"models": {}}})
        self.assertEqual(result["facts"], {"codex": {"models": {}}})

    def test_invalid_model_entry_does_not_partially_replace_old_model_facts(self):
        for bad in ([{"slug": "valid"}, {"slug": ""}], [{"slug": "   "}], [1], {"renamed": []}):
            with self.subTest(bad=bad):
                source = json.dumps({"models": bad})
                _result, record, old, _cache = self.cached_refresh("codex_models", source)
                self.assertEqual(record["facts"], old["facts"])
                self.assertEqual(record["parse_status"], "parse-failed")

    def test_invalid_first_download_is_parse_failed_without_usable_facts(self):
        key, registry = self.registry("codex_models")
        with mock.patch.object(contracts, "_get", return_value="unrecognized source format"):
            result = clients.refresh_client_contracts(Path(self.temp, "missing.json"), source_overrides=registry)
        record = result["projects"][key]["files"]["codex_models"]
        self.assertEqual(record["status"], "parse-failed")
        self.assertFalse(record["facts_usable"])
        self.assertEqual(result["facts"], {})
        self.assertTrue(result["errors"])

    def test_valid_retry_replaces_stale_error_and_timestamp(self):
        result, record, _old, cache = self.cached_refresh("codex_models", "<html>error</html>")
        key, registry = self.registry("codex_models")
        with mock.patch.object(contracts, "_get", return_value=VALID_SOURCES["codex_models"]), \
             mock.patch.object(contracts, "_LAST_FETCH_PROVENANCE", {}):
            retried = clients.refresh_client_contracts(cache, source_overrides=registry)
        refreshed = retried["projects"][key]["files"]["codex_models"]
        self.assertEqual(refreshed["status"], "online")
        self.assertGreater(refreshed["fetched_at"], 123)
        self.assertNotIn("error", refreshed)
        self.assertEqual(retried["errors"], [])


class ParameterSourceSemanticRefreshTests(OfflineFixture):
    def test_downloaded_html_and_non_go_bodies_cannot_replace_contract_snapshot(self):
        specs = {**contracts.CPA_FILES, **contracts.CPAMP_FILES}
        old = {alias: ('export const oldSource = true;' if alias.startswith('cpamp_')
                       else 'package fixture\nconst oldSource = true\n') for alias in specs}
        old['config_types'] = VALID_SOURCES['cpa_schema']
        cache = Path(self.temp, 'parameters.json')
        cache.write_text(json.dumps({'fetched_at': time.time() - 1000, 'files': old}), encoding='utf-8')
        for bad in ('<html><body>HTTP 200 error page</body></html>',
                    'package executor\nnot valid Go declarations'):
            with self.subTest(body=bad):
                def get(url):
                    return VALID_SOURCES['cpa_schema'] if url.endswith('/config_types.go') else bad
                with mock.patch.object(contracts, '_get', side_effect=get):
                    files, note = contracts.fetch_sources(str(cache))
                self.assertEqual(files['cloaking'], old['cloaking'])
                self.assertEqual(files['device_profile'], old['device_profile'])
                self.assertEqual(files['cpamp_providers'], old['cpamp_providers'])
                # 缓存按文件更新：读得懂的那个文件（config_types）会带着新的时间写回去，
                # 所以不再比较整个文件的字节；要保证的是读不懂的正文一个都没有进缓存。
                stored = json.loads(cache.read_text(encoding='utf-8'))
                self.assertEqual(stored['files'], old)
                self.assertNotIn(bad, cache.read_text(encoding='utf-8'))
                self.assertEqual(stored['verification_status'], 'partially-verified-online')
                self.assertIn('解析失败', note)
                self.assertIn('未在线复核', note)

    def test_valid_go_and_typescript_retries_are_published_with_fresh_provenance(self):
        cache = Path(self.temp, 'valid-parameters.json')
        def get(url):
            if url.endswith('/config_types.go'):
                return VALID_SOURCES['cpa_schema']
            return 'export const updated = true;' if url.endswith('.ts') else 'package fixture\nconst updated = true\n'
        with mock.patch.object(contracts, '_get', side_effect=get):
            files, note = contracts.fetch_sources(str(cache))
        self.assertEqual(set(files), set(contracts.CPA_FILES) | set(contracts.CPAMP_FILES))
        self.assertIn('在线复核完成', note)
        stored = json.loads(cache.read_text(encoding='utf-8'))
        self.assertEqual(stored['verification_status'], 'verified-online')
        self.assertGreater(stored['online_verified_at'], 0)


if __name__ == "__main__":
    unittest.main()
