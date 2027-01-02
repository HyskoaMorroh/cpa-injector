import copy
import base64
import json
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import contracts
import cpa_account_injector as injector

LEGACY_SCHEMA = '\n'.join('type ' + name + ' struct {\n APIKey string `yaml:"api-key"`\n}'
                          for name in ('ClaudeKey', 'CodexKey', 'GeminiKey', 'OpenAICompatibility'))

LATEST_MODEL_DEFINITIONS = '''package registry

import "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/modelcatalog"

type staticModelsJSON struct {
	modelcatalog.CodexPlans[ModelInfo, *ModelInfo]
	Copilot     []*ModelInfo `json:"copilot"`
	Claude      []*ModelInfo `json:"claude"`
	Gemini      []*ModelInfo `json:"gemini"`
	GoogleUltra []*ModelInfo `json:"google-ultra"`
}

func defaultGoogleUltraModels() []*ModelInfo {
	return []*ModelInfo{{ID: "gemini-runtime-builtin"}}
}
'''

CODEX_PLANS_SOURCE = '''package modelcatalog

type CodexPlanModel[T any] interface {
	*T
	CodexEffortFields() (string, *bool)
}

type CodexPlans[T any, M CodexPlanModel[T]] struct {
	CodexFree []M `json:"codex-free"`
	CodexTeam []M `json:"codex-team"`
	CodexPlus []M `json:"codex-plus"`
	CodexPro  []M `json:"codex-pro"`
}

func WithCodexBuiltins(models []*ModelInfo) []*ModelInfo {
	return upsertModelInfos(models, &ModelInfo{ID: "gpt-image-runtime-builtin"})
}
'''


class SourceFetchTests(unittest.TestCase):
    def test_expired_cache_remains_fallback_when_public_sources_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, "contracts.json")
            cache.write_text(json.dumps({"fetched_at": time.time() - 100000,
                                        "source": contracts.CPA_REPO + "@main",
                                        "files": {"config_types": LEGACY_SCHEMA}}), encoding="utf-8")
            with mock.patch.object(contracts, "_get", return_value=None):
                files, source = contracts.fetch_sources(str(cache))
            self.assertEqual(files["config_types"], LEGACY_SCHEMA)
            self.assertIn("缓存", source)
            self.assertIn("可能", source)

    def test_malformed_cache_does_not_enable_local_project_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cache = root / "cache.json"
            cache.write_text('[]', encoding="utf-8")
            schema = root / contracts.CPA_FILES["config_types"]
            schema.parent.mkdir(parents=True)
            schema.write_text("local schema", encoding="utf-8")
            with self.assertRaises(contracts.ContractError):
                contracts.fetch_sources(str(cache), offline=True,
                                        local_fallback_dirs=(str(root),))

    def test_fetches_manager_source_from_manager_repository(self):
        calls = []
        def get(url):
            calls.append(url)
            if url.endswith('/config_types.go'):
                return LEGACY_SCHEMA
            return "export const publicSource = true;" if url.endswith('.ts') else "package fixture\nconst publicSource = true\n"
        with mock.patch.object(contracts, "_get", side_effect=get):
            files, source = contracts.fetch_sources(None)
        self.assertIn("cpamp_providers", files)
        self.assertTrue(any(contracts.CPAMP_REPO in url for url in calls))

    def test_local_fallback_combines_multiple_project_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            roots = [pathlib.Path(tmp, "cpa"), pathlib.Path(tmp, "manager")]
            paths = [(roots[0] / contracts.CPA_FILES["config_types"], "cpa schema"),
                     (roots[1] / "apps/web/src/services/api/providers.ts", "manager serializer")]
            for path, content in paths:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            files = contracts._from_local_dirs(tuple(map(str, roots)))
            self.assertEqual(files.get("cpamp_providers"), "manager serializer")

    def test_get_rejects_upstream_or_credential_urls(self):
        with mock.patch.object(contracts.urllib.request, "urlopen") as request:
            self.assertIsNone(contracts._get("https://gateway.invalid/v1/models"))
            self.assertIsNone(contracts._get("https://user:secret@raw.githubusercontent.com/o/r/main/a"))
            request.assert_not_called()

    def test_offline_partial_cache_never_fills_from_local_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cache = root / "cache.json"
            cache.write_text(json.dumps({"fetched_at": time.time(), "files": {
                "config_types": "cached schema"}}), encoding="utf-8")
            local = root / "apps/web/src/services/api/providers.ts"
            local.parent.mkdir(parents=True)
            local.write_text("manager serializer", encoding="utf-8")
            files, note = contracts.fetch_sources(str(cache), offline=True,
                                                  local_fallback_dirs=(str(root),))
            self.assertNotIn("cpamp_providers", files)
            self.assertIn("已忽略", note)

    def test_redirect_cannot_leave_public_source_hosts(self):
        with self.assertRaises(contracts.urllib.error.URLError):
            contracts._SourceRedirectHandler().redirect_request(
                None, None, 302, "Found", {}, "https://gateway.invalid/v1/models")

    def test_github_api_fallback_decodes_source_and_records_blob_sha(self):
        url = 'https://raw.githubusercontent.com/example/project/main/config.go'
        response = json.dumps({'encoding': 'base64', 'content': base64.b64encode(b'package fixture').decode(),
                               'sha': 'fixture-blob-sha'}).encode()
        with mock.patch.object(contracts, '_UNAVAILABLE_SOURCE_HOSTS', set()), \
             mock.patch.object(contracts, '_get_bytes', side_effect=[None, response]):
            self.assertEqual(contracts._get(url), 'package fixture')
        source = contracts._LAST_FETCH_PROVENANCE[url]
        self.assertEqual(source['sha'], 'fixture-blob-sha')
        self.assertEqual(source['ref'], 'main')
        self.assertTrue(source['source_url'].startswith('https://api.github.com/repos/'))

    def test_packaged_offline_contracts_use_bundled_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bundled = root / 'bundle'
            bundled.mkdir()
            cache = bundled / 'contracts-cache.json'
            cache.write_text(json.dumps({'fetched_at': time.time(), 'files': {
                'config_types': LEGACY_SCHEMA}}), encoding='utf-8')
            with mock.patch.object(contracts.sys, '_MEIPASS', str(bundled), create=True), \
                 mock.patch.object(contracts, '_get') as get:
                files, _ = contracts.fetch_sources(str(root / 'absent.json'), offline=True)
            self.assertEqual(files['config_types'], LEGACY_SCHEMA)
            get.assert_not_called()

    def test_incompatible_source_never_overwrites_supported_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp, 'cache.json')
            cache.write_text(json.dumps({'fetched_at': time.time() - 100000,
                                        'files': {'config_types': LEGACY_SCHEMA}}), encoding='utf-8')
            original = cache.read_bytes()
            with mock.patch.object(contracts, '_get', return_value='type ProviderV99 struct {}'):
                files, source = contracts.fetch_sources(str(cache))
            self.assertEqual(files['config_types'], LEGACY_SCHEMA)
            self.assertEqual(cache.read_bytes(), original)
            self.assertIn('legacy', source)


class SchemaParsingTests(unittest.TestCase):
    def test_latest_embedded_codex_plans_fields_are_merged_into_catalog_groups(self):
        parsed = contracts.parse_contracts({
            "model_definitions": LATEST_MODEL_DEFINITIONS,
            "codex_modelcatalog": CODEX_PLANS_SOURCE,
        })
        self.assertEqual(parsed["catalog_groups"], [
            "codex-free", "codex-team", "codex-plus", "codex-pro",
            "copilot", "claude", "gemini", "google-ultra",
        ])
        self.assertEqual(parsed["codex_plan_groups"], [
            "codex-free", "codex-team", "codex-plus", "codex-pro",
        ])
        # Only JSON tags on the catalog structs are groups.  Runtime built-ins in
        # function bodies are not part of the embedded models.json catalog.
        self.assertNotIn("gemini-runtime-builtin", parsed["catalog_groups"])
        self.assertNotIn("gpt-image-runtime-builtin", parsed["catalog_groups"])

    def test_renamed_codex_plan_tags_are_bound_without_a_name_prefix(self):
        renamed = CODEX_PLANS_SOURCE.replace("codex-", "studio-")
        parsed = contracts.parse_contracts({
            "model_definitions": LATEST_MODEL_DEFINITIONS,
            "codex_modelcatalog": renamed,
        })
        self.assertEqual(parsed["codex_plan_groups"], [
            "studio-free", "studio-team", "studio-plus", "studio-pro",
        ])
        self.assertEqual(parsed["catalog_groups"][:4], [
            "studio-free", "studio-team", "studio-plus", "studio-pro",
        ])
        self.assertFalse(any(tag.startswith("codex-") for tag in parsed["catalog_groups"]))
        self.assertNotIn("gpt-image-runtime-builtin", parsed["catalog_groups"])

    def test_explicit_codex_fields_bind_renamed_tags_by_go_field_name(self):
        explicit = '''package registry

type staticModelsJSON struct {
	CodexFree []*ModelInfo `json:"studio-free"`
	CodexTeam []*ModelInfo `json:"studio-team"`
	CodexPlus []*ModelInfo `json:"studio-plus"`
	CodexPro  []*ModelInfo `json:"studio-pro"`
	Claude    []*ModelInfo `json:"claude"`
}
'''
        renamed = CODEX_PLANS_SOURCE.replace("codex-", "studio-")
        parsed = contracts.parse_contracts({
            "model_definitions": explicit,
            "codex_modelcatalog": renamed,
        })
        self.assertEqual(parsed["codex_plan_groups"], [
            "studio-free", "studio-team", "studio-plus", "studio-pro",
        ])
        self.assertNotIn("claude", parsed["codex_plan_groups"])

    def test_invalid_duplicate_or_missing_catalog_tags_fail_closed(self):
        cases = {
            "invalid": CODEX_PLANS_SOURCE.replace('json:"codex-free"', 'json:"bad tag"'),
            "duplicate": CODEX_PLANS_SOURCE.replace('json:"codex-team"', 'json:"codex-free"'),
            "missing": CODEX_PLANS_SOURCE.replace(' `json:"codex-team"`', ""),
        }
        for name, source in cases.items():
            with self.subTest(name=name), self.assertRaises(contracts.ContractError):
                contracts.parse_contracts({
                    "model_definitions": LATEST_MODEL_DEFINITIONS,
                    "codex_modelcatalog": source,
                })
        duplicate_static = LATEST_MODEL_DEFINITIONS.replace(
            'Claude      []*ModelInfo `json:"claude"`',
            'Claude      []*ModelInfo `json:"copilot"`',
        )
        with self.assertRaises(contracts.ContractError):
            contracts.parse_contracts({
                "model_definitions": duplicate_static,
                "codex_modelcatalog": CODEX_PLANS_SOURCE,
            })

    def test_generator_binds_codex_groups_from_resolved_codex_plan_tags(self):
        previous = {name: getattr(injector, name)
                    for name in ("CODEX_GROUPS", "CLAUDE_GROUPS", "GEMINI_GROUPS")}
        try:
            parsed = contracts.parse_contracts({
                "model_definitions": LATEST_MODEL_DEFINITIONS,
                "codex_modelcatalog": CODEX_PLANS_SOURCE.replace("codex-", "studio-"),
            })
            injector.apply_contracts(parsed)
            self.assertEqual(injector.CODEX_GROUPS,
                             ("studio-free", "studio-plus", "studio-pro", "studio-team"))
        finally:
            for name, value in previous.items():
                setattr(injector, name, value)

    def test_explicit_codex_fields_remain_supported_without_the_embedded_source(self):
        explicit = '''package registry

type staticModelsJSON struct {
	CodexFree []*ModelInfo `json:"codex-free"`
	CodexTeam []*ModelInfo `json:"codex-team"`
	CodexPlus []*ModelInfo `json:"codex-plus"`
	CodexPro  []*ModelInfo `json:"codex-pro"`
	Claude    []*ModelInfo `json:"claude"`
}
'''
        parsed = contracts.parse_contracts({"model_definitions": explicit})
        self.assertEqual(parsed["catalog_groups"],
                         ["codex-free", "codex-team", "codex-plus", "codex-pro", "claude"])

    def test_unknown_embedding_fails_closed(self):
        unknown = '''package registry

type staticModelsJSON struct {
	otherpkg.Plans[ModelInfo]
	Claude []*ModelInfo `json:"claude"`
}
'''
        with self.assertRaises(contracts.ContractError):
            contracts.parse_contracts({
                "model_definitions": unknown,
                "codex_modelcatalog": CODEX_PLANS_SOURCE,
            })

    def test_embedded_codex_plans_requires_its_dynamic_source(self):
        old_explicit = '''package registry

type staticModelsJSON struct {
	CodexPro []*ModelInfo `json:"codex-pro"`
}
'''
        with self.assertRaises(contracts.ContractError):
            contracts.parse_contracts({"model_definitions": LATEST_MODEL_DEFINITIONS})
        with self.assertRaises(contracts.ContractError):
            contracts.parse_contracts({"model_definitions": LATEST_MODEL_DEFINITIONS},
                                      {"model_definitions": old_explicit})
        with self.assertRaises(contracts.ContractError):
            contracts.parse_contracts({
                "model_definitions": LATEST_MODEL_DEFINITIONS,
                "codex_modelcatalog": "package modelcatalog\n\ntype Unrelated struct{}\n",
            })

    def test_explicit_codex_fields_reject_a_malformed_dynamic_source(self):
        explicit = '''package registry

type staticModelsJSON struct {
	CodexFree []*ModelInfo `json:"studio-free"`
	Claude    []*ModelInfo `json:"claude"`
}
'''
        with self.assertRaises(contracts.ContractError):
            contracts.parse_contracts({
                "model_definitions": explicit,
                "codex_modelcatalog": "package modelcatalog\n\ntype Unrelated struct{}\n",
            })

    def test_codex_modelcatalog_is_fetched_through_the_parameter_source_pipeline(self):
        calls = []

        def get(url):
            calls.append(url)
            if url.endswith("/config_types.go"):
                return LEGACY_SCHEMA
            if url.endswith("/model_definitions.go"):
                return LATEST_MODEL_DEFINITIONS
            if url.endswith("/sdk/cliproxy/modelcatalog/codex.go"):
                return CODEX_PLANS_SOURCE
            if url.endswith(".ts"):
                return "export const publicSource = true;"
            return "package fixture\nconst publicSource = true\n"

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(contracts, "_latest_release_tag", return_value="main"), \
                mock.patch.object(contracts, "_get", side_effect=get):
            files, _note = contracts.fetch_sources(str(pathlib.Path(tmp, "cache.json")))
            parsed = contracts.parse_contracts(files)
        self.assertEqual(contracts.CPA_FILES["codex_modelcatalog"],
                         "sdk/cliproxy/modelcatalog/codex.go")
        self.assertTrue(any(url.endswith("/main/sdk/cliproxy/modelcatalog/codex.go")
                            for url in calls))
        self.assertEqual(parsed["catalog_groups"][:4],
                         ["codex-free", "codex-team", "codex-plus", "codex-pro"])

    def test_extracts_types_and_nested_schemas(self):
        source = '''type ClaudeKey struct {
 APIKey string `yaml:"api-key"`
 Weight *int `yaml:"weight,omitempty"`
 Headers map[string]string `yaml:"headers,omitempty"`
 Cloak *CloakConfig `yaml:"cloak,omitempty"`
}
type CloakConfig struct {
 Mode string `yaml:"mode,omitempty"`
 StrictMode bool `yaml:"strict-mode,omitempty"`
}
'''
        parsed = contracts.parse_contracts({"config_types": source})
        self.assertEqual(parsed["section_field_types"]["claude-api-key"]["weight"], "*int")
        self.assertEqual(parsed["config_structs"]["CloakConfig"]["strict-mode"], "bool")

    def test_extracts_external_thinking_schema_and_runtime_limits(self):
        registry = '''type ThinkingSupport struct {
 Min int `yaml:"min,omitempty"`
 ZeroAllowed bool `yaml:"zero-allowed,omitempty"`
 Levels []string `yaml:"levels,omitempty"`
}'''
        parsed = contracts.parse_contracts({"model_registry": registry,
            "credential_weight": "const (\n Max int64 = 1_000_000\n)",
            "proxyutil": 'switch parsedURL.Scheme {\ncase "http", "https", "socks5", "socks5h":\n} '})
        self.assertEqual(parsed["config_structs"]["registry.ThinkingSupport"]["levels"], "[]string")
        self.assertEqual(parsed["credential_weight_max"], 1000000)
        self.assertEqual(set(parsed["proxy_schemes"]), {"http", "https", "socks5", "socks5h"})

    def test_cloak_parser_handles_shared_switch_cases(self):
        source = '''switch strings.ToLower(strings.TrimSpace(cloakMode)) {
case "always":
 policy.Cloak = true
case "never", "uncloak":
 policy.Cloak = false
default:
 policy.Cloak = !isClaudeCode
}'''
        parsed = contracts.parse_contracts({"cloaking": source})
        self.assertEqual(set(parsed["cloak_modes"]), {"auto", "always", "never", "uncloak"})

    def test_manager_fields_do_not_become_cpa_yaml_fields(self):
        source = '''const COMMON_PROVIDER_KEY_FIELDS = ['api-key', 'priority'] as const;
const CLAUDE_KEY_FIELDS = [...COMMON_PROVIDER_KEY_FIELDS, 'auth-index'] as const;
const OPENAI_PROVIDER_FIELDS = ['name', 'test-model'] as const;'''
        go = '''type ClaudeKey struct {
 APIKey string `yaml:"api-key"`
 Priority int `yaml:"priority"`
}'''
        parsed = contracts.parse_contracts({"config_types": go, "cpamp_providers": source})
        self.assertIn("auth-index", parsed["manager_section_fields"]["claude-api-key"])
        self.assertNotIn("auth-index", parsed["section_fields"]["claude-api-key"])

    def test_model_allowlist_updates_each_section_without_cross_pollution(self):
        originals = {name: copy.deepcopy(getattr(injector, name)) for name in
                     ("MODEL_ENTRY_FIELDS", "MODEL_ENTRY_FIELDS_BY_SECTION", "OPENAI_KEY_ENTRY_FIELDS")}
        try:
            injector.apply_contracts({"model_entry_fields": {
                "claude": ["name", "alias", "claude-only"],
                "codex": ["name", "alias", "codex-only"],
            }, "openai_key_entry_fields": ["api-key", "weight"]})
            self.assertIn("claude-only", injector.MODEL_ENTRY_FIELDS_BY_SECTION[injector.SECTION_CLAUDE])
            self.assertNotIn("claude-only", injector.MODEL_ENTRY_FIELDS_BY_SECTION[injector.SECTION_CODEX])
            self.assertNotIn("proxy-url", injector.OPENAI_KEY_ENTRY_FIELDS)
        finally:
            for name, value in originals.items():
                setattr(injector, name, value)

    def test_unparseable_section_cannot_erase_supported_fields(self):
        previous = copy.deepcopy(injector.SECTION_FIELDS)
        try:
            injector.apply_contracts({"section_fields": {injector.SECTION_CLAUDE: []}})
            self.assertEqual(injector.SECTION_FIELDS, previous)
        finally:
            injector.SECTION_FIELDS = previous

    def test_codex_version_repaired_when_user_agent_already_matches(self):
        previous = injector.CODEX_HEADERS
        try:
            injector.CODEX_HEADERS = (("user-agent", "codex-tui/1.2.3"), ("version", "1.0.0"))
            injector.apply_contracts({"codex_user_agent": "codex-tui/1.2.3"})
            self.assertEqual(dict(injector.CODEX_HEADERS)["version"], "1.2.3")
        finally:
            injector.CODEX_HEADERS = previous


if __name__ == "__main__":
    unittest.main()
