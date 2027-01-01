import unittest
from unittest.mock import MagicMock, patch

from ruamel.yaml import YAML

import cli_proxy_v8
import cpa_account_injector as core


V8_SOURCE = r'''
package config
type configPath struct { old string; current string }
var v8KeyFamilies = []configPath{
    {"codex-api-key", "codex"},
    {"claude-api-key", "claude"},
    {"gemini-api-key", "gemini"},
    {"openai-compatibility", "openai-compatibility"},
}
var sharedKeyFields = map[string]bool{
    "account-id": true, "priority": true, "prefix": true, "proxy-url": true, "headers": true,
    "models": true, "excluded-models": true, "disable-cooling": true,
    "request-retry": true, "request-scoped-errors": true, "connection-pool": true,
}
func isAllowedV8GroupField(provider, field string) bool {
    if sharedKeyFields[field] { return true }
    if provider == "vertex" && field == "stream-function-call-arguments" { return true }
    if (provider == "gemini" || provider == "interactions") && field == "allow-vertex-signatures" { return true }
    return provider == "codex" && field == "disable-image-generation"
}
var v8ClientPaths = []configPath{
    {"debug", "observability.logs.debug"},
}
var v8SharedPaths = []configPath{
    {"codex.model-level-cooling", "upstream.codex.model-level-cooling"},
}
func buildV8Paths() []configPath {
    prefixes := []configPath{
        {"host", "server.host"},
        {"port", "server.port"},
        {"api-keys", "access.api-keys"},
        {"codex", "oauth.providers.codex"},
    }
    return prefixes
}
func v8AllowedRoots() map[string]bool {
    allowed := map[string]bool{"models": true, "plugins": true, "quota-exceeded": true, "client": true}
    return allowed
}
'''

V8_CREDENTIAL_SOURCE = r'''
package config
type configPath struct { old string; current string }
var v8ClientPaths = []configPath{
    {"oauth.providers.codex.optimize-multi-agent-v2", "client.codex.optimize-multi-agent-v2"},
    {"providers.codex.optimize-multi-agent-v2", "client.codex.optimize-multi-agent-v2"},
    {"codex.optimize-multi-agent-v2", "client.codex.optimize-multi-agent-v2"},
}
var v8SharedPaths = []configPath{
    {"oauth.providers.codex.model-level-cooling", "upstream.codex.model-level-cooling"},
    {"oauth.providers.claude.model-level-cooling", "upstream.claude.model-level-cooling"},
    {"oauth.providers.claude.claude-code.disable-cloaking-model-list", "upstream.claude.disable-cloaking-model-list"},
    {"oauth.providers.claude.header-defaults.user-agent", "upstream.claude.header-defaults.user-agent"},
    {"oauth.providers.xai.inject-x-search", "upstream.xai.inject-x-search"},
}
var v8SharedStructPaths = []configPath{
    {"oauth.providers.claude.header-defaults", "upstream.claude.header-defaults"},
    {"oauth.providers.claude.claude-code", "upstream.claude"},
    {"oauth.providers.claude", "upstream.claude"},
    {"oauth.providers.xai", "upstream.xai"},
}
var sharedKeyFields = map[string]bool{"priority": true, "prefix": true}
func isAllowedV8GroupField(provider, field string) bool { return false }
var v8KeyFamilies = []configPath{
    {"codex-api-key", "codex"},
    {"claude-api-key", "claude"},
    {"gemini-api-key", "gemini"},
    {"openai-compatibility", "openai-compatibility"},
}
func v8AllowedRoots() map[string]bool { return map[string]bool{"models": true} }
func buildV8Paths() []configPath {
    prefixes := []configPath{{"host", "server.host"}}
    return prefixes
}
func CredentialConfigPaths() []CredentialConfigPath {
    return []CredentialConfigPath{
        {"auth-dir", "oauth.auth-dir"},
        {"codex", "oauth.providers.codex"},
        {"codex.disable-codex-cloaking", "upstream.codex.disable-codex-cloaking"},
        {"codex.optimize-multi-agent-v2", "client.codex.optimize-multi-agent-v2"},
        {"claude", "upstream.claude"},
        {"claude-code", "upstream.claude"},
        {"disable-claude-cloak-mode", "upstream.claude.disable-claude-cloak-mode"},
        {"claude-header-defaults", "upstream.claude.header-defaults"},
        {"xai", "upstream.xai"},
    }
}
'''


class CliProxyV8ExportTests(unittest.TestCase):
    def test_exported_v8_helper_names_are_accepted(self):
        source = V8_SOURCE + "\nfunc GroupLegacyKeys() {}\n"
        redirect = MagicMock()
        redirect.__enter__.return_value.geturl.return_value = (
            "https://github.com/router-for-me/CLIProxyAPI/releases/tag/v8.12.35")
        with patch.object(cli_proxy_v8, "_fetch", side_effect=[
                cli_proxy_v8.V8ExportError("HTTP 403"), source.encode()]), \
                patch.object(cli_proxy_v8, "urlopen", return_value=redirect):
            self.assertEqual(cli_proxy_v8.fetch_latest_v8_source(), ("v8.12.35", source))

    def test_v8_input_is_normalized_to_legacy(self):
        source = V8_SOURCE + "\nfunc groupLegacyKeys() {}\n"
        text = """config-version: 8
api-keys:
  codex:
    - name: fixture-group
      base-url: https://fixture.invalid/v1
      priority: 7
      models:
        - name: gpt-fixture
      keys:
        - api-key: fixture-key
"""
        converted = cli_proxy_v8.convert_v8_to_legacy(
            text, source_tag="v8.1.11", config_v8_source=source,
        )
        document = self.load(converted)
        self.assertNotIn("config-version", document)
        self.assertEqual(document["codex-api-key"][0]["api-key"], "fixture-key")
        self.assertEqual(document["codex-api-key"][0]["base-url"], "https://fixture.invalid/v1")

    def test_providerless_explicit_v8_converts_without_inventing_api_keys(self):
        text = "config-version: 8\nserver:\n  host: 127.0.0.1\n  port: 8317\n"
        converted = cli_proxy_v8.convert_v8_to_legacy(
            text, source_tag="v8.1.11", config_v8_source=V8_SOURCE)
        document = self.load(converted)
        self.assertEqual((document["host"], document["port"]), ("127.0.0.1", 8317))
        self.assertNotIn("api-keys", document)
        self.assertNotIn("config-version", document)

    def test_v8_group_defaults_and_connection_pool_merge_follow_upstream_rules(self):
        text = """config-version: 8
api-keys:
  codex:
    - name: group-defaults
      base-url: https://fixture.invalid/v1
      priority: 7
      connection-pool:
        enabled: true
        max-idle-conns-per-host: 16
      keys:
        - api-key: key-one
          priority: null
          connection-pool:
            max-idle-conns-per-host: 4
        - api-key: key-two
          connection-pool: null
"""
        converted = cli_proxy_v8.convert_v8_to_legacy(
            text, source_tag="v8.1.11", config_v8_source=V8_SOURCE)
        entries = {row["api-key"]: row for row in self.load(converted)["codex-api-key"]}
        self.assertEqual(entries["key-one"]["priority"], 7)
        self.assertEqual(entries["key-one"]["connection-pool"],
                         {"enabled": True, "max-idle-conns-per-host": 4})
        self.assertEqual(entries["key-two"]["priority"], 7)
        self.assertEqual(entries["key-two"]["connection-pool"],
                         {"enabled": True, "max-idle-conns-per-host": 16})
        self.assertNotIn("auth-index", entries["key-one"])
        self.assertNotIn("auth_index", entries["key-one"])

    def test_provider_specific_group_fields_roundtrip_through_group_level(self):
        source = V8_SOURCE.replace(
            '{"gemini-api-key", "gemini"},',
            '{"gemini-api-key", "gemini"},\n    {"vertex-api-key", "vertex"},')
        text = """config-version: 8
api-keys:
  codex:
    - name: codex-group
      base-url: https://codex.invalid/v1
      disable-image-generation: true
      keys:
        - api-key: codex-key
  vertex:
    - name: vertex-group
      base-url: https://vertex.invalid/v1
      stream-function-call-arguments: true
      keys:
        - api-key: vertex-key
"""
        legacy = cli_proxy_v8.convert_v8_to_legacy(
            text, source_tag="v8.1.11", config_v8_source=source)
        document = self.load(legacy)
        self.assertIs(document["codex-api-key"][0]["disable-image-generation"], True)
        self.assertIs(document["vertex-api-key"][0]["stream-function-call-arguments"], True)
        roundtrip = self.load(cli_proxy_v8.convert_legacy_yaml(
            legacy, source_tag="v8.1.11", config_v8_source=source))
        codex = roundtrip["api-keys"]["codex"][0]
        vertex = roundtrip["api-keys"]["vertex"][0]
        self.assertIs(codex["disable-image-generation"], True)
        self.assertNotIn("disable-image-generation", codex["keys"][0])
        self.assertIs(vertex["stream-function-call-arguments"], True)
        self.assertNotIn("stream-function-call-arguments", vertex["keys"][0])

    def test_unsupported_group_field_and_key_base_url_fail_closed(self):
        base = """config-version: 8
api-keys:
  codex:
    - name: group
      base-url: https://fixture.invalid/v1
      {extra}
      keys:
        - api-key: key
          {key_extra}
"""
        for extra, key_extra, message in (
                ("unexpected-group-field: true", "priority: 7", "unsupported group field"),
                ("priority: 7", 'base-url: "https://sibling.invalid/v1"', "base-url belongs to the group")):
            with self.subTest(extra=extra, key_extra=key_extra), self.assertRaisesRegex(
                    cli_proxy_v8.V8ExportError, message):
                cli_proxy_v8.convert_v8_to_legacy(
                    base.format(extra=extra, key_extra=key_extra),
                    source_tag="v8.1.11", config_v8_source=V8_SOURCE)

    def test_legacy_layout_guard_rejects_v8_api_key_maps_and_keeps_unrelated_mappings(self):
        for document in (
                {"api-keys": {"interactions": []}},
                {"api-keys": {"brand-new-provider": []}},
                {"oauth": {"providers": {"gemini": {}}}}):
            with self.subTest(document=document), self.assertRaises(
                    core._integrity_module().ConfigError):
                core._validate_config_layout(document)
        for document in (
                {"api-keys": ["synthetic-client-key"], "codex-api-key": []},
                {"upstream": {"unknownprovider": {}}},
                {"providers": {"xai": {}}},
                {"oauth": {"auth-dir": "fixture-auth",
                           "providers": {"antigravity": {}}}}):
            with self.subTest(document=document):
                core._validate_config_layout(document)

    def test_v8_openai_group_removes_auth_index_and_rejects_image_flag(self):
        clean = """config-version: 8
api-keys:
  openai-compatibility:
    - name: compat
      base-url: https://compat.invalid/v1
      auth-index: 3
      keys:
        - api-key: compat-key
          auth_index: 4
"""
        converted = cli_proxy_v8.convert_v8_to_legacy(
            clean, source_tag="v8.1.11", config_v8_source=V8_SOURCE)
        entry = self.load(converted)["openai-compatibility"][0]
        self.assertNotIn("auth-index", entry)
        self.assertEqual(entry["api-key-entries"], [{"api-key": "compat-key"}])
        for text in (
                clean.replace("      keys:", "      disable-image-generation: true\n      keys:"),
                clean.replace("          auth_index: 4", "          auth_index: 4\n          disable-image-generation: true")):
            with self.subTest(text=text), self.assertRaisesRegex(
                    cli_proxy_v8.V8ExportError, "disable-image-generation"):
                cli_proxy_v8.convert_v8_to_legacy(
                    text, source_tag="v8.1.11", config_v8_source=V8_SOURCE)

    def test_latest_redirect_when_release_api_unavailable(self):
        source = V8_SOURCE + "\nfunc groupLegacyKeys() {}\n"
        redirect = MagicMock()
        redirect.__enter__.return_value.geturl.return_value = (
            "https://github.com/router-for-me/CLIProxyAPI/releases/tag/v8.12.34")
        with patch.object(cli_proxy_v8, "_fetch", side_effect=[
                cli_proxy_v8.V8ExportError("HTTP 403"), source.encode()]) as fetch, \
                patch.object(cli_proxy_v8, "urlopen", return_value=redirect):
            self.assertEqual(cli_proxy_v8.fetch_latest_v8_source(), ("v8.12.34", source))
            self.assertIn("/v8.12.34/internal/config/config_v8.go", fetch.call_args.args[0])
        redirect.__enter__.return_value.geturl.return_value = "https://github.com/other/repo/releases/tag/v8.12.34"
        with patch.object(cli_proxy_v8, "_fetch", side_effect=cli_proxy_v8.V8ExportError("HTTP 403")), \
                patch.object(cli_proxy_v8, "urlopen", return_value=redirect):
            with self.assertRaises(cli_proxy_v8.V8ExportError):
                cli_proxy_v8.fetch_latest_v8_source()

    def load(self, text):
        yaml = YAML(typ="safe")
        return yaml.load(text)

    def test_converts_group_fields_and_nested_paths_using_the_upstream_contract(self):
        source = """# retained root note
host: 127.0.0.1
port: 8317
debug: false
api-keys:
  - synthetic-client-key
codex:
  model-level-cooling: true
  optimize-multi-agent-v2: false
codex-api-key:
  # retained key note
  - base-url: https://api.example.invalid/v1
    api-key: synthetic-codex-key
    priority: 7
    prefix: team
    weight: 3
    models:
      - name: gpt-6.1
        alias: codex-current
claude-api-key:
  - base-url: https://claude.example.invalid
    api-key: synthetic-claude-key
    proxy-url: socks5://proxy.invalid:1080
    headers:
      x-test: safe
gemini-api-key: []
openai-compatibility:
  - name: compat
    base-url: https://compat.example.invalid/v1
    api-key-entries:
      - api-key: synthetic-openai-key
        weight: 4
"""
        converted = cli_proxy_v8.convert_legacy_yaml(
            source, source_tag="v8.1.11", config_v8_source=V8_SOURCE,
        )
        result = self.load(converted)

        self.assertEqual(result["config-version"], 8)
        self.assertEqual(result["server"], {"host": "127.0.0.1", "port": 8317})
        self.assertEqual(result["access"]["api-keys"], ["synthetic-client-key"])
        self.assertEqual(result["observability"]["logs"]["debug"], False)
        self.assertEqual(result["oauth"]["providers"]["codex"]["optimize-multi-agent-v2"], False)
        self.assertEqual(result["upstream"]["codex"]["model-level-cooling"], True)
        codex = result["api-keys"]["codex"][0]
        self.assertEqual((codex["name"], codex["base-url"], codex["priority"], codex["prefix"]),
                         ("codex-1", "https://api.example.invalid/v1", 7, "team"))
        self.assertEqual(codex["keys"][0]["api-key"], "synthetic-codex-key")
        self.assertEqual(codex["keys"][0]["weight"], 3)
        self.assertEqual(result["api-keys"]["openai-compatibility"][0]["keys"][0]["api-key"],
                         "synthetic-openai-key")
        self.assertNotIn("codex-api-key", result)
        self.assertIn("retained root note", converted)
        self.assertIn("retained key note", converted)

    def test_credential_contract_normalizes_historical_v8_provider_aliases_to_legacy(self):
        text = """config-version: 8
host: 127.0.0.1
api-keys:
  codex:
    - keys:
        - api-key: synthetic-v8-key
oauth:
  auth-dir: /synthetic/auth
  providers:
    claude:
      model-level-cooling: true
    codex:
      optimize-multi-agent-v2: true
    xai:
      inject-x-search: true
upstream:
  claude:
    disable-claude-cloak-mode: true
    disable-cloaking-model-list: true
    header-defaults:
      user-agent: synthetic-agent
  codex:
    disable-codex-cloaking: true
"""
        converted = cli_proxy_v8.convert_v8_to_legacy(
            text, source_tag="v9.0.0", config_v8_source=V8_CREDENTIAL_SOURCE,
        )
        document = self.load(converted)
        for forbidden in ("oauth", "upstream", "providers", "client"):
            self.assertNotIn(forbidden, document)
        self.assertEqual(document["auth-dir"], "/synthetic/auth")
        self.assertEqual(document["codex-api-key"][0]["api-key"], "synthetic-v8-key")
        self.assertIs(document["claude"]["model-level-cooling"], True)
        self.assertIs(document["claude-code"]["disable-cloaking-model-list"], True)
        self.assertIs(document["codex"]["optimize-multi-agent-v2"], True)
        self.assertIs(document["codex"]["disable-codex-cloaking"], True)
        self.assertIs(document["disable-claude-cloak-mode"], True)
        self.assertEqual(document["claude-header-defaults"]["user-agent"], "synthetic-agent")
        self.assertIs(document["xai"]["inject-x-search"], True)
        core._validate_config_layout(document)

        roundtrip = cli_proxy_v8.convert_legacy_yaml(
            converted, source_tag="v9.0.0", config_v8_source=V8_CREDENTIAL_SOURCE,
        )
        result = self.load(roundtrip)
        self.assertEqual(result["config-version"], 8)
        self.assertEqual(result["oauth"]["auth-dir"], "/synthetic/auth")
        self.assertIs(result["client"]["codex"]["optimize-multi-agent-v2"], True)
        self.assertIs(result["upstream"]["claude"]["disable-claude-cloak-mode"], True)
        self.assertIs(result["upstream"]["claude"]["disable-cloaking-model-list"], True)
        self.assertEqual(result["upstream"]["claude"]["header-defaults"]["user-agent"],
                         "synthetic-agent")
        self.assertIs(result["upstream"]["codex"]["disable-codex-cloaking"], True)
        self.assertIs(result["upstream"]["xai"]["inject-x-search"], True)

    def test_canonical_paths_and_declared_alias_order_follow_official_presence_rules(self):
        cases = [
            ("""upstream:
  claude:
    model-level-cooling: false
oauth:
  providers:
    claude:
      model-level-cooling: true
""", ("claude", "model-level-cooling"), False),
            ("""client:
  codex:
    optimize-multi-agent-v2: false
oauth:
  providers:
    codex:
      optimize-multi-agent-v2: true
""", ("codex", "optimize-multi-agent-v2"), False),
            ("""upstream:
  claude:
    model-level-cooling: false
claude:
  model-level-cooling: true
""", ("claude", "model-level-cooling"), False),
            ("""providers:
  codex:
    optimize-multi-agent-v2: true
oauth:
  providers:
    codex:
      optimize-multi-agent-v2: false
""", ("codex", "optimize-multi-agent-v2"), False),
        ]
        for text, path, expected in cases:
            with self.subTest(path=path, text=text):
                converted = cli_proxy_v8.convert_v8_to_legacy(
                    "config-version: 8\n" + text,
                    source_tag="v9.0.0", config_v8_source=V8_CREDENTIAL_SOURCE)
                document = self.load(converted)
                current = document
                for part in path:
                    current = current[part]
                self.assertIs(current, expected)
                self.assertNotIn("oauth", document)
                self.assertNotIn("upstream", document)
                core._validate_config_layout(document)

    def test_unknown_api_key_provider_is_rejected_without_echoing_values(self):
        text = "config-version: 8\napi-keys:\n  unknown-provider:\n    - keys: []\n"
        with self.assertRaisesRegex(cli_proxy_v8.V8ExportError, "unknown provider"):
            cli_proxy_v8.convert_v8_to_legacy(
                text, source_tag="v8.1.11", config_v8_source=V8_SOURCE)

    def test_unknown_root_field_fails_without_dropping_it(self):
        source = "host: localhost\nunknown-sensitive-field: keep-me\n"
        with self.assertRaises(cli_proxy_v8.V8ExportError) as caught:
            cli_proxy_v8.convert_legacy_yaml(source, source_tag="v8.1.11", config_v8_source=V8_SOURCE)
        self.assertIn("unknown-sensitive-field", str(caught.exception))
        self.assertNotIn("keep-me", str(caught.exception))

    def test_existing_v8_layout_is_not_reinterpreted_as_legacy(self):
        with self.assertRaisesRegex(cli_proxy_v8.V8ExportError, "already uses V8"):
            cli_proxy_v8.convert_legacy_yaml(
                "config-version: 8\napi-keys:\n  codex: []\n",
                source_tag="v8.1.11", config_v8_source=V8_SOURCE,
            )

    def test_conflicting_migration_destinations_fail_closed(self):
        source = "host: first\nserver:\n  host: second\n"
        with self.assertRaisesRegex(cli_proxy_v8.V8ExportError, "conflict"):
            cli_proxy_v8.convert_legacy_yaml(source, source_tag="v8.1.11", config_v8_source=V8_SOURCE)

    def test_mixed_layout_does_not_overwrite_null_or_conflate_yaml_types(self):
        for source, path in (
            ("host: localhost\nserver: null\n", "server.host"),
            ("port: 1\nserver: {port: true}\n", "server.port"),
            ("port: 1\nserver: {port: 1.0}\n", "server.port"),
            ("codex: {extra: [1]}\noauth: {providers: {codex: {extra: [true]}}}\n",
             "oauth.providers.codex.extra"),
        ):
            with self.subTest(path=path), self.assertRaises(cli_proxy_v8.V8ExportError) as error:
                cli_proxy_v8.convert_legacy_yaml(source, source_tag="v8.1.16", config_v8_source=V8_SOURCE)
            self.assertIn(path, str(error.exception))

    def test_compat_keys_cannot_silently_replace_a_distinct_list(self):
        template = ("openai-compatibility:\n  - name: fixture\n    keys: [{api-key: first-fixture}]\n"
                    "    api-key-entries: [{api-key: %s}]\n")
        with self.assertRaises(cli_proxy_v8.V8ExportError) as error:
            cli_proxy_v8.convert_legacy_yaml(template % "second-fixture", source_tag="v8.1.16",
                                             config_v8_source=V8_SOURCE)
        self.assertIn("openai-compatibility[0].keys", str(error.exception))
        self.assertNotIn("fixture", str(error.exception))
        converted = cli_proxy_v8.convert_legacy_yaml(template % "first-fixture", source_tag="v8.1.16",
                                                     config_v8_source=V8_SOURCE)
        self.assertEqual(self.load(converted)["api-keys"]["openai-compatibility"][0]["keys"],
                         [{"api-key": "first-fixture"}])

    def test_cli_refuses_v8_output_for_native_targets_before_writing(self):
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "source.yaml"
            accounts = root / "accounts.txt"
            output = root / "output.yaml"
            config.write_text("port: 8317\n", encoding="utf-8")
            accounts.write_text("https://fixture.invalid,key,codex\n", encoding="utf-8")
            with self.assertRaisesRegex(core.InjectorError, "--target official"):
                core.main(["--config", str(config), "--accounts", str(accounts), "--out", str(output),
                           "--output-format", "v8", "--offline", "--no-sites", "--no-contracts",
                           "--no-vendor-sources"])
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
