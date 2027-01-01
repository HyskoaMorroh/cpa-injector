"""Runtime contracts bind private schema additions to a local verified binary."""
from fixture_generation import generate_fixture
import copy
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError, replace
import hashlib
import importlib
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core


COMMIT = "90c447d3a8727d115aa7552ec93ce023736ed492"
BINARY = b"synthetic runtime artifact, never executed\x00\x01"
CAPABILITY = {"native-responses": {"section": "codex-api-key", "type": "bool"}}
MODELS = {"claude": ["claude-opus-9-1"], "codex": ["gpt-9.1"],
          "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"]}


def synthetic_server_schema():
    common = {"api-key": "string", "base-url": "string", "prefix": "string", "proxy-url": "string",
              "priority": "int", "weight": "*int", "headers": "map[string]string", "excluded-models": "[]string",
              "disable-cooling": "*bool", "request-retry": "*int", "request-scoped-errors": "[]RequestScopedErrorRule"}
    model = {"name": "string", "alias": "string", "display-name": "string", "max-context-length": "int",
             "is-compat": "bool", "force-mapping": "bool", "thinking": "*registry.ThinkingSupport"}
    roots = {"claude-api-key": ("ClaudeKey", "ClaudeModel", "claude"),
             "codex-api-key": ("CodexKey", "CodexModel", "codex"),
             "gemini-api-key": ("GeminiKey", "GeminiModel", "gemini"),
             "openai-compatibility": ("OpenAICompatibility", "OpenAICompatibilityModel", "openai")}
    structs = {"RequestScopedErrorRule": {"status": "int", "match": "[]string", "match-regexr": "[]string", "action": "string"},
               "registry.ThinkingSupport": {"min": "int", "max": "int", "zero-allowed": "bool", "dynamic-allowed": "bool", "levels": "[]string"},
               "CloakConfig": {"mode": "string", "strict-mode": "bool", "sensitive-words": "[]string", "cache-user-id": "bool"},
               "OpenAICompatibilityAPIKey": {"api-key": "string", "weight": "*int", "proxy-url": "string"}}
    for section, (provider, model_type, _) in roots.items():
        structs[provider] = {**common, "models": "[]" + model_type}
        structs[model_type] = dict(model)
    structs["CodexKey"].update({"websockets": "bool", "alpha-search": "bool", "disable-codex-cloaking": "*bool"})
    structs["CodexModel"]["support-configuration-update"] = "bool"
    structs["ClaudeKey"].update({"fingerprint-profile": "string", "cloak": "*CloakConfig", "rebuild-mid-system-message": "bool",
                                 "native-tool-search": "bool", "experimental-cch-signing": "bool"})
    structs["OpenAICompatibility"].pop("api-key")
    structs["OpenAICompatibility"].update({"name": "string", "api-key-entries": "[]OpenAICompatibilityAPIKey", "disabled": "bool"})
    structs["OpenAICompatibilityModel"].update({"image": "bool", "input-modalities": "[]string", "output-modalities": "[]string", "use-max-completion-tokens": "bool"})
    return {"config_structs": structs,
            "section_fields": {section: sorted(structs[provider]) for section, (provider, _, _) in roots.items()},
            "section_field_types": {section: dict(structs[provider]) for section, (provider, _, _) in roots.items()},
            "model_entry_fields": {kind: sorted(structs[model_type]) for _, model_type, kind in roots.values()},
            "openai_key_entry_fields": sorted(structs["OpenAICompatibilityAPIKey"]),
            "credential_weight_max": 1000000, "proxy_schemes": ["http", "https", "socks5", "socks5h"]}


def write_fixture(folder, schema_version=2, server_schema=None):
    folder.mkdir(parents=True, exist_ok=True)
    binary = folder / "CPA-native.exe"
    binary.write_bytes(BINARY)
    description = {"schema_version": schema_version, "source_repo": "router-for-me/CLIProxyAPI",
                   "source_commit": COMMIT, "capabilities": copy.deepcopy(CAPABILITY),
                   "artifacts": [{"path": binary.name, "sha256": hashlib.sha256(BINARY).hexdigest(),
                                  "os": "windows", "arch": "amd64"}]}
    if schema_version == 2:
        description["server_schema"] = copy.deepcopy(synthetic_server_schema() if server_schema is None else server_schema)
    path = folder / "capabilities.json"
    path.write_text(json.dumps(description), encoding="utf-8")
    return path, binary, description


class RuntimeContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.path, self.binary, self.description = write_fixture(self.base / "runtime", schema_version=1)
        try:
            self.runtime = importlib.import_module("runtime_contracts")
        except ImportError:
            self.fail("runtime_contracts module and verified contract API are required")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(self.runtime.platform, "system", return_value="Windows"))
        self.stack.enter_context(patch.object(self.runtime.platform, "machine", return_value="AMD64"))
        self.stack.enter_context(patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")))

    def load(self):
        return self.runtime.load_verified_contract(self.path)

    def reject(self, description):
        self.path.write_text(json.dumps(description), encoding="utf-8")
        with self.assertRaises(self.runtime.RuntimeContractError) as error:
            self.load()
        self.assertNotIn("synthetic-sensitive-value", str(error.exception))

    def test_verified_contract_records_matching_local_binary(self):
        contract = self.load()
        self.assertEqual(contract.source_commit, COMMIT)
        self.assertEqual(contract.descriptor_path, self.path.resolve())
        self.assertEqual(len(contract.artifacts), 1)
        self.assertEqual(contract.artifacts[0].path, self.binary.resolve())
        self.assertEqual(dict(contract.capabilities["native-responses"]), CAPABILITY["native-responses"])

    def test_invalid_schema_repo_commit_and_capabilities_are_rejected(self):
        changes = [{"schema_version": 2}, {"schema_version": True},
                   {"source_repo": "synthetic-sensitive-value"},
                   {"source_commit": "synthetic-sensitive-value"}, {"capabilities": {}},
                   {"capabilities": {"unknown": {"section": "codex-api-key", "type": "bool"}}},
                   {"capabilities": {"native-responses": {"section": "claude-api-key", "type": "bool"}}},
                   {"capabilities": {"native-responses": {"section": "codex-api-key", "type": "string"}}}]
        for change in changes:
            with self.subTest(change=tuple(change)):
                self.reject({**self.description, **change})

    def test_unsafe_missing_directory_and_non_runtime_artifact_paths_are_rejected(self):
        for value in ("../CPA-native.exe", "..\\CPA-native.exe", "C:\\CPA-native.exe",
                      "/CPA-native.exe", "//server/share/CPA-native.exe", ".", "other.exe", "missing/CPA-native.exe"):
            with self.subTest(path=value):
                changed = copy.deepcopy(self.description)
                changed["artifacts"][0]["path"] = value
                self.reject(changed)
        self.binary.unlink()
        self.binary.mkdir()
        self.reject(self.description)

    def test_hash_missing_binary_and_wrong_platform_are_rejected(self):
        for field, value in (("sha256", "not-a-digest"), ("sha256", "0" * 64),
                             ("os", "linux"), ("arch", "arm64")):
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(self.description)
                changed["artifacts"][0][field] = value
                self.reject(changed)
        self.binary.unlink()
        self.reject(self.description)

    def test_oversized_invalid_and_duplicate_json_is_rejected_without_values(self):
        for raw in ('{"schema_version":', '{"schema_version":1,"schema_version":1}',
                    "synthetic-sensitive-value" * 10000):
            with self.subTest(size=len(raw)):
                self.path.write_text(raw, encoding="utf-8")
                with self.assertRaises(self.runtime.RuntimeContractError) as error:
                    self.load()
                self.assertNotIn("synthetic-sensitive-value", str(error.exception))

    def test_schema_overlay_only_adds_codex_bool_and_preserves_false(self):
        with patch.object(core, "SECTION_FIELDS", copy.deepcopy(core.SECTION_FIELDS)), \
                patch.object(core, "SECTION_FIELD_TYPES", copy.deepcopy(core.SECTION_FIELD_TYPES)), \
                patch.object(core, "CONFIG_STRUCTS", copy.deepcopy(core.CONFIG_STRUCTS)), \
                patch.object(core, "_RUNTIME_SCHEMA_PREVIOUS", None, create=True):
            before = copy.deepcopy(core.SECTION_FIELDS)
            self.runtime.apply_core_schema(core, self.load())
            self.assertIn("native-responses", core.SECTION_FIELDS[core.SECTION_CODEX])
            self.assertEqual(core.SECTION_FIELD_TYPES[core.SECTION_CODEX]["native-responses"], "bool")
            self.assertEqual(core.CONFIG_STRUCTS["CodexKey"]["native-responses"], "bool")
            for section in before:
                if section != core.SECTION_CODEX:
                    self.assertEqual(core.SECTION_FIELDS[section], before[section])
                    with self.assertRaises(core.InjectorError):
                        core._parse_props({"native-responses": False}, section, "fixture")
            self.assertEqual(core._parse_props({"native-responses": False}, core.SECTION_CODEX, "fixture"),
                             {"native-responses": False})
            with self.assertRaises(core.InjectorError):
                core._parse_props({"native-responses": "false"}, core.SECTION_CODEX, "fixture")

    def test_portable_export_is_hash_named_idempotent_and_never_overwrites_conflict(self):
        contract = self.load()
        target = self.base / "portable output"
        paths = self.runtime.export_runtime(contract, target)
        self.assertEqual(paths, [target / ("CPA-native-" + hashlib.sha256(BINARY).hexdigest()[:12] + ".exe")])
        self.assertEqual(paths[0].read_bytes(), BINARY)
        self.assertEqual(self.runtime.export_runtime(contract, target), paths)
        paths[0].write_bytes(b"different existing contents")
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.runtime.export_runtime(contract, target)
        self.assertEqual(paths[0].read_bytes(), b"different existing contents")

    def test_export_and_schema_application_recheck_changed_artifact(self):
        contract = self.load()
        self.binary.write_bytes(b"changed after verification")
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.runtime.export_runtime(contract, self.base / "never-created")
        self.assertFalse((self.base / "never-created").exists())
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.runtime.apply_core_schema(core, contract)

    def test_symlink_escape_is_rejected_at_load_and_after_verification(self):
        outside = self.base / "outside" / "CPA-native.exe"
        outside.parent.mkdir()
        outside.write_bytes(BINARY)
        contract = self.load()
        self.binary.unlink()
        try:
            self.binary.symlink_to(outside)
        except OSError:
            self.skipTest("This Windows account cannot create file symlinks")
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.load()
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.runtime.apply_core_schema(core, contract)
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.runtime.export_runtime(contract, self.base / "never-created")
        self.assertFalse((self.base / "never-created").exists())


class RuntimeTargetSchemaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.path, self.binary, self.description = write_fixture(self.base / "runtime")
        self.runtime = importlib.import_module("runtime_contracts")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(self.runtime.platform, "system", return_value="Windows"))
        self.stack.enter_context(patch.object(self.runtime.platform, "machine", return_value="AMD64"))
        self.stack.enter_context(patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")))

    def load(self):
        return self.runtime.load_verified_contract(self.path)

    def validate(self, document, contract=None):
        return self.runtime.validate_output_schema(core, contract or self.load(), document)

    def test_v2_snapshot_is_immutable_and_does_not_mutate_latest_core_policy(self):
        contract = self.load()
        self.assertEqual(contract.schema_version, 2)
        self.assertIsInstance(contract.server_schema_json, str)
        with self.assertRaises(FrozenInstanceError):
            contract.server_schema_json = "{}"
        self.description["server_schema"]["config_structs"]["CodexKey"]["future-field"] = "bool"
        before = tuple(copy.deepcopy(getattr(core, name)) for name in ("CONFIG_STRUCTS", "SECTION_FIELDS", "SECTION_FIELD_TYPES"))
        self.validate({"port": 8317, "codex-api-key": [{"api-key": "synthetic-key", "native-responses": False,
                        "models": [{"name": "gpt-9.1", "thinking": {"levels": []}}]}]}, contract)
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.validate({"codex-api-key": [{"future-field": True}]}, contract)
        self.assertEqual(before, tuple(getattr(core, name) for name in ("CONFIG_STRUCTS", "SECTION_FIELDS", "SECTION_FIELD_TYPES")))

    def test_missing_target_schema_rejects_generation_but_preserves_v1_read_only_api(self):
        path, _, _ = write_fixture(self.base / "legacy", schema_version=1)
        contract = self.runtime.load_verified_contract(path)
        self.assertEqual(contract.schema_version, 1)
        self.assertIsNone(contract.server_schema_json)
        self.assertTrue(self.runtime.export_runtime(contract, self.base / "legacy-copy"))
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.validate({"codex-api-key": [{"api-key": "synthetic-sensitive-value"}]}, contract)

    def test_partial_inconsistent_and_unresolved_target_schemas_are_rejected(self):
        variants = []
        for key in synthetic_server_schema():
            value = synthetic_server_schema()
            value.pop(key)
            variants.append(value)
        for mutate in (
            lambda s: s["config_structs"].pop("CodexModel"),
            lambda s: s["config_structs"]["registry.ThinkingSupport"].update({"levels": "MissingType"}),
            lambda s: s["section_field_types"]["codex-api-key"].update({"priority": "string"}),
            lambda s: s["section_fields"]["codex-api-key"].append("future-field"),
            lambda s: s["model_entry_fields"]["codex"].append("future-field"),
            lambda s: s["openai_key_entry_fields"].append("future-field"),
            lambda s: s.update(credential_weight_max=True),
            lambda s: s.update(proxy_schemes=[]),
        ):
            value = synthetic_server_schema()
            mutate(value)
            variants.append(value)
        for value in variants:
            with self.subTest(index=variants.index(value)):
                self.description["server_schema"] = value
                self.path.write_text(json.dumps(self.description), encoding="utf-8")
                with self.assertRaises(self.runtime.RuntimeContractError):
                    self.load()

    def test_only_reachable_struct_closure_is_required_and_flexible_maps_are_supported(self):
        schema = self.description["server_schema"]
        schema["config_structs"]["Config"] = {"unrelated-sdk": "external.UnavailableSDKType"}
        schema["config_structs"]["CodexKey"]["parameters"] = "map[string]interface{}"
        schema["section_fields"]["codex-api-key"].append("parameters")
        schema["section_field_types"]["codex-api-key"]["parameters"] = "map[string]interface{}"
        self.path.write_text(json.dumps(self.description), encoding="utf-8")
        self.validate({"codex-api-key": [{"parameters": {"arbitrary": {"nested": [False, None, 0]}}}]})

    def test_emitted_fields_types_nested_models_keys_and_target_limits_are_strict(self):
        documents = [
            {"codex-api-key": [{"future-schema-coherence-bool": True}]},
            {"codex-api-key": [{"priority": "synthetic-sensitive-value"}]},
            {"claude-api-key": [{"cloak": {"future-field": True}}]},
            {"codex-api-key": [{"models": [{"name": "gpt-9.1", "future-field": False}]}]},
            {"codex-api-key": [{"models": [{"name": "gpt-9.1", "thinking": {"levels": False}}]}]},
            {"openai-compatibility": [{"api-key-entries": [{"api-key": "synthetic-sensitive-value", "future-field": True}]}]},
            {"codex-api-key": [{"weight": 1000001}]},
            {"openai-compatibility": [{"api-key-entries": [{"weight": 1000001}]}]},
            {"codex-api-key": [{"proxy-url": "future://synthetic-sensitive-value"}]},
            {"codex-api-key": [{"native-responses": "false"}]},
        ]
        for document in documents:
            with self.subTest(index=documents.index(document)):
                with self.assertRaises(self.runtime.RuntimeContractError) as error:
                    self.validate(document)
                self.assertNotIn("synthetic-sensitive-value", str(error.exception))

    def test_go_invalid_proxy_percent_escapes_are_rejected_without_private_values(self):
        for section in ('claude-api-key', 'codex-api-key', 'gemini-api-key'):
            for escape in ('%', '%z', '%zz'):
                for proxy in ('http://user:private-proxy' + escape + '@proxy.invalid:8080',
                              'http://proxy.invalid:8080/ignored' + escape,
                              'http://proxy.invalid:8080#ignored' + escape):
                    with self.subTest(section=section, escape=escape, fragment='#' in proxy):
                        with self.assertRaises(self.runtime.RuntimeContractError) as error:
                            self.validate({section: [{'proxy-url': proxy}]})
                        self.assertNotIn('private-proxy', str(error.exception))
                        self.assertNotIn(proxy, str(error.exception))

    def test_go_valid_proxy_escapes_and_raw_query_keep_existing_semantics(self):
        values = ('http://user:p%25ss@proxy.invalid:8080',
                  'http://user%3Aadmin:pa:ss@proxy.invalid:8080/ignored%25#part%25',
                  'http://proxy.invalid:8080?ignored=%zz',
                  'http://user:p%25ss@proxy.invalid:8080?ignored=%', 'direct', ' NONE ')
        for section in ('claude-api-key', 'codex-api-key', 'gemini-api-key'):
            for proxy in values:
                document = {section: [{'proxy-url': proxy}]}
                with self.subTest(section=section, query='?' in proxy):
                    self.validate(document)
                    self.assertEqual(document[section][0]['proxy-url'], proxy)

    def test_go_invalid_proxy_authority_cannot_be_emitted(self):
        values = ('http://proxy%41.invalid:8080', 'http://user:pa|ss@proxy.invalid:8080',
                  'http://proxy|name.invalid:8080', 'http://proxy^name.invalid:8080',
                  'http://proxy name.invalid:8080', 'http://pro\txy.invalid:8080',
                  'http://proxy.invalid:8080?ignored=\tstill', 'http://[fe80::1%25eth%0a]:8080')
        for section in ('claude-api-key', 'codex-api-key', 'gemini-api-key'):
            for proxy in values:
                with self.subTest(section=section, index=values.index(proxy)):
                    with self.assertRaises(self.runtime.RuntimeContractError) as error:
                        self.validate({section: [{'proxy-url': proxy}]})
                    self.assertNotIn(proxy, str(error.exception))

    def test_go_valid_proxy_authority_is_preserved_without_normalization(self):
        values = ('http://proxy%25name.invalid:8080', 'http://proxy%C3%A9.invalid:8080',
                  'http://user:pa@ss@proxy.invalid:8080', 'http://user:p%7Css@proxy.invalid:8080',
                  'http://[fe80::1%25eth0]:8080',
                  'http://[::ffff:192.0.2.1]:8080', 'http://proxy!$&\'()*+,;=<>"_~.invalid:8080')
        for section in ('claude-api-key', 'codex-api-key', 'gemini-api-key'):
            for proxy in values:
                document = {section: [{'proxy-url': proxy}]}
                with self.subTest(section=section, index=values.index(proxy)):
                    self.validate(document)
                    self.assertEqual(document[section][0]['proxy-url'], proxy)

    def test_global_openai_entry_and_child_proxy_values_share_semantic_validation(self):
        for proxy in ('http://user:%zz@proxy.invalid:8080', 'http://proxy%41.invalid:8080',
                      'http://user:pa|ss@proxy.invalid:8080', 'http://proxy.invalid:65536', False):
            documents = ({'proxy-url': proxy}, {'openai-compatibility': [{'proxy-url': proxy}]},
                {'openai-compatibility': [{'api-key-entries': [{'api-key': 'synthetic', 'proxy-url': proxy}]}]})
            for index, document in enumerate(documents):
                with self.subTest(location=index, proxy_type=type(proxy).__name__):
                    with self.assertRaises(self.runtime.RuntimeContractError):
                        self.validate(document)

    def test_valid_proxy_values_are_preserved_at_all_route_locations(self):
        for proxy in ('http://user:p%25ss@proxy.invalid:8080', 'http://proxy.invalid:8080?raw=%zz',
                      'http://user:pa@ss@proxy.invalid:8080', 'http://[fe80::1%25eth0]:8080',
                      'direct', ' NONE ', ''):
            document = {'proxy-url': proxy, 'openai-compatibility': [{'proxy-url': proxy,
                'api-key-entries': [{'api-key': 'synthetic', 'proxy-url': proxy}]}]}
            original = copy.deepcopy(document)
            with self.subTest(proxy=proxy):
                self.validate(document)
                self.assertEqual(document, original)
        self.validate({'payload': {'proxy-url': 'http://proxy%41.invalid'},
                       'claude-api-key': [{'headers': {'proxy-url': 'http://proxy%41.invalid'}}]})

    def test_reverify_checks_schema_before_export_and_unused_latest_fields_do_not_block(self):
        contract = self.load()
        malformed = replace(contract, server_schema_json='{"config_structs":{}}')
        with self.assertRaises(self.runtime.RuntimeContractError):
            self.runtime.export_runtime(malformed, self.base / "never-written")
        self.assertFalse((self.base / "never-written").exists())
        with patch.object(core, "SECTION_FIELDS", {**core.SECTION_FIELDS, core.SECTION_CODEX: {"future-field"}}), \
                patch.object(core, "CONFIG_STRUCTS", {"CodexKey": {"future-field": "bool"}}):
            self.validate({"codex-api-key": [{"models": [{"name": "gpt-10.1"}]}]}, contract)


class RuntimeMainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.path, self.binary, self.description = write_fixture(self.base / "runtime")
        self.config = self.base / "source.yaml"
        self.accounts = self.base / "accounts.txt"
        self.output = self.base / "output" / "config.yaml"
        self.accounts.write_text("https://fixture.invalid/team,synthetic-key,codex\n", encoding="utf-8")
        self.sites = self.base / "sites.yaml"
        self.sites.write_text(yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
            "codex-api-key": {"props": {"native-responses": False}, "mode": "replace", "models": ["gpt-9.1"]}}}]}),
                              encoding="utf-8")
        self.config.write_text("port: 8317\n", encoding="utf-8")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name in ("SECTION_FIELDS", "SECTION_FIELD_TYPES", "CONFIG_STRUCTS", "SITE_SECTIONS",
                     "ACTIVE_CATALOG", "MODEL_ENTRY_FIELDS_BY_SECTION", "MODEL_ENTRY_FIELD_TYPES_BY_SECTION"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        self.stack.enter_context(patch.object(core, "_RUNTIME_SCHEMA_PREVIOUS", None, create=True))
        self.stack.enter_context(patch.object(core, "program_dir", return_value=str(self.base)))
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value={}))
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=MODELS))
        self.stack.enter_context(patch.object(core, "log"))
        self.stack.enter_context(patch.object(core, "warn"))
        self.stack.enter_context(patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")))
        self.stack.enter_context(patch.object(core.urllib.request, "urlopen", side_effect=AssertionError("network forbidden")))

    def run_main(self, *extra, sites=True, contracts=False):
        args = ["--config", str(self.config), "--accounts", str(self.accounts), "--out", str(self.output),
                "--offline", "--no-vendor-sources"]
        if not contracts:
            args.append("--no-contracts")
        args.extend(["--sites", str(self.sites)] if sites else ["--no-sites"])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, [*args, *extra])

    def test_explicit_contract_preview_accepts_false_without_writing(self):
        before = self.config.read_bytes()
        self.assertEqual(self.run_main("--runtime-contract", str(self.path), "--dry-run"), 0)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertFalse(self.output.parent.exists())
        self.assertCountEqual(self.path.parent.iterdir(), [self.binary, self.path])

    def test_frozen_fallback_resolves_binary_relative_to_bundled_descriptor(self):
        bundle = self.base / "bundle"
        bundled, binary, _ = write_fixture(bundle / "runtime")
        self.path.unlink()
        with patch.object(sys, "frozen", True, create=True), patch.object(sys, "_MEIPASS", str(bundle), create=True):
            self.assertEqual(self.run_main("--dry-run"), 0)
        self.assertTrue(binary.is_file())
        self.assertTrue(bundled.is_file())
        self.assertFalse(self.output.exists())

    def test_bad_explicit_contract_never_falls_back_to_valid_default(self):
        missing = self.base / "missing.json"
        with self.assertRaises(core.InjectorError):
            self.run_main("--runtime-contract", str(missing), "--dry-run")
        self.assertFalse(self.output.exists())

    def test_runtime_overlay_is_removed_before_next_main_without_contract(self):
        self.assertEqual(self.run_main("--dry-run"), 0)
        self.path.unlink()
        with self.assertRaises(core.InjectorError):
            self.run_main("--dry-run")
        self.assertFalse(self.output.exists())

    def test_missing_contract_rejects_native_flag_in_input_config(self):
        self.path.unlink()
        self.config.write_text('port: 8317\ncodex-api-key:\n  - api-key: "synthetic-key"\n'
                               '    base-url: https://fixture.invalid/team/v1\n    native-responses: false\n',
                               encoding="utf-8")
        with self.assertRaises(core.InjectorError):
            self.run_main("--dry-run", sites=False)

    def test_write_preserves_explicit_false_with_verified_contract(self):
        self.assertEqual(self.run_main("--runtime-contract", str(self.path)), 0)
        generated = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertIs(generated["codex-api-key"][0]["native-responses"], False)

    def test_public_or_previous_schema_cannot_authorize_native_flag(self):
        self.path.unlink()
        core.SECTION_FIELDS[core.SECTION_CODEX].add("native-responses")
        core.SECTION_FIELD_TYPES.setdefault(core.SECTION_CODEX, {})["native-responses"] = "bool"
        core.CONFIG_STRUCTS.setdefault("CodexKey", {})["native-responses"] = "bool"
        with self.assertRaises(core.InjectorError):
            self.run_main("--dry-run")
        self.assertNotIn("native-responses", core.SECTION_FIELDS[core.SECTION_CODEX])
        self.assertFalse(self.output.exists())

    def test_public_source_refresh_cannot_authorize_native_flag(self):
        import contracts
        self.path.unlink()
        public_contract = {
            "section_fields": {core.SECTION_CODEX: core.SECTION_FIELDS[core.SECTION_CODEX] | {"native-responses"}},
            "section_field_types": {core.SECTION_CODEX: {"native-responses": "bool"}},
            "config_structs": {"CodexKey": {"native-responses": "bool"}}}
        clients = SimpleNamespace(refresh_client_contracts=lambda *args, **kwargs: {})
        with patch.object(contracts, "fetch_sources", return_value=({}, "synthetic-source")), \
                patch.object(contracts, "parse_contracts", return_value=public_contract), \
                patch.object(core, "_client_contracts_module", return_value=clients):
            with self.assertRaises(core.InjectorError):
                self.run_main("--dry-run", contracts=True)
        self.assertNotIn("native-responses", core.SECTION_FIELDS[core.SECTION_CODEX])
        self.assertFalse(self.output.exists())

    def test_bad_default_contract_and_tampered_binary_reject_without_writing(self):
        for corrupt in ("descriptor", "binary"):
            with self.subTest(corrupt=corrupt):
                self.path, self.binary, self.description = write_fixture(self.path.parent)
                if corrupt == "descriptor":
                    self.path.write_text('{"schema_version":', encoding="utf-8")
                else:
                    self.binary.write_bytes(b"tampered synthetic artifact")
                with self.assertRaises(core.InjectorError):
                    self.run_main("--dry-run")
                self.assertFalse(self.output.exists())

    def test_failed_explicit_contract_clears_previous_overlay(self):
        self.assertEqual(self.run_main("--dry-run"), 0)
        with self.assertRaises(core.InjectorError):
            self.run_main("--runtime-contract", str(self.base / "missing.json"), "--dry-run")
        self.assertNotIn("native-responses", core.SECTION_FIELDS[core.SECTION_CODEX])

    def test_runtime_contract_and_binary_paths_cannot_collide_with_data_or_caches(self):
        before = self.config.read_bytes()
        for path in (self.config, self.accounts, self.output, self.base / "models-cache.json"):
            with self.subTest(path=path.name), self.assertRaises(core.InjectorError):
                self.run_main("--runtime-contract", str(path), "--dry-run", sites=False)
        for option in ("--catalog-cache", "--contract-cache", "--out"):
            with self.subTest(option=option), self.assertRaises(core.InjectorError):
                self.run_main(option, str(self.path), "--dry-run", sites=False)
        with self.assertRaises(core.InjectorError):
            self.run_main("--out", str(self.binary), "--dry-run", sites=False)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.binary.read_bytes(), BINARY)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
