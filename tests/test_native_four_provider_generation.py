"""Four-provider generation uses only verified capabilities; synthetic I/O."""
import copy
import hashlib
import json
import unittest
from probe import ProbeResult
from unittest.mock import patch

from fixture_directories import single_directory_batch, write_directories
import test_native_generation_defaults as common
from test_native_default_provenance import legacy_owned_map


core = common.core
NEW = (("gemini", core.SECTION_GEMINI, "native-gemini", "GeminiKey"),
       ("openai", core.SECTION_OPENAI, "native-openai-chat", "OpenAICompatibility"))
ALL = (("codex", core.SECTION_CODEX, "native-responses", "CodexKey"),
       ("claude", core.SECTION_CLAUDE, "native-messages", "ClaudeKey"), *NEW)
MARKER = "# cpa-injector-native-default v1 "


class FixtureDumper(common.yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


class NativeFourProviderGenerationTests(unittest.TestCase):
    run_main = common.NativeGenerationDefaultsTests.run_main

    def setUp(self):
        common.NativeGenerationDefaultsTests.setUp(self)
        description = json.loads(self.descriptor.read_text(encoding="utf-8"))
        schema = description["server_schema"]
        for _, section, flag, root in ALL:
            description["capabilities"][flag] = {"section": section, "type": "bool"}
            schema["config_structs"][root].update({flag: "bool", "native-header-defaults": "map[string]string"})
            schema["section_fields"][section] = sorted(schema["config_structs"][root])
            schema["section_field_types"][section] = dict(schema["config_structs"][root])
        self.description = description
        self.descriptor.write_text(json.dumps(description), encoding="utf-8")
        self.stack.enter_context(patch.object(core, "SECTION_HEADERS", copy.deepcopy(core.SECTION_HEADERS)))

    def account(self, kind, *keys):
        self.config.write_text("port: 8317\n", encoding="utf-8")
        self.accounts.write_text("".join("https://fixture.invalid/team," + key + "," + kind + "\n"
                                         for key in (keys or ("synthetic-provider-key",))), encoding="utf-8")

    def output_entries(self, section):
        return common.yaml.safe_load(self.output.read_text(encoding="utf-8"))[section]

    def test_website_models_are_scoped_to_the_native_section_in_final_yaml(self):
        for kind, section, wrong_model in (
            ("codex", core.SECTION_CODEX, "deepseek-v4-pro"),
            ("claude", core.SECTION_CLAUDE, "gpt-6.1-sol"),
            ("gemini", core.SECTION_GEMINI, "claude-opus-5"),
        ):
            with self.subTest(kind=kind):
                self.account(kind)
                directory = self.config.with_name("site-models.json")
                directory.write_text(json.dumps({"fixture.invalid": {section: {"complete": True,
                    "source": "https://fixture.invalid/pricing", "fetched_at": "2026-12-04T00:00:01Z", "models": [wrong_model]}}}), encoding="utf8")
                self.assertEqual(self.run_main("--fixture-current-web-page", "--site-inventory", str(directory)), 0)
                entry, = self.output_entries(section)
                self.assertEqual([m["name"] for m in entry["models"]], [core.DISABLED_MODEL_NAME])
                self.assertEqual(entry["weight"], 0)
                self.assertEqual(entry["excluded-models"], ["*"])
                self.assertEqual(entry["api-key"], "synthetic-provider-key")

    def test_website_openai_compatible_entry_keeps_only_three_matrix_families(self):
        self.account("openai")
        models = ["gpt-6.1-sol", "claude-opus-5", "gemini-3.1-pro", "deepseek-v4-pro"]
        directory = self.config.with_name("site-models.json")
        directory.write_text(json.dumps({"fixture.invalid": {core.SECTION_OPENAI: {"complete": True,
            "source": "https://fixture.invalid/pricing", "fetched_at": "2026-12-04T00:00:01Z", "models": models}}}), encoding="utf8")
        self.assertEqual(self.run_main("--fixture-current-web-page", "--site-inventory", str(directory)), 0)
        entry, = self.output_entries(core.SECTION_OPENAI)
        self.assertEqual({m["name"] for m in entry["models"]}, set(models[:3]))
        self.assertNotIn("deepseek-v4-pro", {m["name"] for m in entry["models"]})

    def test_declared_generic_cannot_bypass_named_codex_catalog_floor(self):
        catalog = {"codex-pro": [{"id": name} for name in
                                 ("gpt-6.2-sol", "gpt-6-astra", "gpt-6", "gpt-5.4")]}
        for kind, section in (("codex", core.SECTION_CODEX), ("openai", core.SECTION_OPENAI)):
            with self.subTest(kind=kind):
                self.account(kind)
                # Required entries need evidence from this protocol and credential.
                write_directories(self.config, (section, "https://fixture.invalid/team", "synthetic-provider-key",
                                                ["gpt-5.4", "gpt-6-astra", "gpt-6.2", "gpt-6.1", "gpt-6.0"]))
                declaration = {"mode": "replace", "models": [
                    {"name": name, "required": True} for name in ("gpt-5.4", "gpt-6-astra", "gpt-6.2", "gpt-6.1", "gpt-6.0")]}
                self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid",
                    "sections": {section: declaration}}]}), encoding="utf-8")
                # A new credential needs a real scope in the simulated batch.
                batch = single_directory_batch(self.config, section, "https://fixture.invalid/team",
                                               "synthetic-provider-key")
                with patch.object(core, "fetch_catalog", return_value=catalog):
                    self.assertEqual(self.run_main("--batch-directory-evidence", str(batch), sites=True), 0)
                names = {m["name"] for m in self.output_entries(section)[0]["models"]}
                self.assertEqual(names, {"gpt-6-astra", "gpt-6.2", "gpt-6.1", "gpt-6.0"})

    def test_below_floor_probe_disables_only_its_account_and_host_evidence_cannot_reopen_it(self):
        catalog = {"codex-pro": [{"id": model} for model in
                                 ("gpt-6.2-sol", "gpt-6.1-sol", "gpt-6.0-sol", "gpt-5.6-sol")]}
        self.accounts.write_text("https://active.invalid/v1,synthetic-active,codex\n"
                                 "https://older.invalid/v1,synthetic-older,codex\n", encoding="utf-8")
        reached = {"active.invalid": {"codex": {"gpt-6.2-sol"}},
                   "older.invalid": {"codex": {"gpt-5.6-sol"}}}
        original_build = core.build_plan

        def build_with_probe_evidence(*args, **kwargs):
            core.PROBE_SUCCESS_BY_HOST.update({host: {"codex": True} for host in reached})
            core.PROBE_REACHABLE_BY_HOST.update(reached)
            # Supply credential-bound observations the first time. The two later
            # passes deliberately get only the host summary and must stay closed.
            if not self.output.exists():
                for host, key in (("active.invalid", "synthetic-active"), ("older.invalid", "synthetic-older")):
                    base = "https://" + host + "/v1"
                    core.PROBE_RESULTS.append(ProbeResult(
                        host=host, origin=base, api_key=key, section=core.SECTION_CODEX,
                        attempted=True, http_status=200, models_source=base + "/models",
                        models=sorted(reached[host]["codex"])))
            return original_build(*args, **kwargs)

        with patch.object(core, "fetch_catalog", return_value=catalog), \
                patch.object(core, "build_plan", side_effect=build_with_probe_evidence):
            self.assertEqual(self.run_main(), 0)
            entries = {entry["api-key"]: entry for entry in self.output_entries(core.SECTION_CODEX)}
            self.assertEqual([m["name"] for m in entries["synthetic-active"]["models"]], ["gpt-6.2-sol"])
            older = entries["synthetic-older"]
            self.assertEqual([m["name"] for m in older["models"]], [core.DISABLED_MODEL_NAME])
            self.assertEqual((older["weight"], older["excluded-models"]), (0, ["*"]))
            self.config.write_bytes(self.output.read_bytes())
            reached["older.invalid"]["codex"] = {"gpt-6.1-sol"}
            self.assertEqual(self.run_main("--preserve-unselected", "--no-unsuppress"), 0)
            frozen = next(e for e in self.output_entries(core.SECTION_CODEX) if e["api-key"] == "synthetic-older")
            self.assertEqual((frozen["weight"], frozen["excluded-models"]), (0, ["*"]))
            self.assertEqual(self.run_main("--update-site", "older.invalid"), 0)
        # A host aggregate, even for a selected site, cannot replace an exact receipt.
        still_closed = next(e for e in self.output_entries(core.SECTION_CODEX) if e["api-key"] == "synthetic-older")
        self.assertEqual([m["name"] for m in still_closed["models"]], [core.DISABLED_MODEL_NAME])
        self.assertEqual((still_closed["weight"], still_closed["excluded-models"]), (0, ["*"]))

    def source(self, kind, section, **fields):
        entry = {"base-url": core.normalize_base_url("https://fixture.invalid/team", section), "priority": 2,
                 "models": [{"name": common.MODELS[kind][0], "alias": ""}]}
        if kind == "openai":
            entry.update({"name": "synthetic-provider", "api-key-entries": [{"api-key": "synthetic-provider-key"}]})
        else:
            # Valid user YAML deliberately places api-key last. main must
            # normalize it before the internal api-key-first text merger.
            entry["api-key"] = "synthetic-provider-key"
        entry.update(fields)
        self.config.write_text(common.yaml.dump({"port": 8317, section: [entry]}, Dumper=FixtureDumper, sort_keys=False), encoding="utf-8")

    def test_only_new_type_generates_native_and_delivers_exact_runtime(self):
        for kind, section, flag, _ in NEW:
            with self.subTest(kind=kind):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                item = self.output_entries(section)[0]
                self.assertIs(item[flag], True)
                self.assertEqual(item["headers"], dict(core.SECTION_HEADERS[section]))
                self.assertIn("native-header-defaults", item)
                self.assertNotIn("accept", item["native-header-defaults"])
                self.assertNotIn("accept-encoding", item["native-header-defaults"])
                self.assertTrue(list(self.output.parent.glob("CPA-native-*.exe")))
                self.assertTrue(list(self.output.parent.glob("start-CPA-*.cmd")))
                for key in item.get("api-key-entries") or []:
                    self.assertNotIn(flag, key)
                    self.assertNotIn("native-header-defaults", key)

    def test_old_two_capabilities_cannot_grant_gemini_or_openai_from_future_schema(self):
        description = copy.deepcopy(self.description)
        for _, _, flag, _ in NEW:
            description["capabilities"].pop(flag)
        self.descriptor.write_text(json.dumps(description), encoding="utf-8")
        for kind, section, flag, _ in NEW:
            with self.subTest(kind=kind):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                self.assertNotIn(flag, self.output_entries(section)[0])
                self.assertNotIn("native-header-defaults", self.output_entries(section)[0])

    def test_actual_target_without_map_does_not_manufacture_dependency(self):
        description = copy.deepcopy(self.description)
        for _, section, _, root in NEW:
            description["server_schema"]["config_structs"][root].pop("native-header-defaults")
            description["server_schema"]["section_fields"][section].remove("native-header-defaults")
            description["server_schema"]["section_field_types"][section].pop("native-header-defaults")
        self.descriptor.write_text(json.dumps(description), encoding="utf-8")
        for kind, section, flag, _ in NEW:
            with self.subTest(kind=kind):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                self.assertTrue(self.output_entries(section)[0][flag])
                self.assertNotIn("native-header-defaults", self.output_entries(section)[0])

    def test_explicit_false_current_and_site_override_are_preserved(self):
        for kind, section, flag, _ in NEW:
            with self.subTest(kind=kind):
                self.account(kind)
                self.source(kind, section, **{flag: False})
                self.assertEqual(self.run_main(), 0)
                self.assertIs(self.output_entries(section)[0][flag], False)
                self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
                    section: {"mode": "append", "props": {flag: True, "headers": {}, "native-header-defaults": {}}}}}]}), encoding="utf-8")
                self.assertEqual(self.run_main(sites=True), 0)
                item = self.output_entries(section)[0]
                self.assertIs(item[flag], True)
                self.assertEqual(item["native-header-defaults"], {})

    def test_owned_defaults_migrate_and_manual_identity_headers_survive(self):
        for kind, section, flag, _ in NEW:
            with self.subTest(kind=kind):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                self.config.write_text(legacy_owned_map(self.output.read_text(encoding="utf-8"),
                    {"user-agent": "synthetic-legacy-owned"}), encoding="utf-8")
                baseline = dict(core.SECTION_HEADERS[section])
                baseline["user-agent"] = "synthetic-new-source-client"
                with patch.dict(core.SECTION_HEADERS, {section: tuple(baseline.items())}):
                    self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output_entries(section)[0]["native-header-defaults"], {})
                self.source(kind, section, **{flag: True, "headers": {"user-agent": "synthetic-manual-client"},
                                             "native-header-defaults": {"user-agent": "synthetic-manual-fallback"}})
                self.assertEqual(self.run_main(), 0)
                item = self.output_entries(section)[0]
                self.assertEqual(item["headers"]["user-agent"], "synthetic-manual-client")
                self.assertEqual(item["native-header-defaults"]["user-agent"], "synthetic-manual-fallback")
                self.assertNotIn(MARKER + "user-agent sha256=", self.output.read_text(encoding="utf-8"))

    def test_new_type_output_is_byte_idempotent(self):
        for kind, section, _, _ in NEW:
            with self.subTest(kind=kind):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                before = self.output.read_bytes()
                self.config.write_bytes(before)
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output.read_bytes(), before)

    def test_no_update_existing_preserves_unset_flag_and_existing_owned_map(self):
        for kind, section, flag, _ in NEW:
            with self.subTest(kind=kind):
                self.account(kind)
                self.source(kind, section)
                self.assertEqual(self.run_main("--no-update-existing"), 0)
                self.assertNotIn(flag, self.output_entries(section)[0])
                self.assertEqual(self.run_main(), 0)
                before = self.output_entries(section)[0]["native-header-defaults"]
                self.config.write_bytes(self.output.read_bytes())
                baseline = dict(core.SECTION_HEADERS[section])
                baseline["user-agent"] = "synthetic-new-source-client"
                with patch.dict(core.SECTION_HEADERS, {section: tuple(baseline.items())}):
                    self.assertEqual(self.run_main("--no-update-existing"), 0)
                self.assertEqual(self.output_entries(section)[0]["native-header-defaults"], before)

    def openai_directories(self):
        write_directories(self.config, *((core.SECTION_OPENAI, "https://fixture.invalid/team", key,
                                          common.MODELS["openai"])
                                         for key in ("synthetic-provider-key", "synthetic-new-key")))

    def openai_common_catalogue(self):
        # This case exercises the shared-provider append path. Per-key
        # receipts explicitly select separate groups, even for equal names.
        entry = {"source": "https://fixture.invalid/pricing", "complete": True, "fetched_at": "2026-12-04T00:00:01Z",
                 "models": common.MODELS["openai"]}
        self.config.with_name("site_model_inventory.json").write_text(
            json.dumps({"fixture.invalid": {core.SECTION_OPENAI: entry}}), encoding="utf-8")

    def test_openai_append_keeps_provider_policy_and_all_keys_models(self):
        self.account("openai", "synthetic-provider-key", "synthetic-new-key")
        self.source("openai", core.SECTION_OPENAI, **{"native-openai-chat": False})
        self.openai_common_catalogue()
        self.assertEqual(self.run_main("--fixture-current-web-page"), 0)
        provider = self.output_entries(core.SECTION_OPENAI)[0]
        self.assertIs(provider["native-openai-chat"], False)
        self.assertEqual({entry["api-key"] for entry in provider["api-key-entries"]}, {"synthetic-provider-key", "synthetic-new-key"})
        self.assertEqual({model["name"] for model in provider["models"]}, set(common.MODELS["openai"]))

    def test_openai_provider_identity_does_not_leak_manual_ownership_across_same_url(self):
        self.account("openai")
        self.assertEqual(self.run_main(), 0)
        automatic = legacy_owned_map(self.output.read_text(encoding="utf-8"),
            {"user-agent": "synthetic-legacy-owned-openai"})
        current = common.yaml.safe_load(automatic)[core.SECTION_OPENAI][0]
        manual = copy.deepcopy(current)
        manual["name"] = "synthetic-manual-provider"
        manual["api-key-entries"] = [{"api-key": "synthetic-manual-key"}]
        manual["native-header-defaults"] = {"user-agent": "synthetic-custom-fallback"}
        manual_lines = common.yaml.dump([manual], Dumper=FixtureDumper, sort_keys=False).splitlines()
        manual_lines = ["  " + line for line in manual_lines]
        self.config.write_text(automatic.rstrip() + "\n" + "\n".join(manual_lines) + "\n", encoding="utf-8")
        baseline = dict(core.SECTION_HEADERS[core.SECTION_OPENAI])
        baseline["user-agent"] = "synthetic-updated-openai-default"
        with patch.dict(core.SECTION_HEADERS, {core.SECTION_OPENAI: tuple(baseline.items())}):
            self.assertEqual(self.run_main(), 0)
        providers = {item["name"]: item for item in self.output_entries(core.SECTION_OPENAI)}
        self.assertEqual(providers[current["name"]]["native-header-defaults"], {})
        self.assertEqual(providers[manual["name"]]["native-header-defaults"]["user-agent"], "synthetic-custom-fallback")

    def test_flat_alias_and_anchor_forms_work_through_main_without_duplicating_keys(self):
        for kind, section, _, _ in ALL[:2] + (NEW[0],):
            for shape in ("alias-first", "anchor-last", "folded-first"):
                with self.subTest(kind=kind, shape=shape):
                    self.account(kind)
                    url = core.normalize_base_url("https://fixture.invalid/team", section)
                    if shape == "alias-first":
                        text = "synthetic-source-key: &credential synthetic-provider-key\n" + section + ":\n"
                        text += "  - api-key: *credential # keep alias note\n    base-url: " + url + "\n"
                    elif shape == "anchor-last":
                        text = section + ":\n  - base-url: " + url + "\n"
                        text += "    api-key: &credential synthetic-provider-key # keep anchor note\n"
                        text += "    prefix: *credential # keep reference note\n"
                    else:
                        text = section + ":\n  - api-key: >- # keep folded note\n      synthetic-provider-key\n"
                        text += "    base-url: " + url + "\n"
                    self.config.write_text(text, encoding="utf-8")
                    source = self.config.read_bytes()
                    self.assertEqual(self.run_main(), 0)
                    items = self.output_entries(section)
                    self.assertEqual([item["api-key"] for item in items], ["synthetic-provider-key"])
                    if shape == "anchor-last":
                        # 2.9.2：生成配置不写模型名前缀；原 prefix 行改为注释，行尾说明保留。
                        self.assertNotIn("prefix", items[0])
                    self.assertEqual(self.config.read_bytes(), source)
                    notes = core._yaml_comment_starts(text.splitlines())
                    rendered = self.output.read_text(encoding="utf-8")
                    for row, column in notes.items():
                        self.assertIn(text.splitlines()[row][column:], rendered)

    def test_unsupported_flat_mapping_anchor_preserves_source_and_existing_output(self):
        self.account("gemini")
        text = "gemini-api-key:\n  - &provider\n    base-url: https://fixture.invalid/team\n    api-key: synthetic-provider-key\n"
        self.config.write_text(text, encoding="utf-8")
        self.output.parent.mkdir()
        self.output.write_bytes(b"synthetic-existing-output-sentinel\n")
        with self.assertRaises(core.InjectorError):
            self.run_main()
        self.assertEqual(self.config.read_text(encoding="utf-8"), text)
        self.assertEqual(self.output.read_bytes(), b"synthetic-existing-output-sentinel\n")

    def test_openai_no_update_append_retains_unset_false_and_true_provider_policy(self):
        for flag in (None, False, True):
            with self.subTest(flag=flag):
                self.account("openai", "synthetic-new-key")
                fields = {"headers": {"x-fixture": "retain-manual-header"}, "prefix": "retain-provider-prefix"}
                if flag is not None:
                    fields["native-openai-chat"] = flag
                self.source("openai", core.SECTION_OPENAI, **fields)
                original = common.yaml.safe_load(self.config.read_text(encoding="utf-8"))[core.SECTION_OPENAI][0]
                self.assertEqual(self.run_main("--no-update-existing"), 0)
                provider = self.output_entries(core.SECTION_OPENAI)[0]
                for name, value in original.items():
                    if name == "prefix":
                        # 2.9.2：模型名前缀一律不写，即使 --no-update-existing。
                        self.assertNotIn(name, provider)
                    elif name != "api-key-entries":
                        self.assertEqual(provider[name], value)
                if flag is None:
                    self.assertNotIn("native-openai-chat", provider)
                self.assertNotIn("native-header-defaults", provider)
                self.assertEqual(provider["api-key-entries"], original["api-key-entries"])
                providers = self.output_entries(core.SECTION_OPENAI)
                self.assertEqual(len(providers), 2)
                new = providers[1]
                self.assertEqual(new["api-key-entries"], [{"api-key": "synthetic-new-key", "weight": 0}])
                self.assertTrue(new["disabled"])
                self.assertEqual(new["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
                self.assertEqual(new["priority"], original["priority"])
                self.assertNotIn("x-fixture", new.get("headers", {}))
                for entry in provider["api-key-entries"]:
                    self.assertNotIn("native-openai-chat", entry)
                    self.assertNotIn("native-header-defaults", entry)

    def test_explicit_same_value_default_map_withdraws_automatic_ownership(self):
        for kind, section, flag, _ in NEW:
            with self.subTest(kind=kind):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                before = {"user-agent": dict(core.SECTION_HEADERS[section])["user-agent"]}
                legacy = legacy_owned_map(self.output.read_text(encoding="utf-8"), before)
                self.assertIn(MARKER, legacy)
                self.config.write_text(legacy, encoding="utf-8")
                self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
                    section: {"mode": "append", "props": {flag: True, "native-header-defaults": before}}}}]}), encoding="utf-8")
                self.assertEqual(self.run_main(sites=True), 0)
                self.assertEqual(self.output_entries(section)[0]["native-header-defaults"], before)
                self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))
                self.config.write_bytes(self.output.read_bytes())
                baseline = dict(core.SECTION_HEADERS[section])
                baseline["user-agent"] = "synthetic-later-baseline"
                with patch.dict(core.SECTION_HEADERS, {section: tuple(baseline.items())}):
                    self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output_entries(section)[0]["native-header-defaults"], before)

    def test_openai_empty_and_flow_key_arrays_keep_nested_fields_at_their_own_level(self):
        for keys in ([], [{"api-key": "synthetic-provider-key", "weight": 4, "proxy-url": "http://127.0.0.1:8899"}]):
            with self.subTest(keys=keys):
                self.account("openai", "synthetic-new-key")
                self.source("openai", core.SECTION_OPENAI, **{"api-key-entries": keys})
                lines = self.config.read_text(encoding="utf-8").splitlines()
                if keys:
                    start = next(index for index, line in enumerate(lines) if line.strip() == "api-key-entries:")
                    end = start + 1
                    while end < len(lines) and len(lines[end]) - len(lines[end].lstrip()) > 4:
                        end += 1
                    lines[start:end] = ["    api-key-entries: " + json.dumps(keys) + " # preserve flow-key note"]
                    self.config.write_text("\n".join(lines) + "\n", encoding="utf-8")
                self.openai_common_catalogue()
                self.assertEqual(self.run_main("--fixture-current-web-page"), 0)
                provider = self.output_entries(core.SECTION_OPENAI)[0]
                entries = {entry["api-key"]: entry for entry in provider["api-key-entries"]}
                self.assertEqual(set(entries), {"synthetic-new-key"} | {entry["api-key"] for entry in keys})
                if keys:
                    self.assertEqual(entries["synthetic-provider-key"], keys[0])
                    self.assertIn("# preserve flow-key note", self.output.read_text(encoding="utf-8"))
                for entry in entries.values():
                    self.assertNotIn("native-openai-chat", entry)
                    self.assertNotIn("native-header-defaults", entry)

    def test_openai_native_refresh_keeps_model_key_metadata_and_notes_during_new_site_insertion(self):
        self.account("openai", "synthetic-new-key")
        self.accounts.write_text(self.accounts.read_text(encoding="utf-8")
                                 + "https://second.invalid/team,synthetic-second-key,openai\n", encoding="utf-8")
        model = {"name": common.MODELS["openai"][0], "alias": "fixture-alias", "display-name": "Fixture display",
                 "max-context-length": 54321}
        key = {"api-key": "synthetic-provider-key", "weight": 4, "proxy-url": "http://127.0.0.1:8899"}
        self.source("openai", core.SECTION_OPENAI, **{
            "models": [model], "api-key-entries": [key], "headers": {"x-fixture": "client's # data"},
            "native-openai-chat": True, "native-header-defaults": {"user-agent": "synthetic-manual-client"}})
        text = self.config.read_text(encoding="utf-8")
        text = text.replace("    headers:\n", "    headers: # preserve headers field note\n      # preserve full header note\n")
        text = text.replace("      user-agent: synthetic-manual-client", "      user-agent: synthetic-manual-client # preserve native inline note")
        text += "# preserve last provider note\n"
        self.config.write_text(text, encoding="utf-8")
        self.openai_directories()
        self.assertEqual(self.run_main(), 0)
        providers = self.output_entries(core.SECTION_OPENAI)
        provider = next(item for item in providers if item["name"] == "synthetic-provider")
        self.assertEqual(next(entry for entry in provider["api-key-entries"] if entry["api-key"] == key["api-key"]), key)
        self.assertEqual(provider["models"], [model])
        expected_headers = dict(core.SECTION_HEADERS[core.SECTION_OPENAI])
        expected_headers["x-fixture"] = "client's # data"
        self.assertEqual(provider["headers"], expected_headers)
        self.assertEqual(provider["native-header-defaults"]["user-agent"], "synthetic-manual-client")
        rendered = self.output.read_text(encoding="utf-8")
        for note in ("# preserve headers field note", "# preserve full header note", "# preserve native inline note", "# preserve last provider note"):
            self.assertEqual(rendered.count(note), 1)
        before = self.output.read_bytes()
        self.config.write_bytes(before)
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.output.read_bytes(), before)

    def test_openai_alternate_indent_and_first_header_field_keep_owned_map_migration(self):
        section = core.SECTION_OPENAI
        for sequence_indent in (0, 4):
            with self.subTest(sequence_indent=sequence_indent):
                self.account("openai")
                provider = {"headers": {"x-fixture": "retain-custom"}, "name": "synthetic-provider",
                            "base-url": "https://fixture.invalid/team/v1",
                            "api-key-entries": [{"api-key": "synthetic-provider-key"}],
                            "models": [{"name": common.MODELS["openai"][0], "alias": ""}]}
                lines = common.yaml.dump({section: [provider]}, Dumper=FixtureDumper, sort_keys=False).splitlines()
                delta = sequence_indent - 2
                lines[1:] = [(" " * delta + line if delta >= 0 else line[-delta:]) for line in lines[1:]]
                lines[1] += " # preserve first-field note"
                self.config.write_text("\n".join(lines) + "\n", encoding="utf-8")
                self.assertEqual(self.run_main(), 0)
                generated = self.output_entries(section)[0]
                expected_headers = dict(core.SECTION_HEADERS[section])
                expected_headers["x-fixture"] = "retain-custom"
                self.assertEqual(generated["headers"], expected_headers)
                before = self.output.read_bytes()
                self.config.write_bytes(before)
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output.read_bytes(), before)
                baseline = dict(core.SECTION_HEADERS[section])
                baseline["user-agent"] = "synthetic-updated-alternate-indent"
                self.config.write_text(legacy_owned_map(self.output.read_text(encoding="utf-8"),
                    {"user-agent": "synthetic-owned-alternate-indent"}), encoding="utf-8")
                with patch.dict(core.SECTION_HEADERS, {section: tuple(baseline.items())}):
                    self.assertEqual(self.run_main(), 0)
                generated = self.output_entries(section)[0]
                self.assertEqual(generated["native-header-defaults"], {})
                self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))
                self.assertEqual(self.output.read_text(encoding="utf-8").count("# preserve first-field note"), 1)

    def test_defaults_reset_after_success_and_failure(self):
        self.account("gemini")
        self.assertEqual(self.run_main("--dry-run"), 0)
        for name in ("_NATIVE_RESPONSES_DEFAULT", "_NATIVE_MESSAGES_DEFAULT", "_NATIVE_GEMINI_DEFAULT", "_NATIVE_OPENAI_CHAT_DEFAULT"):
            self.assertFalse(getattr(core, name))
        self.descriptor.write_text("{}", encoding="utf-8")
        with self.assertRaises(core.InjectorError):
            self.run_main("--dry-run")
        for name in ("_NATIVE_RESPONSES_DEFAULT", "_NATIVE_MESSAGES_DEFAULT", "_NATIVE_GEMINI_DEFAULT", "_NATIVE_OPENAI_CHAT_DEFAULT"):
            self.assertFalse(getattr(core, name))


if __name__ == "__main__":
    unittest.main()
