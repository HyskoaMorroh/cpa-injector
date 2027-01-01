"""Generation must fit the selected runtime, even when public facts advance.

Every schema, runtime byte, account and document in this module is synthetic.
The fake runtime is verified/copied by the generator and is never executed.
"""
from fixture_generation import generate_fixture
from fixture_directories import single_directory_batch
import copy
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml
import site_inventory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import contracts
import cpa_account_injector as core
import runtime_contracts as runtime
import test_runtime_contracts as fixtures


FIELD = "coherence-public-option"
SENSITIVE = "synthetic-sensitive-value-never-an-operator-secret"


class RuntimeSchemaGenerationTests(unittest.TestCase):
    setUp_base = fixtures.RuntimeMainTests.setUp

    def setUp(self):
        self.setUp_base()
        self.assertEqual(self.description["schema_version"], 2)
        self.target_schema = copy.deepcopy(self.description["server_schema"])
        self.latest = copy.deepcopy(self.target_schema)
        # apply_contracts mutates these sets in place as public facts refresh.
        for name in ("OPENAI_KEY_ENTRY_FIELDS", "MODEL_ENTRY_FIELDS"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        self.stack.enter_context(patch.object(runtime.platform, "system", return_value="Windows"))
        self.stack.enter_context(patch.object(runtime.platform, "machine", return_value="AMD64"))
        self.accounts.write_text("https://fixture.invalid/team,synthetic-key,codex\n", encoding="utf-8")
        self.declare_props({})

    def set_target(self, schema, *, schema_version=2):
        self.target_schema = copy.deepcopy(schema)
        self.path, self.binary, self.description = fixtures.write_fixture(
            self.path.parent, schema_version=schema_version,
            server_schema=copy.deepcopy(schema) if schema_version == 2 else None)

    def declare_props(self, props):
        document = {"sites": [{"host": "fixture.invalid", "sections": {
            core.SECTION_CODEX: {"mode": "append", "props": props}}}]}
        self.sites.write_text(yaml.safe_dump(document), encoding="utf-8")

    def declare_model(self, metadata):
        self.save_model_evidence(["gpt-9.1"])
        document = {"sites": [{"host": "fixture.invalid", "sections": {
            core.SECTION_CODEX: {"mode": "replace", "models": [{"name": "gpt-9.1", **metadata}]}}}]}
        self.sites.write_text(yaml.safe_dump(document), encoding="utf-8")

    def save_model_evidence(self, model_names):
        base = core.normalize_base_url("https://fixture.invalid/team", core.SECTION_CODEX)
        key = "synthetic-key"
        binding = site_inventory.credential_model_binding(base, key, core.SECTION_CODEX)
        record = {"section": core.SECTION_CODEX, "source": base + "/models",
                  "fetched_at": "2026-12-09T12:00:00+08:00", "complete": True,
                  "models": list(model_names)}
        inventory = {"fixture.invalid": {"site": {"credential_model_lists": {binding: record}}}}
        (self.base / "site_model_inventory.json").write_text(
            json.dumps(inventory), encoding="utf-8")
        # Bind the synthetic input to this batch so the model reaches the selected-runtime gate.
        self.model_batch = single_directory_batch(self.config, core.SECTION_CODEX, base, key)

    def provider_field(self, schema, name, kind):
        fields = schema["section_fields"][core.SECTION_CODEX]
        if name not in fields:
            fields.append(name)
        schema["section_field_types"][core.SECTION_CODEX][name] = kind
        schema["config_structs"]["CodexKey"][name] = kind

    def model_field(self, schema, name, kind):
        if name not in schema["model_entry_fields"]["codex"]:
            schema["model_entry_fields"]["codex"].append(name)
        schema["config_structs"]["CodexModel"][name] = kind

    def key_field(self, schema, name, kind):
        if name not in schema["openai_key_entry_fields"]:
            schema["openai_key_entry_fields"].append(name)
        schema["config_structs"]["OpenAICompatibilityAPIKey"][name] = kind

    def run_main(self, *extra, sites=True, in_place=False, models=None):
        args = ["--config", str(self.config), "--accounts", str(self.accounts),
                "--runtime-contract", str(self.path), "--offline", "--no-vendor-sources"]
        if hasattr(self, "model_batch"):
            args.extend(["--batch-directory-evidence", str(self.model_batch)])
        args.extend(["--in-place"] if in_place else ["--out", str(self.output)])
        args.extend(["--sites", str(self.sites)] if sites else ["--no-sites"])
        clients = SimpleNamespace(refresh_client_contracts=lambda *_args, **_kwargs: {})
        with patch.object(contracts, "fetch_sources", return_value=({}, "synthetic-latest-public-facts")), \
                patch.object(contracts, "parse_contracts", return_value=copy.deepcopy(self.latest)), \
                patch.object(core, "_client_contracts_module", return_value=clients), \
                patch.object(core, "build_plan_models", return_value=copy.deepcopy(models or fixtures.MODELS)), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, [*args, *extra])

    def assert_rejected_before_write(self, *extra, sites=True, in_place=False):
        before = {path: path.read_bytes() for path in (self.config, self.accounts, self.sites)}
        prior_output = self.output.read_bytes() if self.output.exists() else None
        with patch.object(runtime, "validate_output_schema", wraps=runtime.validate_output_schema) as gate:
            with self.assertRaises(core.InjectorError) as error:
                self.run_main(*extra, sites=sites, in_place=in_place)
            self.assertTrue(gate.called, "the request must reach the selected-runtime output gate")
        self.assertNotIn(SENSITIVE, str(error.exception))
        for path, value in before.items():
            self.assertEqual(path.read_bytes(), value)
        if prior_output is None:
            self.assertFalse(self.output.exists())
        else:
            self.assertEqual(self.output.read_bytes(), prior_output)
        self.assertFalse(list(self.base.glob("*.exe")))
        self.assertFalse(list(self.base.glob("start-CPA-*.cmd")))
        self.assertFalse(list(self.base.rglob("*.bak-*")))
        self.assertFalse(list(self.output.parent.glob("*.exe")))
        self.assertFalse(list(self.output.parent.glob("start-CPA-*.cmd")))

    def test_new_public_provider_field_is_rejected_for_older_selected_runtime(self):
        self.provider_field(self.latest, FIELD, "bool")
        self.declare_props({FIELD: True})
        self.assert_rejected_before_write()

    def test_new_public_field_is_also_rejected_during_preview(self):
        self.provider_field(self.latest, FIELD, "bool")
        self.declare_props({FIELD: True})
        self.assert_rejected_before_write("--dry-run")
        self.assertFalse(self.output.parent.exists())

    def test_rejection_precedes_in_place_backup_or_runtime_export(self):
        self.provider_field(self.latest, FIELD, "bool")
        self.declare_props({FIELD: True})
        self.assert_rejected_before_write(in_place=True)

    def test_rejection_keeps_an_existing_output_unchanged(self):
        self.provider_field(self.latest, FIELD, "bool")
        self.declare_props({FIELD: True})
        self.output.parent.mkdir()
        self.output.write_bytes(b"synthetic-existing-output-sentinel")
        self.assert_rejected_before_write()

    def test_changed_public_provider_type_is_validated_against_target_type(self):
        self.provider_field(self.target_schema, FIELD, "string")
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        self.provider_field(self.latest, FIELD, "bool")
        self.declare_props({FIELD: True})
        self.assert_rejected_before_write()

    def test_new_nested_public_field_cannot_hide_inside_a_known_provider_field(self):
        self.provider_field(self.target_schema, "coherence-options", "CoherenceOptions")
        self.target_schema["config_structs"]["CoherenceOptions"] = {"label": "string"}
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        self.latest["config_structs"]["CoherenceOptions"][FIELD] = "bool"
        self.declare_props({"coherence-options": {"label": SENSITIVE, FIELD: True}})
        self.assert_rejected_before_write()

    def test_changed_nested_public_type_is_rejected(self):
        self.provider_field(self.target_schema, "coherence-options", "CoherenceOptions")
        self.target_schema["config_structs"]["CoherenceOptions"] = {FIELD: "string"}
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        self.latest["config_structs"]["CoherenceOptions"][FIELD] = "bool"
        self.declare_props({"coherence-options": {FIELD: True}})
        self.assert_rejected_before_write()

    def test_new_model_metadata_field_is_rejected_for_target_model_struct(self):
        self.model_field(self.latest, "coherence-model-option", "int")
        self.declare_model({"coherence-model-option": 7})
        self.assert_rejected_before_write()

    def test_changed_model_metadata_type_is_rejected(self):
        self.model_field(self.target_schema, "coherence-model-option", "string")
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        self.model_field(self.latest, "coherence-model-option", "int")
        self.declare_model({"coherence-model-option": 7})
        self.assert_rejected_before_write()

    def openai_key_input(self, value):
        self.accounts.write_text("https://fixture.invalid/team/v1,synthetic-key,openai\n", encoding="utf-8")
        self.config.write_text(yaml.safe_dump({"port": 8317, core.SECTION_OPENAI: [{
            "name": "synthetic-openai", "base-url": "https://fixture.invalid/team/v1",
            "api-key-entries": [{"api-key": "synthetic-key", "coherence-key-option": value}],
            "models": [{"name": "gpt-9.1", "alias": ""}]}]}, sort_keys=False), encoding="utf-8")

    def test_new_openai_key_entry_field_is_rejected_even_without_native_codex_entry(self):
        self.key_field(self.latest, "coherence-key-option", "bool")
        self.openai_key_input(True)
        self.assert_rejected_before_write(sites=False)

    def test_changed_openai_key_entry_type_is_rejected(self):
        self.key_field(self.target_schema, "coherence-key-option", "string")
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        self.key_field(self.latest, "coherence-key-option", "bool")
        self.openai_key_input(True)
        self.assert_rejected_before_write(sites=False)

    def test_matching_new_target_schema_can_generate_and_deliver(self):
        self.provider_field(self.target_schema, FIELD, "bool")
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        self.declare_props({FIELD: True})
        self.assertEqual(self.run_main(), 0)
        result = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertIs(result[core.SECTION_CODEX][0][FIELD], True)
        self.assertIs(result[core.SECTION_CODEX][0]["native-responses"], True)
        self.assertEqual(len(list(self.output.parent.glob("CPA-native-*.exe"))), 1)
        self.assertEqual(len(list(self.output.parent.glob("start-CPA-*.cmd"))), 1)

    def test_matching_new_target_nested_schema_accepts_supported_values(self):
        self.provider_field(self.target_schema, "coherence-options", "CoherenceOptions")
        self.target_schema["config_structs"]["CoherenceOptions"] = {"enabled": "bool", "routes": "[]string"}
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        value = {"enabled": True, "routes": ["synthetic-route"]}
        self.declare_props({"coherence-options": value})
        self.assertEqual(self.run_main(), 0)
        result = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertEqual(result[core.SECTION_CODEX][0]["coherence-options"], value)

    def test_matching_new_target_model_metadata_is_preserved(self):
        self.model_field(self.target_schema, "coherence-model-option", "int")
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        self.declare_model({"coherence-model-option": 7})
        self.assertEqual(self.run_main(), 0)
        result = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertEqual(result[core.SECTION_CODEX][0]["models"][0]["coherence-model-option"], 7)

    def test_matching_new_target_openai_key_metadata_is_preserved(self):
        self.key_field(self.target_schema, "coherence-key-option", "bool")
        self.set_target(self.target_schema)
        self.latest = copy.deepcopy(self.target_schema)
        self.openai_key_input(True)
        self.assertEqual(self.run_main(sites=False), 0)
        result = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertIs(result[core.SECTION_OPENAI][0]["api-key-entries"][0]["coherence-key-option"], True)

    def test_unemitted_new_public_fields_do_not_block_existing_output(self):
        self.provider_field(self.latest, FIELD, "bool")
        self.assertEqual(self.run_main(), 0)
        result = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertNotIn(FIELD, result[core.SECTION_CODEX][0])

    def test_model_name_update_without_schema_change_remains_allowed(self):
        models = copy.deepcopy(fixtures.MODELS)
        models["codex"] = ["gpt-9.2", "gpt-9.2-sol"]
        self.save_model_evidence(models["codex"])
        self.assertEqual(self.run_main(models=models), 0)
        result = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertEqual({item["name"] for item in result[core.SECTION_CODEX][0]["models"]}, set(models["codex"]))

    def test_v1_descriptor_cannot_generate_or_preview_without_public_target_schema(self):
        self.set_target(self.target_schema, schema_version=1)
        for extra in ((), ("--dry-run",)):
            with self.subTest(preview=bool(extra)):
                with self.assertRaises(core.InjectorError) as error:
                    self.run_main(*extra)
                self.assertIn("schema", str(error.exception).lower())
                self.assertFalse(self.output.exists())
                self.assertFalse(self.output.parent.exists())


if __name__ == "__main__":
    unittest.main()
