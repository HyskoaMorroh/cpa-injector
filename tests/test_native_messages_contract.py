"""Native Messages capabilities require the exact verified runtime declaration.

Only synthetic schema, binary bytes and temporary files are used here. No
runtime binary is executed and network access is explicitly forbidden.
"""
import copy
from contextlib import ExitStack
from dataclasses import replace
import json
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import runtime_contracts as runtime
from test_runtime_contracts import synthetic_server_schema, write_fixture


RESPONSES = {"section": "codex-api-key", "type": "bool"}
MESSAGES = {"section": "claude-api-key", "type": "bool"}
PRIVATE_FLAGS = {"native-responses", "native-messages"}


def declare_field(schema, section, root, name, kind="bool"):
    schema["config_structs"][root][name] = kind
    schema["section_field_types"][section][name] = kind
    schema["section_fields"][section] = sorted(schema["config_structs"][root])


def isolated_policy():
    schema = synthetic_server_schema()
    return SimpleNamespace(
        SECTION_CODEX="codex-api-key", SECTION_CLAUDE="claude-api-key",
        SECTION_FIELDS={section: set(fields) for section, fields in schema["section_fields"].items()},
        SECTION_FIELD_TYPES=copy.deepcopy(schema["section_field_types"]),
        CONFIG_STRUCTS=copy.deepcopy(schema["config_structs"]),
        _integrity_module=core._integrity_module)


def output_with_flags(*, messages=True, responses=True):
    return {"claude-api-key": [{"api-key": "synthetic-claude-key", "base-url": "https://synthetic.invalid",
                                "models": [{"name": "claude-opus-9-1"}], "native-messages": messages}],
            "codex-api-key": [{"api-key": "synthetic-codex-key", "base-url": "https://synthetic.invalid",
                               "models": [{"name": "gpt-9.1"}], "native-responses": responses}]}


class NativeMessagesContractTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native_messages_contract_")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(runtime.platform, "system", return_value="Windows"))
        self.stack.enter_context(patch.object(runtime.platform, "machine", return_value="AMD64"))
        self.stack.enter_context(patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")))
        self.counter = 0

    def fixture(self, *, messages=False, schema=None, version=2, capabilities=None):
        self.counter += 1
        path, binary, description = write_fixture(self.base / str(self.counter), schema_version=version,
                                                  server_schema=schema)
        if capabilities is not None:
            description["capabilities"] = copy.deepcopy(capabilities)
        elif messages:
            description["capabilities"]["native-messages"] = dict(MESSAGES)
        path.write_text(json.dumps(description), encoding="utf-8")
        return path, binary, description

    def load(self, **kwargs):
        path, _, _ = self.fixture(**kwargs)
        return runtime.load_verified_contract(path)

    def test_old_response_only_descriptor_stays_response_only_and_frozen(self):
        contract = self.load()
        self.assertEqual(dict(contract.capabilities), {"native-responses": RESPONSES})
        self.assertNotIn("native-messages", contract.capabilities)
        with self.assertRaises(TypeError):
            contract.capabilities["native-messages"] = MESSAGES
        with self.assertRaises(TypeError):
            contract.capabilities["native-responses"]["type"] = "string"

    def test_dual_capabilities_are_loaded_and_frozen_as_actually_declared(self):
        contract = self.load(messages=True)
        self.assertEqual(dict(contract.capabilities), {"native-responses": RESPONSES, "native-messages": MESSAGES})
        with self.assertRaises(TypeError):
            contract.capabilities["native-messages"]["section"] = "codex-api-key"

    def test_capabilities_reject_unknown_wrong_section_wrong_type_and_missing_required(self):
        for capabilities in ({}, {"native-messages": MESSAGES},
                             {"native-responses": RESPONSES, "unknown": MESSAGES},
                             {"native-responses": RESPONSES, "native-messages": {"section": "codex-api-key", "type": "bool"}},
                             {"native-responses": RESPONSES, "native-messages": {"section": "claude-api-key", "type": "string"}},
                             {"native-responses": RESPONSES, "native-messages": {**MESSAGES, "extra": True}}):
            with self.subTest(capabilities=list(capabilities)):
                path, _, _ = self.fixture(capabilities=capabilities)
                with self.assertRaises(runtime.RuntimeContractError):
                    runtime.load_verified_contract(path)

    def test_old_response_only_contract_rejects_messages_flag_even_when_false(self):
        contract = self.load()
        for value in (True, False):
            with self.subTest(value=value), self.assertRaises(runtime.RuntimeContractError):
                runtime.validate_output_schema(core, contract, output_with_flags(messages=value))

    def test_public_target_schema_cannot_authorize_undeclared_private_capability(self):
        schema = synthetic_server_schema()
        declare_field(schema, "claude-api-key", "ClaudeKey", "native-messages")
        contract = self.load(schema=schema)
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.validate_output_schema(core, contract, output_with_flags())
        policy = isolated_policy()
        declare_field(schema, "codex-api-key", "CodexKey", "native-messages")
        policy.CONFIG_STRUCTS = schema["config_structs"]
        policy.SECTION_FIELDS = {section: set(fields) for section, fields in schema["section_fields"].items()}
        policy.SECTION_FIELD_TYPES = schema["section_field_types"]
        runtime.apply_core_schema(policy, contract)
        self.assertNotIn("native-messages", policy.SECTION_FIELDS["claude-api-key"])
        self.assertNotIn("native-messages", policy.SECTION_FIELDS["codex-api-key"])

    def test_dual_contract_accepts_both_boolean_values_without_mutating_public_policy(self):
        contract = self.load(messages=True)
        before = copy.deepcopy((core.SECTION_FIELDS, core.SECTION_FIELD_TYPES, core.CONFIG_STRUCTS))
        snapshot = contract.server_schema_json
        for value in (True, False):
            runtime.validate_output_schema(core, contract, output_with_flags(messages=value, responses=value))
        self.assertEqual((core.SECTION_FIELDS, core.SECTION_FIELD_TYPES, core.CONFIG_STRUCTS), before)
        self.assertEqual(contract.server_schema_json, snapshot)

    def test_dual_capability_only_authorizes_assigned_provider_section(self):
        contract = self.load(messages=True)
        for section, field in (("claude-api-key", "native-responses"), ("codex-api-key", "native-messages")):
            document = output_with_flags()
            document[section][0][field] = True
            with self.subTest(section=section), self.assertRaises(runtime.RuntimeContractError):
                runtime.validate_output_schema(core, contract, document)

    def test_private_field_in_wrong_nested_struct_is_withdrawn_before_validation(self):
        schema = synthetic_server_schema()
        schema["config_structs"]["ClaudeModel"]["native-messages"] = "bool"
        schema["model_entry_fields"]["claude"] = sorted(schema["config_structs"]["ClaudeModel"])
        contract = self.load(messages=True, schema=schema)
        document = output_with_flags()
        document["claude-api-key"][0]["models"][0]["native-messages"] = True
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.validate_output_schema(core, contract, document)

    def test_schema_rejects_wrong_private_flag_type_at_any_known_struct(self):
        for section, root, field in (("claude-api-key", "ClaudeKey", "native-messages"),
                                     ("codex-api-key", "CodexKey", "native-responses"),
                                     ("codex-api-key", "CodexKey", "native-messages")):
            schema = synthetic_server_schema()
            declare_field(schema, section, root, field, "string")
            with self.subTest(root=root, field=field), self.assertRaises(runtime.RuntimeContractError):
                runtime.validate_server_schema(schema)

    def test_apply_and_clear_withdraw_all_private_fields_and_restore_public_fields(self):
        policy = isolated_policy()
        before = copy.deepcopy((policy.SECTION_FIELDS, policy.SECTION_FIELD_TYPES, policy.CONFIG_STRUCTS))
        runtime.apply_core_schema(policy, self.load(messages=True))
        self.assertEqual(policy.SECTION_FIELD_TYPES["claude-api-key"]["native-messages"], "bool")
        self.assertEqual(policy.CONFIG_STRUCTS["ClaudeKey"]["native-messages"], "bool")
        self.assertIn("native-responses", policy.SECTION_FIELDS["codex-api-key"])
        runtime.clear_core_schema(policy)
        self.assertEqual((policy.SECTION_FIELDS, policy.SECTION_FIELD_TYPES, policy.CONFIG_STRUCTS), before)
        runtime.clear_core_schema(policy)
        self.assertEqual((policy.SECTION_FIELDS, policy.SECTION_FIELD_TYPES, policy.CONFIG_STRUCTS), before)

    def test_switching_dual_to_old_contract_does_not_leak_messages_capability(self):
        policy = isolated_policy()
        runtime.apply_core_schema(policy, self.load(messages=True))
        runtime.apply_core_schema(policy, self.load())
        self.assertIn("native-responses", policy.SECTION_FIELDS["codex-api-key"])
        self.assertNotIn("native-messages", policy.SECTION_FIELDS["claude-api-key"])
        self.assertNotIn("native-messages", policy.CONFIG_STRUCTS["ClaudeKey"])

    def test_legacy_dual_contract_can_be_inspected_applied_and_exported_but_not_generate(self):
        contract = self.load(messages=True, version=1)
        policy = isolated_policy()
        runtime.apply_core_schema(policy, contract)
        self.assertIn("native-messages", policy.SECTION_FIELDS["claude-api-key"])
        self.assertTrue(runtime.export_runtime(contract, self.base / "export"))
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.validate_output_schema(core, contract, output_with_flags())

    def test_reverify_rejects_forged_or_malformed_capability_declarations(self):
        contract = self.load(messages=True)
        for capabilities in ({"native-responses": RESPONSES, "native-messages": {"section": "codex-api-key", "type": "bool"}},
                             {"native-messages": MESSAGES}, None):
            forged = replace(contract, capabilities=capabilities)
            with self.subTest(capabilities=type(capabilities).__name__), self.assertRaises(runtime.RuntimeContractError):
                runtime.apply_core_schema(isolated_policy(), forged)


    def test_header_defaults_require_both_messages_capability_and_actual_target_field(self):
        schema = synthetic_server_schema()
        declare_field(schema, "claude-api-key", "ClaudeKey", "native-header-defaults", "map[string]string")
        document = output_with_flags()
        document["claude-api-key"][0]["native-header-defaults"] = {"User-Agent": "synthetic-default"}
        for capable, target in ((False, schema), (True, synthetic_server_schema())):
            contract = self.load(messages=capable, schema=target)
            policy = isolated_policy()
            runtime.apply_core_schema(policy, contract)
            self.assertNotIn("native-header-defaults", policy.SECTION_FIELDS["claude-api-key"])
            with self.assertRaises(runtime.RuntimeContractError):
                runtime.validate_output_schema(policy, contract, document)
        contract = self.load(messages=True, schema=schema)
        policy = isolated_policy()
        runtime.apply_core_schema(policy, contract)
        self.assertIn("native-header-defaults", policy.SECTION_FIELDS["claude-api-key"])
        runtime.validate_output_schema(policy, contract, document)
        runtime.clear_core_schema(policy)
        self.assertNotIn("native-header-defaults", policy.SECTION_FIELDS["claude-api-key"])

    def test_header_defaults_invalid_type_and_sensitive_or_framing_headers_fail(self):
        schema = synthetic_server_schema()
        declare_field(schema, "claude-api-key", "ClaudeKey", "native-header-defaults", "string")
        with self.assertRaises(runtime.RuntimeContractError):
            self.load(messages=True, schema=schema)
        declare_field(schema, "claude-api-key", "ClaudeKey", "native-header-defaults", "map[string]string")
        contract = self.load(messages=True, schema=schema)
        for defaults in ({"Authorization": "synthetic-sensitive-value"}, {"Cookie": "synthetic-sensitive-value"},
                         {"x-claude-code-session-id": "$X-Claude-Code-Session-Id"},
                         {"Content-Length": "5"}, {"Content-Encoding": "gzip"}, {"bad name": "synthetic-sensitive-value"},
                         {"X-Valid": "synthetic-sensitive-value\r\ninvalid"}):
            document = output_with_flags()
            document["claude-api-key"][0]["native-header-defaults"] = defaults
            with self.subTest(names=list(defaults)), self.assertRaises(runtime.RuntimeContractError) as error:
                runtime.validate_output_schema(isolated_policy(), contract, document)
            self.assertNotIn("synthetic-sensitive-value", str(error.exception))


if __name__ == "__main__":
    unittest.main()
