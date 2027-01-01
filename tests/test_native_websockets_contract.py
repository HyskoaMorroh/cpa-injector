"""Native WS declarations require exact synthetic runtime dependencies.

No operator configuration is read and the synthetic runtime is never executed.
"""
import copy
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import runtime_contracts as runtime
import test_runtime_contracts as fixtures


FLAG = "native-websockets"
ROUTE_FIELD = "native-websocket-route"
ROUTE_TYPE = "NativeWebsocketRouteConfig"
GRANT_TYPE = "NativeWebsocketGrant"
DEPENDENCIES = {
    ROUTE_TYPE: {"id": "string", "mode": "string", "grants": "[]" + GRANT_TYPE},
    GRANT_TYPE: {"provider": "string", "principal-sha256": "string", "allow-opaque": "bool"},
}


def websocket_schema():
    schema = fixtures.synthetic_server_schema()
    schema["config_structs"].update(copy.deepcopy(DEPENDENCIES))
    fields = schema["config_structs"]["CodexKey"]
    fields.update({FLAG: "bool", ROUTE_FIELD: "*" + ROUTE_TYPE})
    schema["section_fields"][core.SECTION_CODEX] = sorted(fields)
    schema["section_field_types"][core.SECTION_CODEX] = dict(fields)
    return schema


class NativeWebsocketContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.path, self.binary, self.description = fixtures.write_fixture(
            self.base / "runtime", server_schema=websocket_schema())
        self.description["capabilities"][FLAG] = {"section": core.SECTION_CODEX, "type": "bool"}
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name in ("SECTION_FIELDS", "SECTION_FIELD_TYPES", "CONFIG_STRUCTS"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        self.stack.enter_context(patch.object(core, "_RUNTIME_SCHEMA_PREVIOUS", None, create=True))
        self.stack.enter_context(patch.object(runtime.platform, "system", return_value="Windows"))
        self.stack.enter_context(patch.object(runtime.platform, "machine", return_value="AMD64"))

    def load(self, description=None):
        self.path.write_text(json.dumps(description or self.description), encoding="utf-8")
        return runtime.load_verified_contract(self.path)

    def test_actual_v2_schema_grants_route_and_nested_types(self):
        runtime.apply_core_schema(core, self.load())
        self.assertEqual(core.SECTION_FIELD_TYPES[core.SECTION_CODEX][FLAG], "bool")
        self.assertEqual(core.SECTION_FIELD_TYPES[core.SECTION_CODEX][ROUTE_FIELD], "*" + ROUTE_TYPE)
        for name, fields in DEPENDENCIES.items():
            self.assertEqual(core.CONFIG_STRUCTS[name], fields)
        runtime.clear_core_schema(core)
        self.assertNotIn(FLAG, core.SECTION_FIELDS[core.SECTION_CODEX])
        self.assertNotIn(ROUTE_FIELD, core.SECTION_FIELDS[core.SECTION_CODEX])
        self.assertTrue(all(name not in core.CONFIG_STRUCTS for name in DEPENDENCIES))

    def test_legacy_descriptor_cannot_grant_websockets(self):
        description = copy.deepcopy(self.description)
        description["schema_version"] = 1
        description.pop("server_schema")
        with self.assertRaises(runtime.RuntimeContractError):
            self.load(description)

    def test_missing_or_wrong_dependency_rejects_ws_capability(self):
        for owner, field in (("CodexKey", FLAG), ("CodexKey", ROUTE_FIELD),
                             (ROUTE_TYPE, "id"), (ROUTE_TYPE, "mode"), (ROUTE_TYPE, "grants"),
                             (GRANT_TYPE, "provider"), (GRANT_TYPE, "principal-sha256"),
                             (GRANT_TYPE, "allow-opaque")):
            for wrong in (False, True):
                with self.subTest(owner=owner, field=field, wrong_type=wrong):
                    description = copy.deepcopy(self.description)
                    schema = description["server_schema"]
                    if wrong:
                        schema["config_structs"][owner][field] = "interface{}"
                    else:
                        schema["config_structs"][owner].pop(field)
                    root = schema["config_structs"]["CodexKey"]
                    schema["section_fields"][core.SECTION_CODEX] = sorted(root)
                    schema["section_field_types"][core.SECTION_CODEX] = dict(root)
                    with self.assertRaises(runtime.RuntimeContractError):
                        self.load(description)

    def test_future_public_schema_cannot_grant_private_ws_policy(self):
        description = copy.deepcopy(self.description)
        description["capabilities"].pop(FLAG)
        schema = description["server_schema"]
        core.CONFIG_STRUCTS = copy.deepcopy(schema["config_structs"])
        core.SECTION_FIELDS = {s: set(v) for s, v in schema["section_fields"].items()}
        core.SECTION_FIELD_TYPES = copy.deepcopy(schema["section_field_types"])
        core.CONFIG_STRUCTS["Unrelated"] = {FLAG: "bool", ROUTE_FIELD: "*" + ROUTE_TYPE, "kept": "string"}
        runtime.apply_core_schema(core, self.load(description))
        self.assertNotIn(FLAG, core.SECTION_FIELDS[core.SECTION_CODEX])
        self.assertNotIn(ROUTE_FIELD, core.SECTION_FIELD_TYPES[core.SECTION_CODEX])
        self.assertEqual(core.CONFIG_STRUCTS["Unrelated"], {"kept": "string"})
        self.assertTrue(all(name not in core.CONFIG_STRUCTS for name in DEPENDENCIES))

    def test_output_cannot_use_ws_on_old_capability_despite_future_schema(self):
        description = copy.deepcopy(self.description)
        description["capabilities"].pop(FLAG)
        document = {core.SECTION_CODEX: [{"api-key": "synthetic-upstream-key",
                     "base-url": "https://fixture.invalid/v1", FLAG: True,
                     ROUTE_FIELD: {"id": "synthetic_route_id_000001", "mode": "auto", "grants": []}}]}
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.validate_output_schema(core, self.load(description), document)


if __name__ == "__main__":
    unittest.main()
