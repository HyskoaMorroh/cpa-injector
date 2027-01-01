"""Native generation defaults use only the verified runtime for this invocation.

All credentials, metadata, runtime bytes and paths here are synthetic. The
runtime fixture is verified and copied, but is never executed.
"""
from fixture_generation import generate_fixture
import copy
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import hashlib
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
import config_integrity as integrity
import runtime_contracts
from test_runtime_contracts import synthetic_server_schema


MODELS = {"claude": ["claude-opus-9-1"], "codex": ["gpt-9.1"],
          "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"]}
BINARY = b"synthetic native generation runtime; never executed\x00"
ABSENT = object()


class NativeGenerationDefaultsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.config = self.base / "source.yaml"
        self.accounts = self.base / "accounts.txt"
        self.output = self.base / "output" / "config.yaml"
        self.sites = self.base / "sites.yaml"
        self.descriptor = self.base / "runtime" / "capabilities.json"
        self.binary = self.descriptor.with_name("CPA-native.exe")
        self.descriptor.parent.mkdir()
        self.binary.write_bytes(BINARY)
        self.descriptor.write_text(json.dumps({
            "schema_version": 2, "source_repo": "router-for-me/CLIProxyAPI",
            "source_commit": "1" * 40,
            "capabilities": {"native-responses": {"section": "codex-api-key", "type": "bool"}},
            "server_schema": synthetic_server_schema(),
            "artifacts": [{"path": "CPA-native.exe", "sha256": hashlib.sha256(BINARY).hexdigest(),
                           "os": "windows", "arch": "amd64"}],
        }), encoding="utf-8")
        self.config.write_text("port: 8317\n", encoding="utf-8")
        self.accounts.write_text("https://fixture.invalid/team,synthetic-new-key,codex\n", encoding="utf-8")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name in ("SECTION_FIELDS", "SECTION_FIELD_TYPES", "CONFIG_STRUCTS", "SITE_SECTIONS",
                     "ACTIVE_CATALOG", "MODEL_ENTRY_FIELDS_BY_SECTION", "MODEL_ENTRY_FIELD_TYPES_BY_SECTION"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        self.stack.enter_context(patch.object(core, "_RUNTIME_SCHEMA_PREVIOUS", None, create=True))
        self.stack.enter_context(patch.object(core, "_NATIVE_RESPONSES_DEFAULT", False, create=True))
        self.stack.enter_context(patch.object(core, "program_dir", return_value=str(self.base)))
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value={}))
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)))
        self.stack.enter_context(patch.object(core, "log"))
        self.stack.enter_context(patch.object(core, "warn"))
        self.stack.enter_context(patch.object(runtime_contracts.platform, "system", return_value="Windows"))
        self.stack.enter_context(patch.object(runtime_contracts.platform, "machine", return_value="AMD64"))
        for target, name in ((socket, "create_connection"), (socket.socket, "connect"),
                             (core.urllib.request, "urlopen")):
            self.stack.enter_context(patch.object(target, name, side_effect=AssertionError("network forbidden")))

    def run_main(self, *extra, sites=False, contracts=False):
        args = ["--config", str(self.config), "--accounts", str(self.accounts), "--out", str(self.output),
                "--offline", "--no-vendor-sources"]
        if not contracts:
            args.append("--no-contracts")
        args.extend(["--sites", str(self.sites)] if sites else ["--no-sites"])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, [*args, *extra])

    def generated(self, section=core.SECTION_CODEX):
        return yaml.safe_load(self.output.read_text(encoding="utf-8"))[section]

    def write_sites(self, props=None, key_props=None):
        section = {"mode": "append", "props": props or {}, "key-props": key_props or {}}
        self.sites.write_text(yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
            core.SECTION_CODEX: section}}]}), encoding="utf-8")

    def write_existing(self, flag=ABSENT, key="synthetic-old-key", props=None):
        body = core.render_entry(core.SECTION_CODEX, key, "https://fixture.invalid/team/v1", 0,
                                 MODELS["codex"], "fixture-stamp", "fixture", props=props)
        if flag is not ABSENT:
            body.append("    native-responses: " + ("true" if flag else "false"))
        self.config.write_text("port: 8317\ncodex-api-key:\n" + "\n".join(body) + "\n", encoding="utf-8")

    def assert_no_implicit_native_outside_main(self):
        # Schema application is deliberately independent of generation policy.
        body = core.render_entry(core.SECTION_CODEX, "synthetic-render-key", "https://fixture.invalid/v1",
                                 0, MODELS["codex"], "fixture", "fixture")
        self.assertNotIn("native-responses", yaml.safe_load("\n".join(body))[0])

    def test_valid_default_contract_enables_new_codex_keys_for_arbitrary_urls_and_deploys(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-new-key,codex\n"
                                 "https://second.invalid/tenant,synthetic-other-key,codex\n", encoding="utf-8")
        with patch("subprocess.Popen", side_effect=AssertionError("binary must never execute")):
            self.assertEqual(self.run_main(), 0)
        entries = self.generated()
        self.assertEqual(len(entries), 2)
        self.assertTrue(all(entry.get("native-responses") is True for entry in entries))
        exported = list(self.output.parent.glob("CPA-native-*.exe"))
        self.assertEqual(len(exported), 1)
        self.assertEqual(exported[0].read_bytes(), BINARY)
        self.assertEqual(len(list(self.output.parent.glob("start-CPA-*.cmd"))), 1)
        self.assert_no_implicit_native_outside_main()

    def test_existing_undeclared_key_update_plan_detects_only_missing_flag(self):
        self.write_existing()
        self.accounts.write_text("https://fixture.invalid/team,synthetic-old-key,codex\n", encoding="utf-8")
        observed = []
        original_build = core.build_plan
        def capture(*args, **kwargs):
            plan = original_build(*args, **kwargs)
            observed.append(plan)
            return plan
        with patch.object(core, "build_plan", side_effect=capture):
            self.assertEqual(self.run_main(), 0)
        self.assertIs(self.generated()[0].get("native-responses"), True)
        self.assertEqual(len(observed[0].updates), 1)
        self.assertTrue(any("native-responses" in reason for reason in observed[0].updates[0].reasons))

    def test_existing_undeclared_key_absent_from_import_also_becomes_native(self):
        self.write_existing()
        self.assertEqual(self.run_main(), 0)
        self.assertTrue(all(entry.get("native-responses") is True for entry in self.generated()))
        self.assertEqual({entry["api-key"] for entry in self.generated()},
                         {"synthetic-old-key", "synthetic-new-key"})

    def test_original_explicit_false_and_true_are_preserved_without_declarations(self):
        for flag in (False, True):
            with self.subTest(flag=flag):
                self.write_existing(flag)
                self.accounts.write_text("https://fixture.invalid/team,synthetic-old-key,codex\n", encoding="utf-8")
                self.assertEqual(self.run_main(), 0)
                self.assertIs(self.generated()[0]["native-responses"], flag)

    def test_explicit_site_false_overrides_original_true_and_new_key_default(self):
        self.write_existing(True)
        self.write_sites({"native-responses": False})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertTrue(all(entry["native-responses"] is False for entry in self.generated()))
        self.assertFalse(list(self.output.parent.glob("*.exe")))
        self.assertFalse(list(self.output.parent.glob("*.cmd")))

    def test_per_key_native_props_override_site_and_existing_values(self):
        self.write_existing(False)
        self.write_sites({"native-responses": False}, {
            "synthetic-old-key": {"native-responses": True},
            "synthetic-new-key": {"native-responses": False}})
        self.assertEqual(self.run_main(sites=True), 0)
        flags = {entry["api-key"]: entry["native-responses"] for entry in self.generated()}
        self.assertEqual(flags, {"synthetic-old-key": True, "synthetic-new-key": False})

    def test_other_providers_do_not_inherit_codex_native_field(self):
        self.accounts.write_text("https://fixture.invalid/team,synthetic-key,codex,claude,gemini,openai\n",
                                 encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        self.assertIs(self.generated()[0].get("native-responses"), True)
        for section in (core.SECTION_CLAUDE, core.SECTION_GEMINI, core.SECTION_OPENAI):
            self.assertTrue(all("native-responses" not in entry for entry in self.generated(section)))

    def test_missing_contract_does_not_inject_flag_or_deploy_runtime(self):
        self.descriptor.unlink()
        self.assertEqual(self.run_main(), 0)
        self.assertNotIn("native-responses", self.generated()[0])
        self.assertFalse(list(self.output.parent.glob("*.exe")))
        self.assertFalse(list(self.output.parent.glob("*.cmd")))

    def test_public_source_schema_without_runtime_cannot_enable_default(self):
        import contracts
        self.descriptor.unlink()
        public_contract = {
            "section_fields": {core.SECTION_CODEX: core.SECTION_FIELDS[core.SECTION_CODEX] | {"native-responses"}},
            "section_field_types": {core.SECTION_CODEX: {"native-responses": "bool"}},
            "config_structs": {"CodexKey": {"native-responses": "bool"}},
        }
        clients = SimpleNamespace(refresh_client_contracts=lambda *args, **kwargs: {})
        with patch.object(contracts, "fetch_sources", return_value=({}, "synthetic-source")), \
                patch.object(contracts, "parse_contracts", return_value=public_contract), \
                patch.object(core, "_client_contracts_module", return_value=clients):
            self.assertEqual(self.run_main(contracts=True), 0)
        self.assertNotIn("native-responses", self.generated()[0])
        self.assertNotIn("native-responses", core.SECTION_FIELDS[core.SECTION_CODEX])

    def test_invalid_contract_fails_closed_and_resets_defaults_after_successful_preview(self):
        self.assertEqual(self.run_main("--dry-run"), 0)
        self.assert_no_implicit_native_outside_main()
        self.binary.write_bytes(b"tampered synthetic runtime")
        with self.assertRaises(core.InjectorError):
            self.run_main()
        self.assertFalse(self.output.parent.exists())
        self.assert_no_implicit_native_outside_main()

    def test_repeated_main_without_contract_withdraws_prior_generation_default(self):
        self.assertEqual(self.run_main("--dry-run"), 0)
        self.descriptor.unlink()
        self.assertEqual(self.run_main(), 0)
        self.assertNotIn("native-responses", self.generated()[0])
        self.assertNotIn("native-responses", core.SECTION_FIELDS[core.SECTION_CODEX])
        self.assert_no_implicit_native_outside_main()

    def test_apply_core_schema_alone_never_enables_generation_defaults(self):
        contract = runtime_contracts.load_verified_contract(self.descriptor)
        runtime_contracts.apply_core_schema(core, contract)
        self.assertIn("native-responses", core.SECTION_FIELDS[core.SECTION_CODEX])
        self.assert_no_implicit_native_outside_main()

    def test_default_native_preview_does_not_deploy_any_files(self):
        before = self.config.read_bytes()
        with patch.object(runtime_contracts, "export_runtime", side_effect=AssertionError("preview must not export")), \
                patch.object(runtime_contracts, "write_launcher", side_effect=AssertionError("preview must not write")):
            self.assertEqual(self.run_main("--dry-run"), 0)
        self.assertFalse(self.output.parent.exists())
        self.assertEqual(self.config.read_bytes(), before)

    def test_no_update_existing_keeps_old_unset_flag_but_new_key_is_native(self):
        self.write_existing()
        self.assertEqual(self.run_main("--no-update-existing"), 0)
        entries = {entry["api-key"]: entry for entry in self.generated()}
        self.assertNotIn("native-responses", entries["synthetic-old-key"])
        self.assertIs(entries["synthetic-new-key"].get("native-responses"), True)

    def test_selfcheck_rejects_missing_native_flag_for_new_and_old_keys(self):
        original_apply = core.apply_plan
        def omit_native(*args, **kwargs):
            return [line for line in original_apply(*args, **kwargs)
                    if not line.strip().startswith("native-responses:")]
        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    self.write_existing()
                    self.accounts.write_text("https://fixture.invalid/team,synthetic-old-key,codex\n", encoding="utf-8")
                with patch.object(core, "apply_plan", side_effect=omit_native):
                    with self.assertRaises(core.InjectorError):
                        self.run_main()
                self.assertFalse(self.output.exists())
                self.assert_no_implicit_native_outside_main()

    def test_header_overrides_compare_case_insensitively_and_preserve_explicit_auth(self):
        headers = {"User-Agent": "synthetic-explicit-client", "Authorization": "Bearer synthetic-explicit",
                   "X-Route": "synthetic-team"}
        self.write_existing(props={"headers": headers})
        self.accounts.write_text("https://fixture.invalid/team,synthetic-old-key,codex\n", encoding="utf-8")
        self.write_sites({"headers": headers, "native-responses": False})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(self.generated()[0]["headers"], headers)
        self.config.write_bytes(self.output.read_bytes())
        observed = []
        original_build = core.build_plan
        def capture(*args, **kwargs):
            plan = original_build(*args, **kwargs)
            observed.append(plan)
            return plan
        with patch.object(core, "build_plan", side_effect=capture):
            self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(observed[0].updates, [], "case-only header spelling must not create phantom updates")
        self.assertEqual(self.generated()[0]["headers"], headers)

    def test_existing_custom_static_auth_and_client_identity_survive_native_refresh(self):
        self.write_existing()
        source = yaml.safe_load(self.config.read_text(encoding="utf-8"))
        entry = source[core.SECTION_CODEX][0]
        entry["headers"] = {"User-Agent": "synthetic-old-client", "Authorization": "Bearer synthetic-static",
                            "X-Route": "synthetic-team"}
        # Keep the core's four-space entry format while substituting only the header block.
        body = core.render_entry(core.SECTION_CODEX, entry["api-key"], entry["base-url"], 0,
                                 MODELS["codex"], "fixture", "fixture", props={"headers": entry["headers"]})
        self.config.write_text("port: 8317\ncodex-api-key:\n" + "\n".join(body) + "\n", encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        old = next(entry for entry in self.generated() if entry["api-key"] == "synthetic-old-key")
        headers = {name.lower(): value for name, value in old["headers"].items()}
        self.assertEqual(len(headers), len(old["headers"]))
        self.assertEqual(headers["authorization"], "Bearer synthetic-static")
        self.assertEqual(headers["x-route"], "synthetic-team")
        self.assertEqual(headers["user-agent"], "synthetic-old-client")


if __name__ == "__main__":
    unittest.main()
