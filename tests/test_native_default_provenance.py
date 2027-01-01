"""Synthetic provenance/retention regressions for native identity defaults."""
import copy
import hashlib
import json
import re
import unittest
from unittest.mock import patch

import test_native_generation_defaults as common


core = common.core
SECTIONS = ((core.SECTION_CODEX, "codex", "native-responses", "CodexKey"),
            (core.SECTION_CLAUDE, "claude", "native-messages", "ClaudeKey"))
MARKER = "# cpa-injector-native-default v1 "


class FixtureDumper(common.yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


def legacy_owned_map(text, values):
    """Reproduce a legacy generated map with exact value-bound local markers."""
    match = re.search(r"^( *)native-header-defaults: \{\}[ \t]*$", text, re.MULTILINE)
    if match is None:
        raise AssertionError("synthetic legacy fixture requires an empty generated map")
    indent = match.group(1)
    lines = [indent + "native-header-defaults:"]
    for name, value in values.items():
        lines.append("      " + MARKER + name.lower() + " sha256=" + hashlib.sha256(value.encode()).hexdigest())
        lines.append(indent + "  " + name + ": " + core.yaml_dq(value))
    return text[:match.start()] + "\n".join(lines) + text[match.end():]


class NativeDefaultProvenanceTests(unittest.TestCase):
    run_main = common.NativeGenerationDefaultsTests.run_main

    def setUp(self):
        common.NativeGenerationDefaultsTests.setUp(self)
        description = json.loads(self.descriptor.read_text(encoding="utf-8"))
        description["capabilities"]["native-messages"] = {"section": core.SECTION_CLAUDE, "type": "bool"}
        schema = description["server_schema"]
        for section, _, _, root in SECTIONS:
            schema["config_structs"][root]["native-header-defaults"] = "map[string]string"
            schema["section_fields"][section].append("native-header-defaults")
            schema["section_field_types"][section]["native-header-defaults"] = "map[string]string"
        self.descriptor.write_text(json.dumps(description), encoding="utf-8")
        self.stack.enter_context(patch.object(core, "SECTION_HEADERS", copy.deepcopy(core.SECTION_HEADERS)))
        self.stack.enter_context(patch.object(core, "_NATIVE_MESSAGES_DEFAULT", False, create=True))

    def account(self, kind):
        self.config.write_text("port: 8317\n", encoding="utf-8")
        self.accounts.write_text("https://fixture.invalid/team,synthetic-provider-key," + kind + "\n", encoding="utf-8")

    def generated(self, section):
        return common.yaml.safe_load(self.output.read_text(encoding="utf-8"))[section][0]

    def source_from_output(self):
        self.config.write_bytes(self.output.read_bytes())

    def updated_baseline(self, section):
        baseline = dict(core.SECTION_HEADERS[section])
        baseline["user-agent"] = "synthetic-source-new-client"
        return tuple(baseline.items())

    def test_new_defaults_inherit_baseline_headers_without_ownership_markers(self):
        for section, kind, _, _ in SECTIONS:
            with self.subTest(section=section):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.generated(section)["native-header-defaults"], {})
                self.assertEqual(self.generated(section)["headers"], dict(core.SECTION_HEADERS[section]))
                self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))

    def test_matching_auto_marker_migrates_to_neutral_despite_source_change(self):
        for section, kind, _, _ in SECTIONS:
            with self.subTest(section=section):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                old = dict(core.SECTION_HEADERS[section])["user-agent"]
                self.config.write_text(legacy_owned_map(self.output.read_text(encoding="utf-8"),
                    {"user-agent": old}), encoding="utf-8")
                with patch.dict(core.SECTION_HEADERS, {section: self.updated_baseline(section)}):
                    self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.generated(section)["native-header-defaults"], {})
                self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))

    def test_unmarked_existing_defaults_are_manual_even_when_value_equals_old_baseline(self):
        for section, kind, flag, _ in SECTIONS:
            with self.subTest(section=section):
                self.account(kind)
                old = dict(core.SECTION_HEADERS[section])["user-agent"]
                document = {section: [{"api-key": "synthetic-provider-key", "base-url": "https://fixture.invalid/team",
                                      flag: True, "headers": {}, "native-header-defaults": {"user-agent": old},
                                      "models": [{"name": common.MODELS[kind][0]}]}]}
                self.config.write_text(common.yaml.dump(document, Dumper=FixtureDumper, sort_keys=False), encoding="utf-8")
                with patch.dict(core.SECTION_HEADERS, {section: self.updated_baseline(section)}):
                    self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.generated(section)["native-header-defaults"]["user-agent"], old)
                self.assertNotIn(MARKER + "user-agent sha256=", self.output.read_text(encoding="utf-8"))

    def test_user_edit_or_marker_removal_makes_that_value_manual(self):
        for section, kind, _, _ in SECTIONS:
            for mutation in ("edit_value", "delete_marker"):
                with self.subTest(section=section, mutation=mutation):
                    self.account(kind)
                    self.assertEqual(self.run_main(), 0)
                    expected = dict(core.SECTION_HEADERS[section])["user-agent"]
                    lines = legacy_owned_map(self.output.read_text(encoding="utf-8"),
                        {"user-agent": expected}).splitlines()
                    if mutation == "edit_value":
                        expected = "claude-cli/2.1.20 (external, cli)"
                        lines = ["      user-agent: " + core.yaml_dq(expected) if line.startswith("      user-agent:") else line
                                 for line in lines]
                    else:
                        lines = [line for line in lines if MARKER + "user-agent sha256=" not in line]
                    self.config.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    with patch.dict(core.SECTION_HEADERS, {section: self.updated_baseline(section)}):
                        self.assertEqual(self.run_main(), 0)
                    self.assertEqual(self.generated(section)["native-header-defaults"]["user-agent"], expected)
                    self.assertNotIn(MARKER + "user-agent sha256=", self.output.read_text(encoding="utf-8"))

    def test_unknown_well_formed_legacy_identity_headers_remain_static(self):
        for section, kind, flag, _ in SECTIONS:
            with self.subTest(section=section):
                self.account(kind)
                headers = {"user-agent": "claude-cli/2.1.20 (external, cli)",
                           "anthropic-beta": "synthetic-provider-feature-2099-01-01",
                           "x-stainless-os": "Other", "version": "100.200.300"}
                document = {section: [{"api-key": "synthetic-provider-key", "base-url": "https://fixture.invalid/team",
                                      flag: True, "headers": headers, "models": [{"name": common.MODELS[kind][0]}]}]}
                self.config.write_text(common.yaml.dump(document, Dumper=FixtureDumper, sort_keys=False), encoding="utf-8")
                self.assertEqual(self.run_main(), 0)
                got = self.generated(section)["headers"]
                # 既有具名值静态不动（本用例原意）；2026-11-05 起 force 会把条目里
                # **缺**的官方身份头按本段基线补上，故期望值是两者的并集。
                expected = dict(headers)
                for name, value in dict(core.SECTION_HEADERS[section]).items():
                    expected.setdefault(name, value)
                self.assertEqual(got, expected)

    def test_explicit_site_and_key_maps_are_manual_even_when_matching_baseline(self):
        for section, kind, _, _ in SECTIONS:
            for selected in ("site", "key", "empty"):
                with self.subTest(section=section, selected=selected):
                    self.account(kind)
                    value = {} if selected == "empty" else {"user-agent": dict(core.SECTION_HEADERS[section])["user-agent"]}
                    props = {"native-header-defaults": value, "headers": {"X-Explicit": "retained"}}
                    definition = {"mode": "append", "props": props if selected != "key" else {},
                                  "key-props": {"synthetic-provider-key": props} if selected == "key" else {}}
                    self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
                        section: definition}}]}), encoding="utf-8")
                    self.assertEqual(self.run_main(sites=True), 0)
                    entry = self.generated(section)
                    self.assertEqual(entry["native-header-defaults"], value)
                    self.assertEqual(entry["headers"], {"X-Explicit": "retained"})
                    self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))

    def test_explicit_declaration_same_value_withdraws_old_auto_marker(self):
        self.account("claude")
        self.assertEqual(self.run_main(), 0)
        values = {"user-agent": dict(core.SECTION_HEADERS[core.SECTION_CLAUDE])["user-agent"]}
        self.config.write_text(legacy_owned_map(self.output.read_text(encoding="utf-8"), values), encoding="utf-8")
        self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
            core.SECTION_CLAUDE: {"mode": "append", "props": {"native-header-defaults": values}}}}]}), encoding="utf-8")
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))

    def test_native_header_migration_preserves_full_and_inline_notes(self):
        for section, kind, flag, _ in SECTIONS:
            with self.subTest(section=section):
                self.account(kind)
                known = dict(core.SECTION_HEADERS[section])["user-agent"]
                self.config.write_text(section + ":\n  - api-key: synthetic-provider-key\n"
                    "    base-url: https://fixture.invalid/team\n    " + flag + ": true\n"
                    "    headers: # header block note\n      # full header note\n"
                    "      user-agent: " + core.yaml_dq(known) + " # identity inline note\n"
                    "      X-Custom: keep-custom # custom inline note\n"
                    "    native-header-defaults: # defaults block note\n"
                    "      X-Custom-Fallback: keep-fallback # fallback inline note\n"
                    "    models: [{name: " + common.MODELS[kind][0] + "}]\n", encoding="utf-8")
                self.assertEqual(self.run_main(), 0)
                text = self.output.read_text(encoding="utf-8")
                for note in ("# header block note", "# full header note", "# identity inline note", "# custom inline note",
                             "# defaults block note", "# fallback inline note"):
                    self.assertIn(note, text)
                expected = dict(core.SECTION_HEADERS[section])
                expected["X-Custom"] = "keep-custom"
                # 2026-11-05 起 force 默认补全：显式值保留，缺的官方身份头按基线补齐。
                self.assertEqual(self.generated(section)["headers"], expected)
                self.assertEqual(self.generated(section)["native-header-defaults"]["X-Custom-Fallback"], "keep-fallback")

    def test_no_update_existing_does_not_refresh_owned_values(self):
        for section, kind, _, _ in SECTIONS:
            with self.subTest(section=section):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                old = {"user-agent": dict(core.SECTION_HEADERS[section])["user-agent"]}
                self.config.write_text(legacy_owned_map(self.output.read_text(encoding="utf-8"), old), encoding="utf-8")
                with patch.dict(core.SECTION_HEADERS, {section: self.updated_baseline(section)}):
                    self.assertEqual(self.run_main("--no-update-existing"), 0)
                self.assertEqual(self.generated(section)["native-header-defaults"], old)
                self.assertIn(MARKER, self.output.read_text(encoding="utf-8"))

    def test_repeated_updates_do_not_duplicate_trailing_header_notes(self):
        self.account("claude")
        self.assertEqual(self.run_main(), 0)
        self.source_from_output()
        note = "      # trailing user header note"
        self.config.write_text(self.config.read_text(encoding="utf-8").rstrip() + "\n" + note + "\n", encoding="utf-8")
        for version in ("synthetic-managed-next", "synthetic-managed-later"):
            baseline = dict(core.SECTION_HEADERS[core.SECTION_CLAUDE])
            baseline["user-agent"] = version
            with patch.dict(core.SECTION_HEADERS, {core.SECTION_CLAUDE: tuple(baseline.items())}):
                self.assertEqual(self.run_main(), 0)
            self.assertEqual(self.output.read_text(encoding="utf-8").splitlines().count(note), 1)
            self.source_from_output()

    def test_native_maps_keep_unmarked_legal_beta_os_and_version_strings(self):
        self.account("claude")
        manual = {"user-agent": "claude-cli/2.1.20 (external, cli)", "anthropic-beta": "provider-required-2099-01-01",
                  "x-stainless-os": "Windows", "x-stainless-runtime-version": "v100.200.300"}
        document = {core.SECTION_CLAUDE: [{"api-key": "synthetic-provider-key", "base-url": "https://fixture.invalid/team",
                                         "native-messages": True, "native-header-defaults": manual,
                                         "models": [{"name": common.MODELS["claude"][0]}]}]}
        self.config.write_text(common.yaml.dump(document, Dumper=FixtureDumper, sort_keys=False), encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        entry = self.generated(core.SECTION_CLAUDE)
        for name, value in manual.items():
            self.assertEqual(entry["native-header-defaults"][name], value)
            self.assertNotIn(MARKER + name + " sha256=", self.output.read_text(encoding="utf-8"))

    def test_published_other_protocol_user_agent_is_not_owned_by_this_section(self):
        for section, kind, flag, _ in SECTIONS:
            other = core.SECTION_CLAUDE if section == core.SECTION_CODEX else core.SECTION_CODEX
            value = dict(core.SECTION_HEADERS[other])["user-agent"]
            self.account(kind)
            document = {section: [{"api-key": "synthetic-provider-key", "base-url": "https://fixture.invalid/team",
                                   flag: True, "headers": {"user-agent": value},
                                   "models": [{"name": common.MODELS[kind][0]}]}]}
            self.config.write_text(common.yaml.dump(document, Dumper=FixtureDumper, sort_keys=False), encoding="utf-8")
            with self.subTest(section=section):
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.generated(section)["headers"]["user-agent"], value)

    def test_ordinary_header_comment_cannot_grant_native_map_ownership(self):
        self.account("claude")
        value = dict(core.SECTION_HEADERS[core.SECTION_CLAUDE])["user-agent"]
        comment = "      " + MARKER + "user-agent sha256=" + hashlib.sha256(value.encode()).hexdigest()
        self.config.write_text("claude-api-key:\n  - api-key: synthetic-provider-key\n"
            "    base-url: https://fixture.invalid/team\n    native-messages: true\n"
            "    headers:\n" + comment + "\n      X-Custom: retained\n"
            "    native-header-defaults:\n      user-agent: " + core.yaml_dq(value) + "\n"
            "    models: [{name: claude-opus-9-1}]\n", encoding="utf-8")
        with patch.dict(core.SECTION_HEADERS, {core.SECTION_CLAUDE: self.updated_baseline(core.SECTION_CLAUDE)}):
            self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.generated(core.SECTION_CLAUDE)["native-header-defaults"]["user-agent"], value)
        self.assertIn(comment, self.output.read_text(encoding="utf-8"))

    def test_header_note_parser_keeps_literal_hash_and_plain_apostrophe(self):
        cases = (("      X-Custom: client's SDK # retain this note", "# retain this note"),
                 ('      X-Custom: "literal # inside" # actual note', "# actual note"),
                 ("      X-Custom: 'client''s # literal' # actual note", "# actual note"),
                 ("      X-Custom: literal#value # actual note", "# actual note"))
        for line, note in cases:
            with self.subTest(line=line):
                self.assertEqual(core._split_header_comment(line)[1], note)

    def test_old_responses_schema_without_map_rejects_new_map_declaration(self):
        self.account("codex")
        description = json.loads(self.descriptor.read_text(encoding="utf-8"))
        schema = description["server_schema"]
        schema["config_structs"]["CodexKey"].pop("native-header-defaults")
        schema["section_fields"][core.SECTION_CODEX].remove("native-header-defaults")
        schema["section_field_types"][core.SECTION_CODEX].pop("native-header-defaults")
        self.descriptor.write_text(json.dumps(description), encoding="utf-8")
        self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
            core.SECTION_CODEX: {"mode": "append", "props": {"native-header-defaults": {}}}}}]}), encoding="utf-8")
        with self.assertRaises(core.InjectorError):
            self.run_main(sites=True)
        self.assertFalse(self.output.exists())

    def test_marker_shaped_scalar_data_never_grants_ownership(self):
        self.account("claude")
        manual = "synthetic-manual-client"
        fake_marker = MARKER + "user-agent sha256=" + hashlib.sha256(manual.encode()).hexdigest()
        for scalar in ("      X-Custom: >-\n        " + fake_marker + "\n",
                       '      X-Custom: "prefix\n      ' + fake_marker + '\n      suffix"\n'):
            with self.subTest(scalar=scalar[:20]):
                self.config.write_text("claude-api-key:\n  - api-key: synthetic-provider-key\n"
                    "    base-url: https://fixture.invalid/team\n    native-messages: true\n"
                    "    models: [{name: claude-opus-9-1}]\n    native-header-defaults:\n"
                    "      user-agent: " + core.yaml_dq(manual) + "\n" + scalar, encoding="utf-8")
                expected = common.yaml.safe_load(self.config.read_text(encoding="utf-8"))[core.SECTION_CLAUDE][0]["native-header-defaults"]
                self.assertEqual(self.run_main(), 0)
                actual = self.generated(core.SECTION_CLAUDE)["native-header-defaults"]
                self.assertEqual(actual["user-agent"], manual)
                self.assertEqual(actual["X-Custom"], expected["X-Custom"])

    def test_last_owned_default_migrates_before_inserting_another_key(self):
        for section, kind, _, _ in SECTIONS:
            with self.subTest(section=section):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                old = {"user-agent": "synthetic-old-generated-client", "version": "synthetic-last-default"}
                self.config.write_text(legacy_owned_map(self.output.read_text(encoding="utf-8"), old), encoding="utf-8")
                self.accounts.write_text("https://fixture.invalid/team,synthetic-provider-key," + kind + "\n"
                                         "https://fixture.invalid/team,synthetic-second-key," + kind + "\n", encoding="utf-8")
                self.assertEqual(self.run_main(), 0)
                self.source_from_output()
                with patch.dict(core.SECTION_HEADERS, {section: self.updated_baseline(section)}):
                    self.assertEqual(self.run_main(), 0)
                for entry in common.yaml.safe_load(self.output.read_text(encoding="utf-8"))[section]:
                    self.assertEqual(entry["native-header-defaults"], {})
                self.assertNotIn(MARKER, self.output.read_text(encoding="utf-8"))

    def test_unchanged_provenance_generation_is_byte_idempotent(self):
        for section, kind, _, _ in SECTIONS:
            with self.subTest(section=section):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                original = self.output.read_bytes()
                self.source_from_output()
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
