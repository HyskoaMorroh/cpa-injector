"""Source-only migration of old fixed Claude session headers; no network."""
from fixture_generation import generate_fixture
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import config_integrity as integrity
import test_native_generation_defaults as fixtures


UUID = "01234567-89ab-4cde-8fab-0123456789ab"


class LegacySessionHeaderTests(unittest.TestCase):
    setUp = fixtures.NativeGenerationDefaultsTests.setUp
    run_main = fixtures.NativeGenerationDefaultsTests.run_main

    def source(self, section=core.SECTION_CLAUDE, value=UUID, header="x-claude-code-session-id", other=None):
        entry = {"api-key": "synthetic-existing-key", "base-url": "https://fixture.invalid/team/v1",
                 "headers": {header: value, **(other or {})}}
        kind = next(kind for kind, name in core.TYPE_TO_SECTION.items() if name == section)
        entry["models"] = [{"name": name, "alias": ""} for name in fixtures.MODELS[kind]]
        if section == core.SECTION_OPENAI:
            entry.pop("api-key")
            entry.update(name="fixture", **{"api-key-entries": [{"api-key": "synthetic-existing-key"}]})
        return yaml.safe_dump({"port": 8317, section: [entry]}, sort_keys=False).splitlines()

    def normalize(self, lines):
        return integrity.migrate_legacy_input_headers(lines)

    def test_both_provider_session_values_migrate_and_preserve_other_headers(self):
        for section in (core.SECTION_CLAUDE, core.SECTION_OPENAI):
            for value in (UUID, UUID.upper(), "{session_id}", "{session-id}"):
                with self.subTest(section=section, category="uuid" if value == UUID else "placeholder-or-case"):
                    original = self.source(section, value, "X-Claude-Code-Session-ID",
                                           {"X-Custom": "synthetic-custom", "Authorization": "Bearer synthetic"})
                    before = list(original)
                    result, count = self.normalize(original)
                    self.assertEqual(count, 1)
                    self.assertEqual(before, original)
                    headers = integrity.load_document(result)[section][0]["headers"]
                    self.assertEqual(headers, {"X-Custom": "synthetic-custom", "Authorization": "Bearer synthetic"})
                    self.assertEqual(self.normalize(result), (result, 0))

    def test_notes_and_empty_header_mapping_are_preserved(self):
        original = ["claude-api-key:", "  - headers: # collection note",
                    f"      x-claude-code-session-id: '{UUID}' # session note: preserve # punctuation"]
        result, count = self.normalize(original)
        self.assertEqual(count, 1)
        self.assertEqual(integrity.load_document(result)[core.SECTION_CLAUDE][0]["headers"], {})
        self.assertEqual("\n".join(result).count("# collection note"), 1)
        self.assertEqual("\n".join(result).count("# session note: preserve # punctuation"), 1)

    def test_combined_codex_and_session_migration_precedes_strict_validation(self):
        original = ["codex-api-key:", "  - headers:", "      Connection: Keep-Alive",
                    "claude-api-key:", "  - headers:", f"      x-claude-code-session-id: {UUID}"]
        result, count = self.normalize(original)
        self.assertEqual(count, 2)
        integrity.load_document(result)

    def test_arbitrary_fixed_values_and_invalid_headers_remain_errors(self):
        for value in ("synthetic-arbitrary", "", " {session_id}", "{session id}", "${session_id}", None, 7):
            with self.subTest(category=type(value).__name__):
                with self.assertRaises(integrity.ConfigError):
                    self.normalize(self.source(value=value))
        for headers in ({"Host": "synthetic"}, {"session_id": UUID},
                        {"X-CLAUDE-CODE-SESSION-ID": UUID}, {"X-Custom": "bad\r\nvalue"}):
            with self.assertRaises(integrity.ConfigError):
                self.normalize(self.source(other=headers))

    def test_other_providers_and_flow_collections_are_not_loosened(self):
        for section in (core.SECTION_CODEX, core.SECTION_GEMINI):
            with self.assertRaises(integrity.ConfigError):
                self.normalize(self.source(section))
        with self.assertRaises(integrity.ConfigError):
            self.normalize(["claude-api-key: [{headers: {x-claude-code-session-id: '" + UUID + "'}}]"])

    def test_declarations_and_output_stay_strict(self):
        for section in (core.SECTION_CLAUDE, core.SECTION_OPENAI):
            with self.assertRaises(core.InjectorError):
                core._parse_props({"headers": {"x-claude-code-session-id": UUID}}, section, "fixture")
            with self.assertRaises(integrity.ConfigError):
                integrity.load_document(self.source(section))
        original = self.source()
        self.assertTrue(core.verify(original, original, core.Plan()))

    def test_main_migrates_old_credentials_absent_from_import_without_input_changes(self):
        original = self.source(other={"X-Custom": "synthetic-custom"})
        self.config.write_text("\n".join(original) + "\n", encoding="utf-8")
        before = self.config.read_bytes()
        self.assertEqual(self.run_main(), 0)
        result = integrity.load_document(self.output.read_text(encoding="utf-8"))
        existing = result[core.SECTION_CLAUDE][0]
        self.assertEqual(existing["api-key"], "synthetic-existing-key")
        self.assertNotIn("x-claude-code-session-id", {name.lower() for name in existing["headers"]})
        self.assertEqual(existing["headers"]["X-Custom"], "synthetic-custom")
        self.assertEqual(self.config.read_bytes(), before)

    def test_no_update_existing_blocks_migration_and_preserves_existing_output(self):
        self.config.write_text("\n".join(self.source()) + "\n", encoding="utf-8")
        before = self.config.read_bytes()
        self.output.parent.mkdir()
        self.output.write_bytes(b"existing-output")
        for extra in ((), ("--dry-run",)):
            with self.assertRaises(core.InjectorError) as error:
                self.run_main("--no-update-existing", *extra)
            self.assertIn("no-update-existing", str(error.exception))
            self.assertEqual(self.output.read_bytes(), b"existing-output")
            self.assertEqual(self.config.read_bytes(), before)
            self.assertFalse(list(self.base.glob("*.bak-*")))
            self.assertFalse(list(self.output.parent.glob("*.exe")))

    def test_preview_is_copy_only_and_creates_no_delivery_directory(self):
        self.config.write_text("\n".join(self.source()) + "\n", encoding="utf-8")
        before = self.config.read_bytes()
        self.assertEqual(self.run_main("--dry-run"), 0)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertFalse(self.output.parent.exists())

    def test_in_place_backup_keeps_original_bom_crlf_and_comments(self):
        original = ["port: 8317", "claude-api-key:", "  - api-key: synthetic-existing-key",
                    "    base-url: https://fixture.invalid/team/v1", "    headers: # collection note",
                    f"      x-claude-code-session-id: '{UUID}' # keep session note",
                    "    models:", "      - name: claude-opus-9-1"]
        before = core.BOM_UTF8 + ("\r\n".join(original) + "\r\n").encode()
        self.config.write_bytes(before)
        args = ["--config", str(self.config), "--accounts", str(self.accounts), "--offline",
                "--no-contracts", "--no-vendor-sources", "--no-sites", "--in-place"]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(generate_fixture(core, args), 0)
        backups = list(self.base.glob("source.yaml.bak-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), before)
        result = self.config.read_bytes()
        self.assertTrue(result.startswith(core.BOM_UTF8))
        self.assertNotIn(b"\n", result.replace(b"\r\n", b""))
        self.assertIn(b"# collection note", result)
        self.assertIn(b"# keep session note", result)
        integrity.load_document(result.decode("utf-8-sig"))


if __name__ == "__main__":
    unittest.main()
