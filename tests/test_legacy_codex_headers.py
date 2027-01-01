"""Migrate only the old generated Codex Connection header in source inputs."""
from fixture_generation import generate_fixture
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import config_integrity as integrity
import test_native_generation_defaults as fixtures


class LegacyCodexHeaderTests(unittest.TestCase):
    setUp = fixtures.NativeGenerationDefaultsTests.setUp
    generated = fixtures.NativeGenerationDefaultsTests.generated
    write_sites = fixtures.NativeGenerationDefaultsTests.write_sites

    def run_main(self, *extra, sites=False, in_place=False):
        args = ["--config", str(self.config), "--accounts", str(self.accounts),
                "--offline", "--no-contracts", "--no-vendor-sources"]
        args.extend(["--in-place"] if in_place else ["--out", str(self.output)])
        args.extend(["--sites", str(self.sites)] if sites else ["--no-sites"])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, [*args, *extra])

    def legacy_source(self, names=("Connection",), value='"Keep-Alive"', extra_header=None):
        lines = ["port: 8317", "codex-api-key:"]
        for index, name in enumerate(names):
            body = core.render_entry(core.SECTION_CODEX, f"synthetic-old-{index}",
                                     "https://fixture.invalid/team/v1", 0,
                                     fixtures.MODELS["codex"], "fixture-stamp", "fixture")
            at = body.index("    headers:") + 1
            body[at:at] = [f"      {name}: {value} # legacy note {index}: preserve # punctuation",
                           "      X-Route: synthetic-team",
                           "      Authorization: Bearer synthetic-static"]
            if extra_header:
                body[at:at] = [extra_header]
            lines.extend(body)
        self.config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return lines

    def assert_no_runtime_headers(self, lines):
        document = integrity.load_document(lines, policy=core)
        for entry in document.get(core.SECTION_CODEX, []):
            lowered = {name.lower(): value for name, value in (entry.get("headers") or {}).items()}
            self.assertNotIn("connection", lowered)
        return document

    def test_main_migrates_same_host_old_keys_absent_from_import_and_keeps_comments_and_auth(self):
        self.legacy_source(("Connection", "connection", "CONNECTION"))
        before = self.config.read_bytes()
        self.assertEqual(self.run_main(), 0)
        result = self.output.read_text(encoding="utf-8").splitlines()
        document = self.assert_no_runtime_headers(result)
        entries = document[core.SECTION_CODEX]
        self.assertEqual(len(entries), 4)
        self.assertTrue(all(entry["native-responses"] is True for entry in entries))
        for index in range(3):
            entry = next(entry for entry in entries if entry["api-key"] == f"synthetic-old-{index}")
            headers = {name.lower(): value for name, value in entry["headers"].items()}
            self.assertEqual(headers["authorization"], "Bearer synthetic-static")
            self.assertEqual(headers["x-route"], "synthetic-team")
            self.assertEqual("\n".join(result).count(f"legacy note {index}: preserve # punctuation"), 1)
        self.assertEqual(self.config.read_bytes(), before)

    def test_source_normalizer_and_verify_original_accept_only_migrated_working_copy(self):
        original = self.legacy_source(value="Keep-Alive")
        self.descriptor.unlink()
        captured = []
        original_build = core.build_plan
        def capture(*args, **kwargs):
            plan = original_build(*args, **kwargs)
            captured.append(plan)
            return plan
        # Verification runs before the final global priority normalization.
        with patch.object(core, "build_plan", side_effect=capture), patch.object(core, "verify", wraps=core.verify) as check:
            self.assertEqual(self.run_main(), 0)
        result = self.output.read_text(encoding="utf-8").splitlines()
        self.assert_no_runtime_headers(result)
        check.assert_called_once()
        _, working_result, plan = check.call_args.args
        self.assertIs(plan, captured[0])
        self.assertEqual(core.verify(original, working_result, plan, **check.call_args.kwargs), [])
        normalized, _ = core.normalize_priorities_in_lines(working_result)
        self.assertEqual(result, normalized)
        with self.assertRaises(integrity.ConfigError):
            integrity.load_document(original, policy=core)

    def test_normalizer_is_copy_only_and_cannot_relax_output_verification(self):
        original = self.legacy_source()
        before = list(original)
        normalized, count = integrity.migrate_legacy_codex_headers(original)
        self.assertEqual(count, 1)
        self.assertEqual(original, before)
        self.assert_no_runtime_headers(normalized)
        again, count = integrity.migrate_legacy_codex_headers(normalized)
        self.assertEqual(count, 0)
        self.assertEqual(again, normalized)
        errors = core.verify(original, original, core.Plan())
        self.assertTrue(errors, "the source-only migration must not excuse a runtime header in output")

    def test_only_exact_legacy_value_is_migrated(self):
        for value in ('close', 'keep-alive', '" Keep-Alive "', '"Keep-Alive, upgrade"', 'null', '[]'):
            with self.subTest(value=value):
                self.legacy_source(value=value)
                before = self.config.read_bytes()
                with self.assertRaises(core.InjectorError):
                    self.run_main()
                self.assertEqual(self.config.read_bytes(), before)
                self.assertFalse(self.output.exists())

    def test_other_provider_connection_headers_still_fail_input_validation(self):
        for section in (core.SECTION_CLAUDE, core.SECTION_GEMINI, core.SECTION_OPENAI):
            with self.subTest(section=section):
                self.config.write_text(yaml.safe_dump({"port": 8317, section: [
                    {"headers": {"Connection": "Keep-Alive"}}]}), encoding="utf-8")
                with self.assertRaises(core.InjectorError):
                    self.run_main()
                self.assertFalse(self.output.exists())

    def test_other_invalid_headers_and_duplicate_case_names_are_never_swallowed(self):
        bad_headers = ["      Host: synthetic-sensitive-value", "      Content-Length: '123'",
                       "      session_id: synthetic-sensitive-value", "      Connection: close",
                       "      connection: Keep-Alive", "      X-Bad: \"line\\r\\nvalue\""]
        for bad in bad_headers:
            with self.subTest(header=bad.split(":", 1)[0].strip()):
                self.legacy_source(extra_header=bad)
                with self.assertRaises(core.InjectorError) as error:
                    self.run_main()
                self.assertNotIn("synthetic-sensitive-value", str(error.exception))
                self.assertFalse(self.output.exists())

    def test_new_declarations_and_output_remain_strict(self):
        self.legacy_source()
        self.write_sites({"headers": {"Connection": "Keep-Alive"}})
        with self.assertRaises(core.InjectorError):
            self.run_main(sites=True)
        with self.assertRaises(core.InjectorError):
            core._parse_props({"headers": {"Connection": "Keep-Alive"}}, core.SECTION_CODEX, "fixture")
        with self.assertRaises(integrity.ConfigError):
            integrity.load_document(["codex-api-key:", "  - headers:", "      Connection: Keep-Alive"])
        self.assertFalse(self.output.exists())

    def test_no_update_existing_refuses_migration_without_output_or_backup(self):
        self.legacy_source()
        before = self.config.read_bytes()
        self.output.parent.mkdir()
        self.output.write_bytes(b"existing-output-sentinel")
        for extra in ((), ("--dry-run",)):
            with self.subTest(preview=bool(extra)):
                with self.assertRaises(core.InjectorError) as error:
                    self.run_main("--no-update-existing", *extra)
                self.assertIn("no-update-existing", str(error.exception))
                self.assertEqual(self.config.read_bytes(), before)
                self.assertEqual(self.output.read_bytes(), b"existing-output-sentinel")
                self.assertFalse(list(self.base.glob("*.bak-*")))
                self.assertFalse(list(self.output.parent.glob("*.exe")))

    def test_preview_performs_migration_without_creating_files(self):
        self.legacy_source()
        before = self.config.read_bytes()
        self.assertEqual(self.run_main("--dry-run"), 0)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertFalse(self.output.parent.exists())
        self.assertFalse(list(self.base.glob("*.bak-*")))

    def test_in_place_backup_keeps_original_bytes_and_output_preserves_bom_crlf_and_note(self):
        self.legacy_source()
        before = core.BOM_UTF8 + self.config.read_bytes().replace(b"\n", b"\r\n")
        self.config.write_bytes(before)
        self.assertEqual(self.run_main(in_place=True), 0)
        backups = list(self.base.glob("source.yaml.bak-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), before)
        result = self.config.read_bytes()
        self.assertTrue(result.startswith(core.BOM_UTF8))
        self.assertNotIn(b"\n", result.replace(b"\r\n", b""))
        self.assertIn(b"# legacy note 0: preserve # punctuation", result)
        self.assert_no_runtime_headers(result.decode("utf-8-sig").splitlines())

    def test_invalid_input_does_not_backup_or_replace_source_in_place(self):
        self.legacy_source(extra_header="      Host: synthetic-sensitive-value")
        before = self.config.read_bytes()
        with self.assertRaises(core.InjectorError):
            self.run_main(in_place=True)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertFalse(list(self.base.glob("*.bak-*")))
        self.assertFalse(list(self.base.glob("CPA-native-*.exe")))

    def test_migration_and_generation_are_idempotent(self):
        self.legacy_source()
        self.assertEqual(self.run_main(), 0)
        first = self.output.read_bytes()
        self.config.write_bytes(first)
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.output.read_bytes(), first)
        self.assertEqual(first.count(b"# legacy note 0: preserve # punctuation"), 1)

    def test_only_legacy_header_is_removed_without_making_headers_null(self):
        self.config.write_text("port: 8317\ncodex-api-key:\n  - api-key: synthetic-old\n"
                               "    base-url: https://fixture.invalid/team/v1\n"
                               "    headers: # header collection note\n"
                               "      Connection: 'Keep-Alive' # only header note\n", encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        result = self.output.read_text(encoding="utf-8")
        self.assertIn("# header collection note", result)
        self.assertIn("# only header note", result)
        self.assert_no_runtime_headers(result.splitlines())


if __name__ == "__main__":
    unittest.main()
