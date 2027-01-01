"""The runtime snapshot must follow Go's selected source files, not glob order.

All source trees and go-list output are synthetic. No Go process, network,
operator configuration, credentials, or runtime executable is used here.
"""
import copy
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import contracts
import runtime_schema_snapshot as snapshot
from test_runtime_contracts import synthetic_server_schema


def render_struct(name, fields):
    return "type " + name + " struct {\n" + "".join(
        f' Field{i} {kind} `yaml:"{field}"`\n'
        for i, (field, kind) in enumerate(fields.items())) + "}\n"


class RuntimeSnapshotSourceSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="CPA schema source selection ! ")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "source"
        self.root.mkdir()
        self.schema = synthetic_server_schema()
        self.structs = copy.deepcopy(self.schema["config_structs"])
        self.package_files = {
            "internal/config": ["config_types.go"],
            "internal/registry": ["model_registry.go"],
            "internal/credentialweight": ["weight.go"],
            "sdk/proxyutil": ["proxy.go"],
            "internal/runtime/executor": ["placeholder.go"],
            "sdk/cliproxy/auth": ["placeholder.go"],
        }
        for relative in self.package_files:
            directory = self.root / relative
            directory.mkdir(parents=True)
            for name in self.package_files[relative]:
                (directory / name).write_text("package fixture\n", encoding="utf-8")
        self.write_config()
        self.write_alias("model_registry", "package registry\n" + render_struct(
            "ThinkingSupport", self.structs["registry.ThinkingSupport"]))
        self.write_alias("credential_weight", "package credentialweight\nconst Max int64 = 1000000\n")
        self.write_alias("proxyutil", 'package proxyutil\nfunc x() {\nswitch parsedURL.Scheme {\n'
                         'case "http", "https", "socks5", "socks5h":\ndefault:\n}\n}\n')
        self.network = patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden"))
        self.network.start()
        self.addCleanup(self.network.stop)

    def write_config(self, *, omit=()):
        text = "package config\n" + "\n".join(
            render_struct(name, fields) for name, fields in self.structs.items()
            if "." not in name and name not in omit)
        path = self.root / "internal/config/config_types.go"
        path.write_text(text, encoding="utf-8")
        return path

    def write_alias(self, alias, text):
        path = self.root / contracts.CPA_FILES[alias]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def go_records(self):
        return [{"Dir": str((self.root / package).resolve()), "GoFiles": list(files)}
                for package, files in self.package_files.items()]

    def extract_selected(self, records=None, *, returncode=0, stdout=None):
        output = "\n".join(json.dumps(record) for record in (
            self.go_records() if records is None else records)) if stdout is None else stdout
        result = subprocess.CompletedProcess(["synthetic-go.exe"], returncode, output,
                                             "synthetic failure" if returncode else "")
        with patch.object(snapshot.subprocess, "run", return_value=result) as run:
            value = snapshot.extract_server_schema(self.root, go_path="synthetic-go.exe")
        self.assertEqual(run.call_count, 1)
        command = run.call_args.args[0]
        self.assertEqual(command[0], "synthetic-go.exe")
        self.assertIn("list", command)
        self.assertIn("-json", command)
        self.assertIn("-mod=readonly", command)
        self.assertEqual(Path(run.call_args.kwargs["cwd"]).resolve(), self.root.resolve())
        return value

    def test_unconditional_source_extracts_complete_schema_without_go_or_network(self):
        with patch.object(subprocess, "run", side_effect=AssertionError("Go forbidden")):
            value = snapshot.extract_server_schema(self.root)
        self.assertEqual(value["section_field_types"]["codex-api-key"]["models"], "[]CodexModel")
        self.assertEqual(value["credential_weight_max"], 1000000)
        self.assertEqual(value["config_structs"]["registry.ThinkingSupport"],
                         self.structs["registry.ThinkingSupport"])

    def test_default_extraction_refuses_conditional_config_sources(self):
        cases = (("zz_linux.go", "package config\n"),
                 ("zz_amd64.go", "package config\n"),
                 ("zz_windows_amd64.go", "package config\n"),
                 ("zz_feature.go", "//go:build feature\n\npackage config\n"),
                 ("zz_feature.go", "// +build feature\n\npackage config\n"))
        for filename, text in cases:
            path = self.root / "internal/config" / filename
            with self.subTest(filename=filename, text=text.splitlines()[0]):
                path.write_text(text, encoding="utf-8")
                try:
                    with patch.object(subprocess, "run", side_effect=AssertionError("Go forbidden")):
                        with self.assertRaises((ValueError, RuntimeError)):
                            snapshot.extract_server_schema(self.root)
                finally:
                    path.unlink()

    def test_default_extraction_refuses_conditional_fixed_alias(self):
        self.write_alias("model_registry", "//go:build linux\n\npackage registry\n" +
                         render_struct("ThinkingSupport", self.structs["registry.ThinkingSupport"]))
        with patch.object(subprocess, "run", side_effect=AssertionError("Go forbidden")):
            with self.assertRaises((ValueError, RuntimeError)):
                snapshot.extract_server_schema(self.root)

    def test_go_selected_sources_exclude_linux_only_duplicate_field(self):
        fields = {**self.structs["CodexKey"], "linux-only-future-option": "bool"}
        path = self.root / "internal/config/zz_linux.go"
        path.write_text("//go:build linux\n\npackage config\n" + render_struct("CodexKey", fields),
                        encoding="utf-8")
        value = self.extract_selected()
        self.assertNotIn("linux-only-future-option", value["section_fields"]["codex-api-key"])
        self.assertNotIn("linux-only-future-option", value["config_structs"]["CodexKey"])

    def test_go_selected_windows_struct_adds_only_supported_windows_field(self):
        self.write_config(omit=("CodexKey",))
        for platform, field in (("windows", "windows-supported-option"), ("linux", "linux-only-option")):
            path = self.root / "internal/config" / ("provider_" + platform + ".go")
            path.write_text("//go:build " + platform + "\n\npackage config\n" + render_struct(
                "CodexKey", {**self.structs["CodexKey"], field: "bool"}), encoding="utf-8")
        self.package_files["internal/config"].append("provider_windows.go")
        value = self.extract_selected()
        self.assertEqual(value["section_field_types"]["codex-api-key"]["windows-supported-option"], "bool")
        self.assertNotIn("linux-only-option", value["section_fields"]["codex-api-key"])

    def test_conditional_test_files_cannot_inject_schema(self):
        path = self.root / "internal/config/zz_linux_test.go"
        path.write_text("//go:build linux\n\npackage config\n" + render_struct(
            "CodexKey", {**self.structs["CodexKey"], "test-only-field": "bool"}), encoding="utf-8")
        with patch.object(subprocess, "run", side_effect=AssertionError("Go forbidden")):
            value = snapshot.extract_server_schema(self.root)
        self.assertNotIn("test-only-field", value["section_fields"]["codex-api-key"])

    def test_failed_or_malformed_go_selection_never_falls_back_to_glob(self):
        for returncode, output in ((17, ""), (0, "not-json"), (0, "[]"), (0, "")):
            with self.subTest(returncode=returncode, output=output):
                with self.assertRaises((ValueError, RuntimeError)):
                    self.extract_selected(returncode=returncode, stdout=output)

    def test_missing_package_selection_is_rejected(self):
        for removed in range(len(self.package_files)):
            records = self.go_records()
            records.pop(removed)
            with self.subTest(removed=removed):
                with self.assertRaises((ValueError, RuntimeError)):
                    self.extract_selected(records)

    def test_package_directory_escape_or_missing_directory_is_rejected(self):
        for directory in (self.root.parent, self.root / "missing-config"):
            records = self.go_records()
            records[0]["Dir"] = str(directory.resolve())
            with self.subTest(directory=directory.name):
                with self.assertRaises((ValueError, RuntimeError, OSError)):
                    self.extract_selected(records)

    def test_selected_go_filename_cannot_escape_its_package(self):
        for filename in ("../outside.go", str((self.root / "internal/config/config_types.go").resolve())):
            records = self.go_records()
            records[0]["GoFiles"] = [filename]
            with self.subTest(filename=filename):
                with self.assertRaises((ValueError, RuntimeError, OSError)):
                    self.extract_selected(records)

    def test_existing_fixed_source_alias_must_be_selected_by_go(self):
        for alias in ("model_registry", "credential_weight", "proxyutil", "fingerprint", "cloaking", "rse"):
            path = self.root / contracts.CPA_FILES[alias]
            was_present = path.exists()
            if not was_present:
                path.write_text("package fixture\n", encoding="utf-8")
            records = self.go_records()
            relative_dir = path.parent.relative_to(self.root).as_posix()
            record = next(value for value in records if Path(value["Dir"]) == path.parent.resolve())
            record["GoFiles"] = [name for name in self.package_files[relative_dir] if name != path.name]
            with self.subTest(alias=alias):
                with self.assertRaises((ValueError, RuntimeError)):
                    self.extract_selected(records)
            if not was_present:
                path.unlink()


if __name__ == "__main__":
    unittest.main()
