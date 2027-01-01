"""Real Windows CMD tests, using only temporary portable synthetic fixtures.

No production executable/data is copied or run. Every application invocation is
offline; the only account is the reserved synthetic.example.invalid hostname.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE_FILES = ("inject.cmd", "cpa_account_injector.py", "config_integrity.py",
                "native_http_routes.py", "priority_policy.py", "site_inventory.py", "model_audit.py",
                "contracts.py", "probe.py", "client_contracts.py", "runtime_contracts.py",
                "client_compatibility.py", "client_compatibility_transport.py", "client_compatibility_evidence.py")
PUBLIC_CACHES = ("models-cache.json", "contracts-cache.json", "vendor-cache.json",
                 "client-contracts-cache.json")


@unittest.skipUnless(os.name == "nt", "Real CMD regression tests require Windows")
class LauncherTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self, dirname="portable 空格 (roundtrip) ! percent%CPA_TEST_UNDEFINED%"):
        with tempfile.TemporaryDirectory(prefix="cpa-launcher-") as temp:
            base = Path(temp) / dirname
            base.mkdir()
            for name in SOURCE_FILES + PUBLIC_CACHES:
                source = ROOT / name
                if source.exists():
                    shutil.copy2(source, base / name)
            (base / "accounts.txt").write_text(
                "https://synthetic.example.invalid,synthetic-test-placeholder,codex\n",
                encoding="utf-8")
            (base / "config.yaml").write_text("port: 8317\n", encoding="utf-8")
            (base / "custom_models.yaml").write_text("global: {}\nsites: []\n", encoding="utf-8")
            # Tests must always exercise the real Python fallback.
            self.assertFalse((base / "cpa-injector.exe").exists())
            self.assertFalse((base / "dist" / "cpa-injector.exe").exists())
            yield base

    def run_cmd(self, base, *arguments, wrapper="inject.cmd", extra_env=None):
        # Expanding each argument through one environment variable avoids adding
        # an extra parser layer for literal percent signs. CMD expands these
        # once; the launcher must preserve the expanded ! and % characters.
        environment = {k: v for k, v in os.environ.items() if not k.upper().startswith("CPA_")}
        environment.update(PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
        environment["CPA_LAUNCHER_TEST_WRAPPER"] = str(base / wrapper)
        tokens = ['"%CPA_LAUNCHER_TEST_WRAPPER%"']
        for index, argument in enumerate(arguments):
            name = "CPA_LAUNCHER_TEST_ARG_" + str(index)
            environment[name] = str(argument)
            tokens.append('"%' + name + '%"')
        if extra_env:
            environment.update(extra_env)
        cmd = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
        command = subprocess.list2cmdline([cmd]) + ' /d /v:off /s /c "' + " ".join(tokens) + '"'
        result = subprocess.run(command, executable=cmd, cwd=base.parent, env=environment,
                                input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=45, shell=False)
        return result.returncode, result.stdout.decode("utf-8", errors="replace")

    def assert_source_unchanged(self, base, before):
        self.assertEqual((base / "config.yaml").read_bytes(), before)
        self.assertEqual(list(base.glob("*.bak-*")), [])

    def test_positional_preview_survives_portable_special_characters(self):
        with self.fixture() as base:
            source = base / "config.yaml"
            output = base / "result 空格 (out) ! percent%.yaml"
            before = source.read_bytes()
            code, text = self.run_cmd(base, source, base / "accounts.txt", output,
                                      "-n", "-y", "--offline", "--no-sites")
            self.assertEqual(code, 0, text)
            self.assertIn("--dry-run", text)
            self.assert_source_unchanged(base, before)
            self.assertFalse(output.exists())

    def test_named_valued_options_and_probe_site_are_forwarded_offline(self):
        with self.fixture() as base:
            contract_cache = base / "contract cache (named) ! percent%.json"
            shutil.copy2(base / "contracts-cache.json", contract_cache)
            output = base / "new output (named) ! %.yaml"
            before = (base / "config.yaml").read_bytes()
            # If an offline run even loads the probe module, leave a marker.
            # This edits only a synthetic temporary copy, never product source.
            (base / "probe.py").write_text(
                "from pathlib import Path\nPath(__file__).with_name('probe-imported.marker').write_text('unexpected')\n",
                encoding="utf-8")
            code, text = self.run_cmd(base, "--config", base / "config.yaml",
                                      "--accounts", base / "accounts.txt", "--out", output,
                                      "--contract-cache", contract_cache,
                                      "--probe-site", "synthetic.example.invalid",
                                      "--offline", "-n", "-y", "--no-sites")
            self.assertEqual(code, 0, text)
            self.assertNotIn("required one argument", text)
            self.assertNotIn("argument --contract-cache", text)
            self.assertFalse((base / "probe-imported.marker").exists(), text)
            self.assert_source_unchanged(base, before)
            self.assertFalse(output.exists())

    def test_yes_alias_writes_only_requested_output_with_python_fallback(self):
        with self.fixture() as base:
            output = base / "nested (output) ! percent%" / "result.yaml"
            before = (base / "config.yaml").read_bytes()
            code, text = self.run_cmd(base, "--config", base / "config.yaml",
                                      "--accounts", base / "accounts.txt", "--out", output,
                                      "--offline", "--no-sites", "-y")
            self.assertEqual(code, 2, text)
            self.assertIn("正式生成须在线核验", text)
            self.assertFalse(output.exists())
            self.assert_source_unchanged(base, before)

    def test_invalid_accounts_nonzero_preview_and_no_config_writes(self):
        with self.fixture() as base:
            (base / "accounts.txt").write_text("invalid-row\n", encoding="utf-8")
            before = (base / "config.yaml").read_bytes()
            output = base / "never-created.yaml"
            code, text = self.run_cmd(base, base / "config.yaml", base / "accounts.txt", output,
                                      "--offline", "-n", "-y")
            self.assertEqual(code, 2, text)
            self.assert_source_unchanged(base, before)
            self.assertFalse(output.exists())

    def test_invalid_accounts_missing_source_is_not_created(self):
        with self.fixture() as base:
            (base / "config.yaml").unlink()
            (base / "accounts.txt").write_text("invalid-row\n", encoding="utf-8")
            output = base / "never-created.yaml"
            code, text = self.run_cmd(base, "--config", base / "config.yaml",
                                      "--accounts", base / "accounts.txt", "--out", output,
                                      "--offline", "-n")
            self.assertEqual(code, 2, text)
            self.assertFalse((base / "config.yaml").exists())
            self.assertFalse(output.exists())

    def test_missing_valued_argument_preserves_argparse_exit_code(self):
        with self.fixture() as base:
            before = (base / "config.yaml").read_bytes()
            code, text = self.run_cmd(base, "--offline", "-n", "--contract-cache")
            self.assertEqual(code, 2, text)
            self.assertIn("--contract-cache", text)
            self.assert_source_unchanged(base, before)
            self.assertFalse((base / "out" / "config.new.yaml").exists())

    def test_isolated_python_loads_sibling_source_dependencies(self):
        with self.fixture() as base:
            # -I must ignore cwd/user imports yet the application must explicitly
            # load its portable sibling modules. The socket guard prevents any
            # accidental external I/O in this inspection process.
            program = (
                "import importlib.util,json,socket,sys;"
                "socket.create_connection=lambda *a,**k:(_ for _ in ()).throw(AssertionError('Network forbidden'));"
                "spec=importlib.util.spec_from_file_location('portable_core',sys.argv[1]);"
                "core=importlib.util.module_from_spec(spec);sys.modules[spec.name]=core;spec.loader.exec_module(core);"
                "integrity=core._integrity_module();probe=core._load_probe_module();"
                "spec2=importlib.util.spec_from_file_location('portable_contracts',sys.argv[2]);"
                "contracts=importlib.util.module_from_spec(spec2);sys.modules[spec2.name]=contracts;spec2.loader.exec_module(contracts);"
                "print(json.dumps({'isolated':sys.flags.isolated,'integrity':bool(integrity),'probe':bool(probe),'contracts':bool(contracts)}))"
            )
            result = subprocess.run([sys.executable, "-I", "-c", program,
                                     str(base / "cpa_account_injector.py"), str(base / "contracts.py")],
                                    cwd=base.parent, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=15, env={k: v for k, v in os.environ.items()
                                                    if not k.upper().startswith("CPA_")})
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
            self.assertEqual(json.loads(result.stdout),
                             {"isolated": 1, "integrity": True, "probe": True, "contracts": True})

    def test_original_wrapper_loses_contract_cache_value(self):
        original = ROOT / "audit" / "original-20261028" / "inject.cmd"
        if not original.is_file():
            self.skipTest("Original wrapper snapshot unavailable")
        # Use a plain path to isolate argument parsing from the separate ! bug.
        with self.fixture("original-plain") as base:
            shutil.copy2(original, base / "original.cmd")
            cache = base / "contracts-cache.json"
            before = (base / "config.yaml").read_bytes()
            code, text = self.run_cmd(base, "--contract-cache", cache, "--offline", "-n",
                                      wrapper="original.cmd")
            self.assertIn("argument --contract-cache: expected one argument", text)
            # The original wrapper's restore_cp subroutine also overwrites the
            # child errorlevel with zero in preview-only mode.
            self.assertEqual(code, 0, text)
            self.assert_source_unchanged(base, before)
            self.assertFalse((base / "out" / "config.new.yaml").exists())

    def test_original_wrapper_loses_probe_site_value(self):
        original = ROOT / "audit" / "original-20261028" / "inject.cmd"
        if not original.is_file():
            self.skipTest("Original wrapper snapshot unavailable")
        with self.fixture("original-plain") as base:
            shutil.copy2(original, base / "original.cmd")
            before = (base / "config.yaml").read_bytes()
            code, text = self.run_cmd(base, "--probe-site", "synthetic.example.invalid",
                                      "--offline", "-n", wrapper="original.cmd")
            self.assertIn("argument --probe-site: expected one argument", text)
            self.assertEqual(code, 0, text)
            self.assert_source_unchanged(base, before)
            self.assertFalse((base / "out" / "config.new.yaml").exists())


if __name__ == "__main__":
    unittest.main()
