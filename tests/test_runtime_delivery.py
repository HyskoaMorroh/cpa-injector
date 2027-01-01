"""Offline delivery tests; CPA never runs and one CMD fixture uses installed Python."""
from fixture_generation import generate_fixture
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import runtime_contracts as runtime
import test_runtime_contracts as fixtures


class RuntimeDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.descriptor, self.binary, _ = fixtures.write_fixture(self.base / "runtime")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(runtime.platform, "system", return_value="Windows"))
        self.stack.enter_context(patch.object(runtime.platform, "machine", return_value="AMD64"))
        self.contract = runtime.load_verified_contract(self.descriptor)
        self.sha = hashlib.sha256(fixtures.BINARY).hexdigest()
        self.config = self.base / "portable %PATH% ! & (output)" / "config %TEMP% ! & ^ (中文).yaml"
        self.target = self.config.parent / f"CPA-native-{self.sha[:12]}.exe"
        config_hash = hashlib.sha256(self.config.name.encode("utf-8")).hexdigest()[:12]
        self.launcher = self.config.parent / f"start-CPA-{self.sha[:12]}-{config_hash}.cmd"

    def prepare(self, **kwargs):
        return runtime.prepare_launcher(self.contract, self.config, **kwargs)

    def test_delivery_requires_verified_contract_before_accessing_artifacts(self):
        for operation in (runtime.export_runtime, runtime.prepare_launcher):
            with self.subTest(operation=operation.__name__), self.assertRaises(runtime.RuntimeContractError):
                operation(None, self.config)
        self.assertFalse(self.config.parent.exists())

    def test_launcher_is_portable_and_bound_to_exact_runtime_and_config(self):
        path, data = self.prepare()
        self.assertEqual(path, self.launcher)
        self.assertFalse(self.config.parent.exists())
        text = data.decode("utf-8")
        self.assertIn("setlocal DisableDelayedExpansion\r\n", text)
        self.assertIn('pushd "%~dp0"', text)
        self.assertIn(f'"%~dp0{self.target.name}" -config "%~dp0config %%TEMP%% ! & ^ (中文).yaml"', text)
        self.assertIn('set "CPA_NATIVE_EXIT=%errorlevel%"', text)
        self.assertIn('endlocal & exit /b %CPA_NATIVE_EXIT%', text)
        self.assertNotIn(str(self.base), text)
        self.assertNotIn("start ", text.lower())

    def test_reserved_paths_reject_binary_even_if_matching_bytes(self):
        self.config.parent.mkdir()
        self.target.write_bytes(fixtures.BINARY)
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.export_runtime(self.contract, self.config.parent, reserved_paths=[self.target])
        self.assertEqual(self.target.read_bytes(), fixtures.BINARY)

    def test_launcher_preflight_rejects_reserved_path_without_creating_directory(self):
        with self.assertRaises(runtime.RuntimeContractError):
            self.prepare(reserved_paths=[self.launcher])
        self.assertFalse(self.config.parent.exists())

    def test_launcher_preflight_rejects_conflicting_file_and_symlink(self):
        self.launcher.parent.mkdir()
        self.launcher.write_bytes(b"existing user data")
        with self.assertRaises(runtime.RuntimeContractError):
            self.prepare()
        self.assertEqual(self.launcher.read_bytes(), b"existing user data")
        self.launcher.unlink()
        other = self.base / "other.cmd"
        other.write_bytes(b"existing user data")
        try:
            self.launcher.symlink_to(other)
        except OSError:
            self.skipTest("This Windows account cannot create file symlinks")
        with self.assertRaises(runtime.RuntimeContractError):
            self.prepare()
        self.assertEqual(other.read_bytes(), b"existing user data")

    def test_identical_launcher_is_reused_and_changed_content_is_preserved(self):
        path, data = self.prepare()
        self.config.parent.mkdir()
        runtime.write_launcher(path, data)
        before = path.stat().st_mtime_ns
        runtime.write_launcher(path, data)
        self.assertEqual(path.stat().st_mtime_ns, before)
        path.write_bytes(b"changed user data")
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.write_launcher(path, data)
        self.assertEqual(path.read_bytes(), b"changed user data")

    def test_runtime_created_after_preflight_is_rechecked_before_reuse(self):
        original = runtime._export_targets
        def create_conflict(*args, **kwargs):
            targets = original(*args, **kwargs)
            self.config.parent.mkdir()
            self.target.write_bytes(b"concurrent unrelated data")
            return targets
        with patch.object(runtime, "_export_targets", side_effect=create_conflict):
            with self.assertRaises(runtime.RuntimeContractError):
                runtime.export_runtime(self.contract, self.config.parent)
        self.assertEqual(self.target.read_bytes(), b"concurrent unrelated data")

    def test_launcher_created_after_preflight_is_rechecked_before_reuse(self):
        path, data = self.prepare()
        self.config.parent.mkdir()
        original = runtime._check_launcher
        def create_conflict(*args, **kwargs):
            original(*args, **kwargs)
            if not path.exists():
                path.write_bytes(b"concurrent unrelated data")
        with patch.object(runtime, "_check_launcher", side_effect=create_conflict):
            with self.assertRaises(runtime.RuntimeContractError):
                runtime.write_launcher(path, data)
        self.assertEqual(path.read_bytes(), b"concurrent unrelated data")

    def test_reserved_paths_resolve_aliases_before_creating_output(self):
        alias = self.target.parent / "unused" / ".." / self.target.name
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.export_runtime(self.contract, self.config.parent, reserved_paths=[alias])
        self.assertFalse(self.config.parent.exists())

    @unittest.skipUnless(os.name == "nt", "Real CMD execution requires Windows")
    def test_real_cmd_preserves_special_config_name_and_child_exit_status(self):
        # Reuse the installed Python executable as a harmless process fixture.
        # sitecustomize records argv and exits before its -c command executes;
        # no CPA binary or product data is executed, and no EXE is built here.
        python_bytes = Path(sys.executable).read_bytes()
        self.binary.write_bytes(python_bytes)
        description = json.loads(self.descriptor.read_text(encoding="utf-8"))
        description["artifacts"][0]["sha256"] = hashlib.sha256(python_bytes).hexdigest()
        self.descriptor.write_text(json.dumps(description), encoding="utf-8")
        contract = runtime.load_verified_contract(self.descriptor)
        launcher, data = runtime.prepare_launcher(contract, self.config)
        runtime.export_runtime(contract, self.config.parent, reserved_paths=[self.config, launcher])
        runtime.write_launcher(launcher, data)
        self.config.write_bytes(b"synthetic configuration")
        bootstrap = self.base / "python-bootstrap"
        bootstrap.mkdir()
        record = self.base / "observed.json"
        (bootstrap / "sitecustomize.py").write_text(
            "import json,os,sys\n"
            "with open(os.environ['CPA_RUNTIME_RECORD'], 'w', encoding='utf-8') as out:\n"
            "    json.dump({'argv':sys.argv,'cwd':os.getcwd()},out)\n"
            "os._exit(37)\n", encoding="utf-8")
        environment = dict(os.environ)
        environment.update(PYTHONHOME=sys.base_prefix, PYTHONPATH=str(bootstrap),
                           CPA_RUNTIME_RECORD=str(record), CPA_RUNTIME_LAUNCHER=str(launcher),
                           CPA_TEST_ESC="must never expand", PYTHONUTF8="1")
        environment["PATH"] = str(Path(sys.executable).parent) + os.pathsep + environment.get("PATH", "")
        cmd = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
        command = subprocess.list2cmdline([cmd]) + ' /d /v:off /s /c ""%CPA_RUNTIME_LAUNCHER%""'
        result = subprocess.run(command, executable=cmd, cwd=self.base, env=environment,
                                input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=30, shell=False)
        self.assertEqual(result.returncode, 37, result.stdout.decode("utf-8", errors="replace"))
        observed = json.loads(record.read_text(encoding="utf-8"))
        self.assertEqual(observed["argv"], ["-c", str(self.config)])
        self.assertEqual(Path(observed["cwd"]), self.config.parent)


class RuntimeMainDeliveryTests(unittest.TestCase):
    run_main = fixtures.RuntimeMainTests.run_main

    def setUp(self):
        fixtures.RuntimeMainTests.setUp(self)
        self.source_before = self.config.read_bytes()

    def native(self, enabled=True):
        sites = yaml.safe_load(self.sites.read_text(encoding="utf-8"))
        sites["sites"][0]["sections"]["codex-api-key"]["props"]["native-responses"] = enabled
        self.sites.write_text(yaml.safe_dump(sites), encoding="utf-8")

    def names(self, output=None):
        output = output or self.output
        binary_hash = hashlib.sha256(fixtures.BINARY).hexdigest()[:12]
        config_hash = hashlib.sha256(output.name.encode("utf-8")).hexdigest()[:12]
        return (output.parent / f"CPA-native-{binary_hash}.exe",
                output.parent / f"start-CPA-{binary_hash}-{config_hash}.cmd")

    def test_native_true_generation_exports_exact_binary_and_launcher_without_execution(self):
        self.native()
        with patch("subprocess.Popen", side_effect=AssertionError("runtime must not be started")):
            self.assertEqual(self.run_main(), 0)
        binary, launcher = self.names()
        self.assertEqual(binary.read_bytes(), fixtures.BINARY)
        self.assertTrue(launcher.is_file())
        self.assertIs(yaml.safe_load(self.output.read_text(encoding="utf-8"))["codex-api-key"][0]["native-responses"], True)
        self.assertEqual(self.config.read_bytes(), self.source_before)

    def test_native_false_does_not_deploy_runtime(self):
        self.assertEqual(self.run_main(), 0)
        self.assertTrue(self.output.is_file())
        self.assertFalse(any(self.output.parent.glob("*.exe")))
        self.assertFalse(any(self.output.parent.glob("*.cmd")))

    def test_native_preview_never_creates_runtime_launcher_or_output_directory(self):
        self.native()
        self.assertEqual(self.run_main("--dry-run"), 0)
        self.assertFalse(self.output.parent.exists())
        self.assertEqual(self.config.read_bytes(), self.source_before)

    def test_conflicting_launcher_preserves_existing_config_before_runtime_copy(self):
        self.native()
        self.output.parent.mkdir()
        self.output.write_bytes(b"existing output configuration")
        binary, launcher = self.names()
        launcher.write_bytes(b"existing user launcher")
        with self.assertRaises(core.InjectorError):
            self.run_main()
        self.assertFalse(binary.exists())
        self.assertEqual(self.output.read_bytes(), b"existing output configuration")
        self.assertEqual(launcher.read_bytes(), b"existing user launcher")
        self.assertEqual(self.config.read_bytes(), self.source_before)

    def test_runtime_failure_precedes_in_place_backup_and_configuration_write(self):
        self.native()
        binary, _ = self.names(self.config)
        binary.write_bytes(b"existing unrelated binary")
        # The fixture always supplies --out; remove only that option for in-place.
        args = ["--config", str(self.config), "--accounts", str(self.accounts),
                "--sites", str(self.sites), "--offline", "--no-vendor-sources", "--no-contracts", "--in-place"]
        with self.assertRaises(core.InjectorError):
            generate_fixture(core, args)
        self.assertEqual(self.config.read_bytes(), self.source_before)
        self.assertEqual(binary.read_bytes(), b"existing unrelated binary")
        self.assertEqual(list(self.base.glob("*.bak-*")), [])

    def test_runtime_rechecks_binary_after_final_result_validation(self):
        self.native()
        original_verify = core.verify
        def change_after_validation(*args, **kwargs):
            problems = original_verify(*args, **kwargs)
            self.binary.write_bytes(b"changed after final validation")
            return problems
        with patch.object(core, "verify", side_effect=change_after_validation):
            with self.assertRaises(core.InjectorError):
                self.run_main()
        self.assertFalse(self.output.parent.exists())
        self.assertEqual(self.config.read_bytes(), self.source_before)

    def test_runtime_export_does_not_reuse_an_input_cache(self):
        self.native()
        binary, _ = self.names()
        with self.assertRaises(core.InjectorError):
            self.run_main("--catalog-cache", str(binary))
        self.assertFalse(self.output.exists())
        self.assertFalse(binary.exists())
        self.assertEqual(self.config.read_bytes(), self.source_before)

    def test_output_config_cannot_use_the_generated_binary_name(self):
        self.native()
        binary, _ = self.names()
        with self.assertRaises(core.InjectorError):
            self.run_main("--out", str(binary))
        self.assertFalse(binary.exists())
        self.assertEqual(self.config.read_bytes(), self.source_before)

    def test_bundled_onefile_runtime_is_exported_next_to_actual_output(self):
        self.native()
        bundle = self.base / "_MEIPASS"
        descriptor, bundled_binary, _ = fixtures.write_fixture(bundle / "runtime")
        self.path.unlink()
        with patch.object(sys, "frozen", True, create=True), patch.object(sys, "_MEIPASS", str(bundle), create=True):
            self.assertEqual(self.run_main(), 0)
        binary, launcher = self.names()
        self.assertEqual(binary.read_bytes(), bundled_binary.read_bytes())
        self.assertTrue(launcher.is_file())
        self.assertTrue(descriptor.is_file())


class RuntimeBuildDeclarationTests(unittest.TestCase):
    def test_onefile_bundle_contains_only_public_metadata_and_exact_runtime_inputs(self):
        source = (Path(__file__).resolve().parents[1] / "build.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("'--hidden-import', 'runtime_contracts'", source)
        self.assertIn("runtime\\capabilities.json", source)
        self.assertIn("runtime\\CPA-native.exe", source)
        self.assertIn("';runtime'", source)
        self.assertIn("'--add-binary'", source)
        self.assertNotIn("'accounts.txt'", source)
        self.assertNotIn("'config.yaml'", source)
        common_args = source.split("$commonArgs = @(", 1)[1].split("& $Python @commonArgs", 1)[0]
        inventory_args = source.split("$inventoryArgs = @(", 1)[1].split("& $Python @inventoryArgs", 1)[0]
        self.assertNotIn("custom_models.yaml", common_args)
        self.assertNotIn("custom_models.yaml", inventory_args)
        self.assertIn("$sitesFile = Join-Path $projectRoot 'custom_models.yaml'", source)
        self.assertIn("Copy-Item -LiteralPath $sitesFile", source)

    @unittest.skipUnless(os.name == "nt", "Build failure checks require Windows PowerShell")
    def test_filter_build_uses_one_npm_executable_after_runtime_validation(self):
        script = (Path(__file__).resolve().parents[1] / 'build.ps1').read_text(encoding='utf-8-sig')
        self.assertLess(script.index('Required build input is missing'), script.index("Get-Command 'npm.cmd'"))
        self.assertIn('Select-Object -First 1 -ExpandProperty Source', script)
        self.assertIn('Push-Location -LiteralPath $filterRoot', script)
        self.assertEqual(script.count('& $npm run build'), 1)
        self.assertNotIn('--prefix $filterRoot', script)

    def test_missing_runtime_inputs_fail_before_build_or_directory_creation(self):
        script = Path(__file__).resolve().parents[1] / "build.ps1"
        powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            build = base / "build.ps1"
            build.write_bytes(script.read_bytes())
            for missing in ("capabilities.json", "CPA-native.exe"):
                with self.subTest(missing=missing):
                    result = subprocess.run([str(powershell), "-NoProfile", "-ExecutionPolicy", "Bypass",
                                             "-File", str(build), "-Python", "must-never-start-build"],
                                            cwd=base, capture_output=True, timeout=30)
                    text = (result.stdout + result.stderr).decode("utf-8", errors="replace")
                    self.assertNotEqual(result.returncode, 0, text)
                    self.assertIn("Required build input is missing", text)
                    self.assertIn(missing, text)
                    self.assertFalse((base / "build").exists())
                    self.assertFalse((base / "dist").exists())
                    (base / "runtime").mkdir(exist_ok=True)
                    (base / "runtime/capabilities.json").write_text("{}", encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
