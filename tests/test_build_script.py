import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = PROJECT_ROOT / "build.ps1"


class BuildScriptPreflightTests(unittest.TestCase):
    def setUp(self):
        self.powershell = shutil.which("powershell") or shutil.which("powershell.exe")
        if os.name != "nt" or not self.powershell:
            self.skipTest("Windows PowerShell is required for the build-script contract test")
        self.temp = tempfile.TemporaryDirectory(prefix="cpa build fixture ")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "workspace with spaces"
        self.root.mkdir()
        shutil.copy2(BUILD_SCRIPT, self.root / "build.ps1")
        self.filter_root = self.root / "tools" / "agentrouter-codex-filter"
        self._write("tools/agentrouter-codex-filter/package.json", '{"scripts":{"build":"node build.js"}}')
        self._write("runtime/capabilities.json", "{}")
        self._write("runtime/CPA-native.exe", "fixture")
        self._write("browser_sites.json", "{}")
        self._write("chrome_current_inventory.ps1", "# fixture")
        self._write("checkin-recipes/sites.json", "{}")
        self._write("probe_questions.json", "[]")
        self._write("cpa_account_injector.py", "# fixture")
        self._write("cpa_gui.py", "# fixture")
        self._write("browser_inventory.py", "# fixture")
        for name in ("models-cache.json", "contracts-cache.json", "vendor-cache.json", "client-contracts-cache.json"):
            self._write(name, "{}")
        for name in (
            "agentrouter-checkin.ps1", "chatflowsai-checkin.ps1", "omniai-checkin.ps1",
            "newapi-passkey.ps1", "newapi-catalog.ps1",
        ):
            self._write(f"checkin-omniai/{name}", "# fixture")
        for name in (
            "sites.json", "agentrouter-checkin.ps1", "portable-runtime.ps1", "browser-session.ps1",
            "browser-errors.ps1", "recovery-state.ps1", "anyrouter-profile.ps1", "freegg-checkin.ps1",
            "chatflowsai-checkin.ps1", "12zx-checkin.ps1", "config.json", "saved-password-accounts-anyrouter.json", "pin.txt",
            "accounts-anyrouter.json",
        ):
            self._write(f"checkin-reference/{name}", "fixture")
        self.fake_python = self.root / "fake python.cmd"
        self.fake_python.write_text("@echo off\r\nexit /b 0\r\n", encoding="ascii")
        self.fake_npm = self.root / "fake npm.cmd"
        self.fake_npm.write_text(
            "@echo off\r\n"
            ">>\"%CPA_BUILD_TEST_TRACE%\" echo invoked-cwd=%CD%\r\n"
            ">>\"%CPA_BUILD_TEST_TRACE%\" echo invoked-args=%*\r\n"
            "exit /b 47\r\n",
            encoding="ascii",
        )
        self.trace = self.root / "npm invocation trace.txt"

    def _write(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    @staticmethod
    def _ps_quote(path):
        return "'" + str(path).replace("'", "''") + "'"

    def _run_build(self):
        command = f"""
$ErrorActionPreference = 'Stop'
function Get-Command {{
    [CmdletBinding()]
    param([string]$Name, [string]$CommandType)
    if ($Name -ne 'npm.cmd') {{ throw "Unexpected command lookup: $Name" }}
    [IO.File]::AppendAllText($env:CPA_BUILD_TEST_TRACE, [Environment]::NewLine)
    [pscustomobject]@{{ Source = $env:CPA_BUILD_TEST_NPM }}
}}
try {{
    & {self._ps_quote(self.root / 'build.ps1')} -Python {self._ps_quote(self.fake_python)}
    exit 0
}} catch {{
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 91
}}
"""
        env = os.environ.copy()
        env["CPA_BUILD_TEST_TRACE"] = str(self.trace)
        env["CPA_BUILD_TEST_NPM"] = str(self.fake_npm)
        return subprocess.run(
            [self.powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=30,
        )

    def test_required_file_failure_happens_before_npm_lookup(self):
        (self.root / "contracts-cache.json").unlink()
        result = self._run_build()
        self.assertEqual(result.returncode, 91, result.stdout + result.stderr)
        self.assertIn("Required build input is missing: contracts-cache.json", result.stdout + result.stderr)
        self.assertFalse(self.trace.exists(), "npm must not be looked up or invoked before required-file validation")

    def test_npm_receives_only_build_args_from_its_own_directory(self):
        result = self._run_build()
        self.assertEqual(result.returncode, 91, result.stdout + result.stderr)
        trace = self.trace.read_text(encoding="utf-8")
        self.assertIn(f"invoked-cwd={self.filter_root}", trace)
        self.assertIn("invoked-args=run build", trace)
        self.assertNotIn("--prefix", trace)


if __name__ == "__main__":
    unittest.main()
