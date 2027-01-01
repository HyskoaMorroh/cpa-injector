"""Synthetic build-evidence contracts; no real Go, Git, or network execution."""
from __future__ import annotations

import base64
from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile


PROJECT = Path(__file__).resolve().parents[1]
HELPER = PROJECT / "runtime/build_evidence.py"
BASE = "a" * 40
VERSION = "v8-native-http.7"
MODULE = "example.invalid/fixture"
MODULE_VERSION = "v1.0.0"
PACKAGE = "github.com/router-for-me/CLIProxyAPI/v8/internal/api"
POLICY = "TestClaudeHTTPRoutePolicyChangeCancelsSilentStream"
DISABLED = "TestClaudeHTTPRouteRetainsAliasPrefixAndRejectsUnavailableSelection"
PATCH_BYTES = b"synthetic reviewed patch bytes for mocked tools only\n"
MODULE_MOD = b"module example.invalid/fixture\n\ngo 1.26.0\n"
MODULE_FILES = {"go.mod": MODULE_MOD, "fixture.go": b"package fixture\n"}
STAGES = ("module_verify_before", "affected_tests", "build", "module_verify_after")
STAGE_LOGS = {
    "module_verify_before": "go-module-verify-before.log",
    "affected_tests": "go-affected-tests.log",
    "build": "go-build.log",
    "module_verify_after": "go-module-verify-after.log",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixture_h1(files):
    """Independent literal Go Hash1 summary, with no production helper calls."""
    summary = b"".join((sha(content) + "  " + name + "\n").encode("utf-8")
                       for name, content in sorted(files.items()))
    return "h1:" + base64.b64encode(hashlib.sha256(summary).digest()).decode("ascii")


def event(action, test=None, package=PACKAGE):
    row = {"Time": "2026-11-02T12:00:00Z", "Action": action, "Package": package}
    if test is not None:
        row["Test"] = test
    if action in ("pass", "skip", "fail"):
        row["Elapsed"] = 0.001
    return row


def component_events():
    # Literal ordering from the reviewed strict component contract, including
    # child termination before either required parent can terminate.
    return [event("start"), event("run", POLICY),
            event("run", POLICY + "/interceptor"), event("pass", POLICY + "/interceptor"),
            event("run", POLICY + "/router"), event("pass", POLICY + "/router"), event("pass", POLICY),
            event("run", DISABLED), event("run", DISABLED + "/disabled"),
            event("pass", DISABLED + "/disabled"), event("pass", DISABLED), event("pass")]


def jsonl(events):
    return b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in events)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class RuntimeBuildEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="runtime-build-evidence-unit-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.go, self.git = self.tools / "go.exe", self.tools / "git.exe"
        self.go.write_bytes(b"")
        self.git.write_bytes(b"")
        self.patch_file = self.root / "reviewed.patch"
        self.patch_file.write_bytes(PATCH_BYTES)
        self.seed = self.root / "read-only-module-seed"
        self.seed.mkdir()
        self.write_seed(self.seed)
        self.source_files = {
            "go.mod": ("module github.com/router-for-me/CLIProxyAPI/v8\n\ngo 1.26.0\n"
                       "require example.invalid/fixture v1.0.0\n").encode(),
            "go.sum": (MODULE + " " + MODULE_VERSION + " " + self.module_h1 + "\n" +
                       MODULE + " " + MODULE_VERSION + "/go.mod " + fixture_h1({"go.mod": MODULE_MOD}) + "\n").encode(),
            ".gitignore": b"/cmd/server/ignored.go\n/cmd/server/ignored-embed.txt\n",
            "cmd/server/main.go": b"package main\nimport _ \"embed\"\n//go:embed ignored-embed.txt\nvar text string\nfunc main() {}\n",
            "cmd/server/ignored.go": b"package main\n// Synthetic Git-ignored Go build input.\n",
            "cmd/server/ignored-embed.txt": b"synthetic ignored embedded input\n",
            "internal/api/claude_http_route.go": b"package api\n",
            "internal/api/claude_http_route_test.go": b"package api\n",
            "sdk/cliproxy/auth/claude_http_routes.go": b"package auth\n",
        }
        for name, data in self.source_files.items():
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (self.source / ".git").mkdir()
        (self.source / ".git" / "synthetic-marker").write_bytes(b"never invoke real Git\n")
        self.report = self.root / "new-run" / "build-receipt.json"
        self.calls = []
        self.failed_stage = None
        self.test_bytes = None
        self.closure_mode = None
        self.drift_stage = None
        self.delete_stage = None
        self.restore_stage = None
        self.required_metadata = None
        self.module = load_module("runtime_build_evidence_synthetic_unit", HELPER)

    def write_seed(self, seed):
        prefix = MODULE + "@" + MODULE_VERSION + "/"
        self.module_h1 = fixture_h1({prefix + name: data for name, data in MODULE_FILES.items()})
        download = seed / "cache/download" / MODULE / "@v"
        download.mkdir(parents=True, exist_ok=True)
        archive = download / (MODULE_VERSION + ".zip")
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as stream:
            for name, data in MODULE_FILES.items():
                stream.writestr(prefix + name, data)
        (download / (MODULE_VERSION + ".ziphash")).write_text(self.module_h1 + "\n", encoding="ascii")
        (download / (MODULE_VERSION + ".mod")).write_bytes(MODULE_MOD)
        (download / (MODULE_VERSION + ".info")).write_text(
            json.dumps({"Version": MODULE_VERSION, "Time": "2026-01-01T00:00:00Z"}), encoding="utf-8")

    @staticmethod
    def tree_bytes(root):
        return {path.relative_to(root).as_posix(): path.read_bytes()
                for path in root.rglob("*") if path.is_file()}

    def closure_bytes(self, env):
        cache = Path(env["GOMODCACHE"])
        if self.required_metadata is not None:
            module, version, content, info = self.required_metadata
            metadata_root = cache / "cache/download" / module / "@v"
            if (metadata_root / (version + ".mod")).read_bytes() != content:
                raise AssertionError("offline graph-only module metadata was not copied exactly")
            if (metadata_root / (version + ".info")).read_bytes() != info:
                raise AssertionError("available graph-only module version metadata was not retained")
        archive = cache / "cache/download" / MODULE / "@v" / (MODULE_VERSION + ".zip")
        if not archive.exists() and env.get("GOPROXY") != "off":
            self.write_seed(cache)
        if archive.exists():
            with zipfile.ZipFile(archive) as stream:
                stream.extractall(cache)
        external_dir = cache / (MODULE + "@" + MODULE_VERSION)
        if self.closure_mode == "module-content-mismatch" and external_dir.exists():
            (external_dir / "fixture.go").write_bytes(b"package fixture\n// tampered\n")
        main = {"ImportPath": "github.com/router-for-me/CLIProxyAPI/v8/cmd/server",
                "Dir": str(self.source / "cmd/server"), "Name": "main",
                "GoFiles": ["main.go", "ignored.go"], "EmbedFiles": ["ignored-embed.txt"],
                "Module": {"Path": "github.com/router-for-me/CLIProxyAPI/v8", "Main": True,
                           "Dir": str(self.source)}}
        external = {"ImportPath": MODULE, "Dir": str(external_dir), "GoFiles": ["fixture.go"],
                    "Module": {"Path": MODULE, "Version": MODULE_VERSION, "Dir": str(external_dir)}}
        generated_root = Path(env["GOCACHE"])
        if self.closure_mode == "generated-outside-cache":
            generated_root = self.root / "outside-generated-testmain"
        generated_root.mkdir(parents=True, exist_ok=True)
        generated = generated_root / "synthetic-testmain-d"
        generated.write_bytes(b"package main\n// Generated test main in the compiler cache.\n")
        test_main = {"ImportPath": PACKAGE + ".test", "Name": "main", "Dir": str(self.source / "internal/api"),
                     "GoFiles": [str(generated)],
                     "Module": {"Path": "github.com/router-for-me/CLIProxyAPI/v8", "Main": True,
                                "Dir": str(self.source)}}
        if self.closure_mode == "package-error":
            external["Error"] = {"Err": "synthetic package error"}
        elif self.closure_mode == "dependency-error":
            external["DepsErrors"] = [{"Err": "synthetic dependency error"}]
        elif self.closure_mode == "replacement":
            external["Module"]["Replace"] = {"Path": "replacement.invalid/module"}
        elif self.closure_mode == "outside-directory":
            outside = self.root / "outside-module"
            outside.mkdir(exist_ok=True)
            (outside / "fixture.go").write_bytes(MODULE_FILES["fixture.go"])
            external["Dir"] = external["Module"]["Dir"] = str(outside)
        return b"".join(json.dumps(row).encode() + b"\n" for row in (main, external, test_main))

    def execute(self, argv, *, cwd, env, stdout_path, stderr_path, timeout):
        argv = [str(value) for value in argv]
        stdout_path, stderr_path = Path(stdout_path), Path(stderr_path)
        name = stdout_path.name
        self.calls.append({"name": name, "argv": argv, "cwd": Path(cwd), "env": dict(env), "timeout": timeout})
        out, err = b"", b""
        if name == "git-head.log":
            out = (BASE + "\n").encode()
        elif name == "git-patch.log":
            out = PATCH_BYTES
        elif name == "git-time.log":
            out = b"1762128000\n"
        elif name == "go-version.log":
            out = b"go version go1.26.10 windows/amd64\n"
        elif name == "windows-closure.log":
            out = self.closure_bytes(env)
        elif name in ("go-module-verify-before.log", "go-module-verify-after.log"):
            out = b"all modules verified\n"
        elif name == "go-affected-tests.log":
            out = jsonl(component_events()) if self.test_bytes is None else self.test_bytes
        elif name == "go-build.log":
            target = Path(argv[argv.index("-o") + 1])
            if not target.is_absolute():
                target = Path(cwd) / target
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"synthetic mocked CPA executable, never executed\n")
        elif "mod" in argv and "download" in argv:
            self.write_seed(Path(env["GOMODCACHE"]))
            out = b"{}\n"
        else:
            raise AssertionError("unexpected mocked tool stage: " + name)
        if name == self.drift_stage:
            (self.source / "cmd/server/ignored-embed.txt").write_bytes(b"changed during mocked command\n")
        if name == self.delete_stage:
            (self.source / "cmd/server/ignored-embed.txt").unlink()
        if name == self.restore_stage:
            (self.source / "cmd/server/ignored-embed.txt").write_bytes(self.source_files["cmd/server/ignored-embed.txt"])
        failed = name == self.failed_stage
        if failed:
            err = b"synthetic tool failure; retained only in private log\n"
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        with stdout_path.open("xb") as stream:
            stream.write(out)
        with stderr_path.open("xb") as stream:
            stream.write(err)
        return {"exit_code": 7 if failed else 0, "timed_out": False, "output_limit": False,
                "process_stopped": True, "readers_stopped": True}

    def arguments(self, *, seed=True, report=None, extra=()):
        result = ["--source-root", str(self.source), "--go-path", str(self.go), "--git-path", str(self.git),
                  "--report", str(self.report if report is None else report), "--base-commit", BASE,
                  "--version", VERSION, "--patch", str(self.patch_file), "--patch-sha256", sha(PATCH_BYTES)]
        if seed:
            result += ["--module-cache", str(self.seed)]
        return result + list(extra)

    def invoke(self, *, args=None, **options):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(self.module, "execute_command", side_effect=self.execute), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            result = self.module.main(self.arguments(**options) if args is None else args)
        self.assertIs(type(result), int)
        return result, stdout.getvalue(), stderr.getvalue()

    def read_receipt(self, path=None):
        return json.loads((self.report if path is None else path).read_text(encoding="utf-8"))

    def assert_failure_artifacts(self):
        receipt = self.read_receipt()
        self.assertIs(receipt["pass"], False)
        self.assertTrue((self.report.parent / "source-before.json").is_file())
        self.assertTrue((self.report.parent / "source-after.json").is_file())
        return receipt

    def test_success_receipt_is_accepted_by_real_component_extractor(self):
        result, _, _ = self.invoke()
        self.assertEqual(result, 0)
        receipt = self.read_receipt()
        self.assertLessEqual(self.report.stat().st_size, 4 * 1024 * 1024)
        for name in ("pass", "candidate_only", "sources_unchanged", "actual_windows_closure_complete", "full_module_cache_integrity_proven"):
            self.assertIs(receipt[name], True)
        self.assertIs(receipt["full_combination_acceptance"], False)
        self.assertIs(receipt["live_provider_equivalence"], False)
        self.assertEqual(receipt["passed_test_cases"], 5)
        self.assertEqual(receipt["failed_test_cases"], [])
        self.assertEqual(receipt["actual_windows_module_closure_count"], 1)
        self.assertTrue(receipt["generated_test_main_sha256"])
        for name, value in receipt["generated_test_main_sha256"].items():
            self.assertFalse(Path(name).is_absolute())
            self.assertEqual(len(value), 64)
        for name in STAGES:
            self.assertEqual(set(receipt[name]), {"arguments", "elapsed_seconds", "exit_code", "log_sha256"})
            self.assertIs(type(receipt[name]["exit_code"]), int)
            self.assertEqual(receipt[name]["exit_code"], 0)
        for name in ("cmd/server/ignored.go", "cmd/server/ignored-embed.txt"):
            self.assertEqual(receipt["source_sha256"][name], sha(self.source_files[name]))
        for name in ("native-http-route-components.json", "go-affected-tests.log", "dependency-cache-receipt.json", "source-before.json", "source-after.json"):
            self.assertTrue((self.report.parent / name).is_file(), name)
        audit_path = str(PROJECT / "audit/native-http-route")
        with patch.object(sys, "path", [audit_path, *sys.path]):
            component = load_module("runtime_build_evidence_component_unit", PROJECT / "audit/native-http-route/component_evidence.py")
        extracted = component.extract_component_evidence(self.report, self.report.parent / "go-affected-tests.log",
                                                        binary_sha256=receipt["binary_sha256"])
        self.assertIs(extracted["pass"], True)
        self.assertIs(extracted["capability_complete"], False)

    def test_offline_default_preserves_seed_and_reuses_only_explicit_build_cache(self):
        before = self.tree_bytes(self.seed)
        task_cache = self.root / "explicit-task-build-cache"
        task_cache.mkdir()
        (task_cache / "sentinel").write_bytes(b"retain explicit task cache\n")
        result, _, _ = self.invoke(extra=("--go-build-cache", str(task_cache)))
        self.assertEqual(result, 0)
        self.assertEqual(self.tree_bytes(self.seed), before)
        self.assertEqual((task_cache / "sentinel").read_bytes(), b"retain explicit task cache\n")
        go_calls = [call for call in self.calls if call["argv"][0] == str(self.go)]
        self.assertTrue(go_calls)
        for call in go_calls:
            self.assertEqual(call["env"]["GOPROXY"], "off")
            self.assertEqual(Path(call["env"]["GOCACHE"]).resolve(), task_cache.resolve())
            self.assertNotEqual(Path(call["env"]["GOMODCACHE"]).resolve(), self.seed.resolve())
        closure = next(call for call in self.calls if call["name"] == "windows-closure.log")
        self.assertIn("-deps", closure["argv"])
        self.assertIn("-test", closure["argv"])
        self.assertIn("./cmd/server", closure["argv"])

    def test_hardlinked_installed_tools_remain_hash_bound_and_usable(self):
        for tool in (self.go, self.git):
            os.link(tool, self.tools / (tool.stem + '-installed-alias.exe'))
            self.assertEqual(tool.stat().st_nlink, 2)
        result, _, _ = self.invoke()
        self.assertEqual(result, 0)
        receipt = self.read_receipt()
        self.assertIs(receipt['pass'], True)
        self.assertEqual(receipt['tool_sha256']['go'], sha(self.go.read_bytes()))
        self.assertEqual(receipt['tool_sha256']['git'], sha(self.git.read_bytes()))

    def test_hardlinked_source_and_module_seed_inputs_still_fail(self):
        metadata = self.seed / 'cache/download' / MODULE / '@v' / (MODULE_VERSION + '.mod')
        for index, target in enumerate((self.source / 'cmd/server/ignored.go', metadata)):
            with self.subTest(input_class='source' if index == 0 else 'module-seed'):
                alias = self.root / ('protected-input-alias-' + str(index))
                os.link(target, alias)
                try:
                    self.calls.clear()
                    report = self.root / ('hardlinked-input-' + str(index)) / 'receipt.json'
                    result, _, _ = self.invoke(report=report)
                    self.assertNotEqual(result, 0)
                    self.assertEqual(self.read_receipt(report)['failure'], 'hardlinked_input_not_allowed')
                    self.assertEqual(len(self.calls), 0)
                finally:
                    alias.unlink()

    def test_public_download_opt_in_is_confined_to_preparation(self):
        result, _, _ = self.invoke(seed=False, extra=("--allow-public-downloads",))
        self.assertEqual(result, 0)
        preparations = [call for call in self.calls if call["argv"][0] == str(self.go)
                        and call["env"].get("GOPROXY") != "off"]
        self.assertTrue(preparations)
        for log in STAGE_LOGS.values():
            call = next(call for call in self.calls if call["name"] == log)
            self.assertEqual(call["env"]["GOPROXY"], "off")
        self.assertIs(self.read_receipt()["pass"], True)

    def test_wrong_patch_hash_fails_before_any_tool_execution(self):
        args = self.arguments()
        args[args.index("--patch-sha256") + 1] = "0" * 64
        result, stdout, stderr = self.invoke(args=args)
        self.assertNotEqual(result, 0)
        self.assertEqual(self.calls, [])
        self.assertNotIn(str(self.source), stdout + stderr)

    def test_existing_report_parent_is_never_reused(self):
        self.report.parent.mkdir()
        sentinel = self.report.parent / "sentinel"
        sentinel.write_bytes(b"pre-existing report directory\n")
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        self.assertEqual(sentinel.read_bytes(), b"pre-existing report directory\n")
        self.assertEqual(self.calls, [])

    def test_cache_aliases_and_seed_overlaps_fail_before_protected_directory_writes(self):
        sibling = self.root / 'sibling'
        sibling.mkdir()
        cases = (sibling / '..' / 'source' / 'cache-alias',
                 sibling / '..' / self.seed.name / 'cache-alias',
                 self.seed / 'canonical-cache-overlap')
        for index, cache in enumerate(cases):
            with self.subTest(cache=cache.name):
                source_paths = {p.relative_to(self.source).as_posix() for p in self.source.rglob('*')}
                seed_paths = {p.relative_to(self.seed).as_posix() for p in self.seed.rglob('*')}
                self.calls.clear()
                result, _, _ = self.invoke(report=self.root / ('cache-rejection-' + str(index)) / 'receipt.json',
                                           extra=('--go-build-cache', str(cache)))
                self.assertNotEqual(result, 0)
                self.assertEqual(len(self.calls), 0)
                self.assertEqual({p.relative_to(self.source).as_posix() for p in self.source.rglob('*')}, source_paths)
                self.assertEqual({p.relative_to(self.seed).as_posix() for p in self.seed.rglob('*')}, seed_paths)

    def test_directory_report_form_has_canonical_receipt_name(self):
        run = self.root / "new-directory-form"
        result, _, _ = self.invoke(report=run)
        self.assertEqual(result, 0)
        self.assertIs(self.read_receipt(run / "build-receipt.json")["pass"], True)

    def test_malformed_or_incomplete_jsonl_cannot_pass_with_zero_tool_exit(self):
        variants = (b"not-json\n", b'{"Action":"pass","Action":"fail"}\n', b'{"Elapsed":1e999}\n',
                    jsonl(component_events()).rstrip(b"\n"), jsonl(component_events()[:-1]))
        for index, raw in enumerate(variants):
            with self.subTest(case=index):
                self.report = self.root / ("bad-jsonl-" + str(index)) / "build-receipt.json"
                self.test_bytes = raw
                result, _, _ = self.invoke()
                self.assertNotEqual(result, 0)
                self.assert_failure_artifacts()

    def test_required_component_skip_blocks_success(self):
        rows = deepcopy(component_events())
        for row in rows:
            if row.get("Test") == POLICY + "/router" and row["Action"] == "pass":
                row["Action"] = "skip"
        self.test_bytes = jsonl(rows)
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        self.assert_failure_artifacts()

    def test_failed_stage_retains_logs_and_before_after_source_snapshots(self):
        self.failed_stage = "go-build.log"
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        receipt = self.assert_failure_artifacts()
        self.assertEqual(receipt["build"]["exit_code"], 7)
        self.assertTrue((self.report.parent / "go-build.log").is_file())

    def test_closure_and_module_integrity_failures_are_not_trusted(self):
        for mode in ("package-error", "dependency-error", "replacement", "outside-directory", "module-content-mismatch"):
            with self.subTest(mode=mode):
                self.report = self.root / ("closure-" + mode) / "build-receipt.json"
                self.closure_mode = mode
                result, _, _ = self.invoke()
                self.assertNotEqual(result, 0)
                self.assert_failure_artifacts()

    def test_archive_h1_mismatch_fails_without_changing_seed(self):
        archive = self.seed / "cache/download" / MODULE / "@v" / (MODULE_VERSION + ".zip")
        with zipfile.ZipFile(archive, "w") as stream:
            stream.writestr(MODULE + "@" + MODULE_VERSION + "/fixture.go", b"package tampered\n")
        before = self.tree_bytes(self.seed)
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        self.assertEqual(self.tree_bytes(self.seed), before)

    def test_generated_test_main_outside_compiler_cache_is_rejected(self):
        self.closure_mode = "generated-outside-cache"
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        self.assert_failure_artifacts()

    def test_go_mod_only_metadata_is_copied_and_its_h1_is_checked(self):
        module, version = "metadata.invalid/graph-only", "v1.2.3"
        content = b"module metadata.invalid/graph-only\n\ngo 1.26.0\n"
        info = json.dumps({"Version": version, "Time": "2026-01-01T00:00:00Z"}).encode()
        metadata_root = self.seed / "cache/download" / module / "@v"
        metadata_root.mkdir(parents=True)
        (metadata_root / (version + ".mod")).write_bytes(content)
        (metadata_root / (version + ".info")).write_bytes(info)
        with (self.source / "go.mod").open("ab") as stream:
            stream.write(("require " + module + " " + version + "\n").encode())
        with (self.source / "go.sum").open("ab") as stream:
            stream.write((module + " " + version + "/go.mod " + fixture_h1({"go.mod": content}) + "\n").encode())
        self.required_metadata = module, version, content, info
        seed_before = self.tree_bytes(self.seed)
        result, _, _ = self.invoke()
        self.assertEqual(result, 0)
        self.assertEqual(self.tree_bytes(self.seed), seed_before)
        self.assertEqual(self.read_receipt()["actual_windows_module_closure_count"], 1)
        closure_call = next(call for call in self.calls if call["name"] == "windows-closure.log")
        private_metadata = Path(closure_call["env"]["GOMODCACHE"]) / "cache/download" / module / "@v"
        self.assertEqual((private_metadata / (version + ".mod")).read_bytes(), content)
        self.assertEqual((private_metadata / (version + ".info")).read_bytes(), info)
        self.assertFalse((private_metadata / (version + ".zip")).exists())

        self.report = self.root / "bad-metadata-h1" / "build-receipt.json"
        (metadata_root / (version + ".mod")).write_bytes(content + b"// altered seed metadata\n")
        seed_before = self.tree_bytes(self.seed)
        self.calls = []
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        self.assertEqual(self.tree_bytes(self.seed), seed_before)
        self.assertFalse(any(call["name"] == "windows-closure.log" for call in self.calls))
        self.assert_failure_artifacts()

    def test_git_ignored_embed_drift_is_retained_as_failure(self):
        self.drift_stage = "go-build.log"
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        receipt = self.assert_failure_artifacts()
        self.assertIs(receipt["sources_unchanged"], False)
        before = json.loads((self.report.parent / "source-before.json").read_text())
        after = json.loads((self.report.parent / "source-after.json").read_text())
        self.assertNotEqual(before, after)

    def test_deleted_ignored_embed_keeps_a_failed_after_snapshot(self):
        self.delete_stage = "go-build.log"
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        receipt = self.assert_failure_artifacts()
        self.assertIs(receipt["sources_unchanged"], False)
        before = json.loads((self.report.parent / "source-before.json").read_text())
        after = json.loads((self.report.parent / "source-after.json").read_text())
        self.assertIn("cmd/server/ignored-embed.txt", before)
        self.assertNotIn("cmd/server/ignored-embed.txt", after)

    def test_source_drift_cannot_be_erased_by_restoration_before_finalizer(self):
        self.drift_stage = "go-build.log"
        self.restore_stage = "go-module-verify-after.log"
        result, _, _ = self.invoke()
        self.assertNotEqual(result, 0)
        receipt = self.assert_failure_artifacts()
        self.assertIs(receipt["sources_unchanged"], False)
        self.assertEqual((self.source / "cmd/server/ignored-embed.txt").read_bytes(),
                         self.source_files["cmd/server/ignored-embed.txt"])

    @unittest.skipUnless(os.name == "nt", "Independent Windows extended-path fixture")
    def test_windows_long_paths_keep_logical_identity_and_module_integrity(self):
        # Build the fixture through literal Win32 paths. Using the production
        # adapter here would hide the very boundary that this test verifies.
        def physical(path):
            return "\\\\?\\" + os.path.abspath(path)

        deep_root = self.source / "long-io"
        long_parent = deep_root
        for index in range(5):
            long_parent /= str(index) + "-" + "nested" * 9
        module_root = long_parent / "module"
        known_file = module_root / "nested/payload.bin"
        self.assertGreater(len(str(known_file)), 260)
        self.addCleanup(shutil.rmtree, physical(deep_root), True)
        os.makedirs(physical(known_file.parent))
        known = b"independent long-path content with a fixed digest\n"
        with open(physical(known_file), "xb") as stream:
            stream.write(known)

        actual_file = self.module.ordinary(known_file, directory=False)
        self.assertEqual(actual_file, known_file)
        self.assertFalse(str(actual_file).startswith("\\\\?\\"))
        self.assertEqual(self.module.logical_path(physical(known_file)), known_file)
        self.assertEqual(self.module.logical_path("\\\\?\\UNC\\synthetic.invalid\\share\\fixture"),
                         Path("\\\\synthetic.invalid\\share\\fixture"))
        self.assertEqual(self.module.ordinary(known_file.parent, directory=True), known_file.parent)
        self.assertEqual(self.module.sha(known_file), sha(known))
        prefix = "example.invalid/long-fixture@v1.0.0"
        self.assertEqual(self.module.directory_hash(module_root, prefix),
                         fixture_h1({prefix + "/nested/payload.bin": known}))
        snapshot = self.module.source_snapshot(self.source)
        relative = known_file.relative_to(self.source).as_posix()
        self.assertEqual(snapshot[relative], sha(known))
        self.assertTrue(all("\\\\?\\" not in name and not Path(name).is_absolute() for name in snapshot))

        seed = long_parent / "seed"
        download = seed / "cache/download" / MODULE / "@v"
        os.makedirs(physical(download))
        archive = download / (MODULE_VERSION + ".zip")
        with zipfile.ZipFile(physical(archive), "w", compression=zipfile.ZIP_DEFLATED) as stream:
            for name, content in MODULE_FILES.items():
                stream.writestr(MODULE + "@" + MODULE_VERSION + "/" + name, content)
        metadata = {
            ".ziphash": (self.module_h1 + "\n").encode("ascii"),
            ".mod": MODULE_MOD,
            ".info": json.dumps({"Version": MODULE_VERSION, "Time": "2026-01-01T00:00:00Z"}).encode(),
        }
        for suffix, content in metadata.items():
            with open(physical(download / (MODULE_VERSION + suffix)), "xb") as stream:
                stream.write(content)
        cache = long_parent / "private/gomodcache"
        sums = {(MODULE, MODULE_VERSION): self.module_h1,
                (MODULE, MODULE_VERSION + "/go.mod"): fixture_h1({"go.mod": MODULE_MOD})}
        seed_identity, _, _ = self.module.seed_cache(seed, cache, sums, self.root)
        self.assertEqual(seed_identity, seed)
        extracted = cache / (MODULE + "@" + MODULE_VERSION)
        os.makedirs(physical(extracted))
        for name, content in MODULE_FILES.items():
            with open(physical(extracted / name), "xb") as stream:
                stream.write(content)
        checks = self.module.verify_modules({(MODULE, MODULE_VERSION): extracted}, cache, sums)
        self.assertEqual(len(checks), 1)
        self.assertIs(checks[0]["all_match"], True)
        self.assertEqual(checks[0]["zip_h1"], self.module_h1)

        json_path = long_parent / "logical-snapshot.json"
        self.module._write(json_path, {relative: snapshot[relative]})
        with open(physical(json_path), "rb") as stream:
            encoded_snapshot = stream.read()
        self.assertEqual(json.loads(encoded_snapshot), {relative: sha(known)})
        self.assertNotIn(b"\\\\\\\\?\\\\", encoded_snapshot)


if __name__ == "__main__":
    unittest.main()
