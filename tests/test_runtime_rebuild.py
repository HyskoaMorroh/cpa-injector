"""Rebuild gates with inert artifacts and fake Git/Go/runner CLIs only.

The real pure validator checks every synthetic report against fixed case/check
identities. No runtime binary, compiler, network or real input is executed.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
import runtime_gate_reports as gates
try:
    from test_runtime_gate_reports import requires_reviewed_sources
except ImportError:  # 以 tests.xxx 形式被导入时
    from tests.test_runtime_gate_reports import requires_reviewed_sources

SCRIPT = PROJECT / "runtime" / "rebuild.ps1"
PATCH = PROJECT / "runtime" / "native-http.patch"
POWERSHELL = shutil.which("pwsh")
COMMIT = "a" * 40
SYNTHETIC_BINARY = b"synthetic rebuilt artifact; never executed\x00\x01"
SYNTHETIC_PATCH = b"reviewed synthetic patch for fake CLIs only\n"
SUITE_STEPS = tuple("python_suite_" + name for name in gates.ALL_SUITE_IDS)

FAKE_DRIVER = r'''
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

kind, args = sys.argv[1], sys.argv[2:]
original = list(args)
suite_id = None
repo = None
if kind == 'git':
    while args and args[0] in ('-c', '-C'):
        if args[0] == '-C':
            repo = Path(args[1])
        args = args[2:]
    command = args[0]
    step = {'ls-remote': 'git_source_url', 'clone': 'git_clone', 'remote': 'git_origin',
            'fetch': 'git_fetch', 'checkout': 'git_checkout', 'status': 'git_status'}.get(command, 'git_other')
    if command == 'rev-parse':
        step = 'git_final_commit' if args[-1] == 'HEAD^{commit}' else 'git_resolve'
    if command == 'apply':
        step = 'git_patch_check' if '--check' in args else 'git_patch_apply'
    if command == 'diff':
        step = 'git_source_unchanged' if '--exit-code' in args else 'git_whitespace'
elif kind == 'go':
    step = 'go_' + args[0]
else:
    import runtime_gate_reports as gates
    script = Path(args[0]).resolve()
    if script.name == 'runtime_gate_reports.py':
        step = 'python_manifest' if '--manifest-json' in args else 'python_validation'
    elif script.name == 'runtime_schema_snapshot.py':
        step = 'python_schema'
    else:
        for suite in gates.suite_manifest(native_websockets=True)['suites']:
            if script == (Path(__file__).parent / suite['runner']).resolve():
                suite_id = suite['id']
                break
        if suite_id is None:
            raise SystemExit('unexpected fake Python command')
        step = 'python_suite_' + suite_id
with Path(os.environ['CPA_REBUILD_EVENTS']).open('a', encoding='utf-8') as output:
    output.write(json.dumps({'step': step, 'args': original,
        'published_descriptor_exists': Path(os.environ['CPA_REBUILD_OUTPUT'], 'capabilities.json').exists(),
        'env': {name: os.environ.get(name) for name in ('GOMAXPROCS', 'GOGC', 'GOMEMLIMIT',
            'CGO_ENABLED', 'GOTOOLCHAIN', 'GOOS', 'GOARCH', 'GOFLAGS', 'GOWORK', 'GIT_INDEX_FILE')}}) + '\n')
failure = os.environ.get('CPA_REBUILD_FAILURE', '')
if failure == step:
    print('synthetic command failure', file=sys.stderr)
    raise SystemExit(17)
if kind == 'git':
    if step == 'git_source_url':
        print('https://github.com/router-for-me/CLIProxyAPI.git')
    elif step == 'git_origin':
        print('https://wrong.invalid/source.git' if failure == 'wrong_origin' else 'https://github.com/router-for-me/CLIProxyAPI.git')
    elif step == 'git_clone':
        target = Path(args[-1])
        target.mkdir(parents=True)
        (target / '.git').mkdir()
    elif step in ('git_resolve', 'git_final_commit'):
        if step == 'git_final_commit' and failure in ('binary_drift', 'schema_drift'):
            target = repo.parent / 'bundle' / ('CPA-native.exe' if failure == 'binary_drift' else 'server-schema.json')
            target.write_bytes(target.read_bytes() + b' ')
        if failure == 'invalid_commit':
            print('invalid-commit')
        else:
            print('b' * 40 if step == 'git_final_commit' and failure == 'commit_drift' else 'a' * 40)
    elif command == 'show':
        print('1767225600')
elif kind == 'go':
    if args[0] == 'version':
        print('go version go1.26.2 windows/amd64 (synthetic)')
    elif args[0] == 'build':
        Path(args[args.index('-o') + 1]).write_bytes(b'synthetic rebuilt artifact; never executed\x00\x01')
else:
    if step in ('python_manifest', 'python_validation'):
        # Execute the real read-only validator instead of forging a pass flag.
        if failure == 'manifest_legacy_downgrade' and step == 'python_manifest':
            args = [value for value in args if value != '--native-websockets']
        raise SystemExit(subprocess.run([sys.executable, *args], check=False).returncode)
    if step == 'python_schema':
        destination = Path(args[args.index('--output') + 1])
        if failure == 'schema_invalid_json':
            destination.write_text('invalid-json', encoding='utf-8')
        else:
            schema = json.loads(Path(os.environ['CPA_REBUILD_SCHEMA']).read_text(encoding='utf-8'))
            if failure.startswith('schema_ws_'):
                kind = failure.removeprefix('schema_ws_')
                definitions = schema['config_structs']
                if kind == 'bool_missing':
                    definitions['CodexKey'].pop('native-websockets')
                elif kind == 'bool_wrong_type':
                    definitions['CodexKey']['native-websockets'] = True
                elif kind == 'section_type_missing':
                    schema['section_field_types']['codex-api-key'].pop('native-websockets')
                elif kind == 'section_name_missing':
                    schema['section_fields']['codex-api-key'].remove('native-websockets')
                elif kind == 'route_pointer_wrong':
                    definitions['CodexKey']['native-websocket-route'] = 'NativeWebsocketRouteConfig'
                elif kind == 'route_missing':
                    definitions.pop('NativeWebsocketRouteConfig')
                elif kind == 'route_field_missing':
                    definitions['NativeWebsocketRouteConfig'].pop('mode')
                elif kind == 'grant_missing':
                    definitions.pop('NativeWebsocketGrant')
                elif kind == 'grant_field_missing':
                    definitions['NativeWebsocketGrant'].pop('principal-sha256')
                elif kind == 'grant_bool_wrong_type':
                    definitions['NativeWebsocketGrant']['allow-opaque'] = True
                elif kind == 'grant_unknown_field':
                    definitions['NativeWebsocketGrant']['unknown'] = 'bool'
            destination.write_text(json.dumps(schema, indent=2), encoding='utf-8')
    else:
        from tests.test_runtime_gate_reports import synthetic_report
        binary = Path(args[args.index('--binary' if suite_id == 'native-websockets' else '--cpa-binary') + 1])
        report = synthetic_report(suite_id, hashlib.sha256(binary.read_bytes()).hexdigest())
        spec = gates.get_suite_inventory(suite_id)
        if suite_id == 'codex-parity':
            row = report['cases'][0]
            if failure == 'report_hash':
                report[spec['binary_field']] = '0' * 64
            elif failure == 'report_missing_case':
                report['cases'].pop()
            elif failure == 'report_duplicate_case':
                report['cases'][-1]['name'] = row['name']
            elif failure == 'report_missing_check':
                row['assertions'].pop()
                report['summary']['assertions'] -= 1
            elif failure == 'report_duplicate_path':
                row['assertions'][1]['path'] = row['assertions'][0]['path']
            elif failure == 'report_failed_assertion':
                row['assertions'][0]['pass'] = False
            elif failure == 'report_external_upstream':
                report['external_upstream_requests'] = True
            elif failure == 'report_string_pass':
                report['pass'] = 'true'
            elif failure == 'report_fake_count':
                report['summary']['cases'] = '46'
        if suite_id == 'same-protocol':
            continuation = next(row for row in report['cases'] if 'turns' in row)
            if failure == 'report_incomplete_turn':
                continuation['turns'].pop()
            elif failure == 'report_disabled_cooling':
                report['runtime_control_policy']['disable-cooling'] = True
        if suite_id == 'native-policy':
            row = report['cases'][0]
            if failure == 'policy_missing_check':
                row['checks'].pop('runtime_stopped')
                report['summary']['checks'] -= 1
            elif failure == 'policy_two_attempts':
                row['upstream_attempts'] = 2
            elif failure == 'policy_bool_attempt':
                row['upstream_attempts'] = True
            elif failure == 'policy_raw_mismatch':
                row['captured_sha256'] = 'd' * 64
            elif failure == 'policy_missing_cleanup':
                row['checks'].pop('private_temp_removed')
            elif failure == 'policy_wrong_mode':
                row['mode'] = 'count'
            elif failure == 'policy_runtime_alive':
                row['checks']['runtime_stopped'] = False
        if suite_id == 'native-websockets':
            row = report['cases'][0]
            if failure == 'ws_missing_check':
                row['checks'].pop('direct_fixture_valid')
                report['summary']['assertions'] -= 1
            elif failure == 'ws_two_attempts':
                row['cpa']['upstream_connections'] = 2
            elif failure == 'ws_bool_attempts':
                row['cpa']['upstream_connections'] = True
            elif failure == 'ws_missing_case':
                report['cases'].pop()
            elif failure == 'ws_duplicate_case':
                report['cases'][-1] = row
            elif failure == 'ws_failed_negotiation':
                next(r for r in report['cases'] if r['variant'] != 'plain')['checks']['compression_negotiation_equal_and_expected'] = False
            elif failure == 'ws_runtime_alive':
                report['processes_stopped'] = False
            elif failure == 'ws_source_changed':
                report['runner_source_sha256']['ws_native.py'] = '0' * 64
        if not (failure == 'report_missing_file' and suite_id == 'claude-parity'
                or failure == 'policy_missing_file' and suite_id == 'native-policy'
                or failure == 'ws_missing_file' and suite_id == 'native-websockets'):
            Path(args[args.index('--report' if suite_id == 'native-websockets' else '--output') + 1]).write_text(json.dumps(report), encoding='utf-8')
'''


class RebuildStaticTests(unittest.TestCase):
    def test_published_rebuild_covers_latest_public_delta_packages(self):
        source = SCRIPT.read_text(encoding='utf-8')
        for package in ('./internal/signature', './internal/translator/common', './sdk/pluginhost',
                        './sdk/pluginapi', './sdk/config'):
            self.assertIn("'" + package + "'", source)

    def test_fresh_source_git_enables_long_paths_without_changing_user_config(self):
        source = SCRIPT.read_text(encoding='utf-8')
        invocation = source.split('function Invoke-SourceGit', 1)[1].split('function Assert-NativeWebsocketSchema', 1)[0]
        self.assertIn("'-c', 'core.longpaths=true'", invocation)
        self.assertNotIn('config --global', invocation)
        self.assertIn("if ($clean) { throw 'Fresh checkout is not clean.' }", source)

    def test_fake_cli_driver_is_valid_python(self):
        compile(FAKE_DRIVER, "synthetic-rebuild-driver.py", "exec")

    def test_pinned_patch_contains_all_native_layers_and_only_source(self):
        names = re.findall(r"^diff --git a/(\S+) b/\S+$", PATCH.read_text(encoding="utf-8"), re.MULTILINE)
        self.assertGreaterEqual(len(names), 78)
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(name.endswith(".go") or name == "config.example.yaml" for name in names))
        for name in ("sdk/cliproxy/auth/native_responses.go", "sdk/cliproxy/auth/conductor_lifecycle.go",
                     "sdk/api/handlers/handlers_native_http.go", "sdk/cliproxy/executor/types.go",
                     "internal/runtime/executor/codex_native_responses_executor.go",
                     "internal/runtime/executor/claude_native_messages_executor.go",
                     "internal/runtime/executor/openai_native_chat_executor.go",
                     "internal/runtime/executor/gemini_native_http_executor.go"):
            self.assertIn(name, names)
        source = SCRIPT.read_text(encoding="utf-8")
        if "PENDING_REVIEWED_NATIVE_V5_PATCH" in source:
            self.assertIn("$patchHash -cnotmatch '^[0-9a-f]{64}$'", source)
            self.assertIn('publication is disabled', source)
        else:
            self.assertIn(hashlib.sha256(PATCH.read_bytes()).hexdigest(), source)
            for name in ('internal/config/native_websockets.go', 'internal/api/native_websocket_route.go',
                         'sdk/access/native_websocket_watch.go', 'internal/pluginhost/native_route_policy.go'):
                self.assertIn(name, names)

    def test_script_has_no_bypass_and_requires_all_seven_suites(self):
        source = SCRIPT.read_text(encoding="utf-8")
        for public_dependency in ('./internal/logging', './internal/util', './internal/translator/antigravity/claude',
                                  './internal/translator/antigravity/gemini', './internal/translator/codex/claude',
                                  './internal/translator/gemini/claude', './internal/translator/openai/claude',
                                  './sdk/cliproxy', './sdk/pluginabi'):
            self.assertIn("'" + public_dependency + "'", source)
        for expected in ("'apply', '--check', '--index'", "'-trimpath'", "capabilities.json",
                         "runtime_gate_reports.py", "'--manifest-json'", "'--reports-dir'", "9162", "424"):
            self.assertIn(expected, source)
        for name in gates.ALL_SUITE_IDS:
            self.assertIn("'" + name + "'", source)
        self.assertNotIn("C:\\Users\\", source)
        parameters = source.split("$ErrorActionPreference", 1)[0]
        self.assertNotRegex(parameters, r"(?i)\$(SkipTests|SkipHarness|ForcePublish|SourceURL|CPABinary)\s*[,=)]")
        for earlier, later in (("'patch-check'", "'go-affected-tests'"),
                               ("'source-schema'", "'go-module-integrity'"),
                               ("'go-affected-tests'", "'real-binary-'"),
                               ("'runtime-gate-validation'", "$descriptor =")):
            self.assertLess(source.index(earlier), source.index(later))
        self.assertIn("'--source-root'", source)
        self.assertEqual(source.count("'--native-websockets'"), 2)
        self.assertIn('Assert-NativeWebsocketSchema -Schema $serverSchema', source)

    @unittest.skipUnless(POWERSHELL, "PowerShell 7 is required for AST parsing")
    def test_powershell_parser_accepts_script(self):
        program = "$tokens=$null; $errors=$null; [Management.Automation.Language.Parser]::ParseFile($env:CPA_REBUILD_PARSE_PATH,[ref]$tokens,[ref]$errors) | Out-Null; if($errors.Count){$errors | ForEach-Object Message; exit 1}"
        result = subprocess.run([POWERSHELL, "-NoProfile", "-Command", program],
                                env=dict(os.environ, CPA_REBUILD_PARSE_PATH=str(SCRIPT)), capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(POWERSHELL, "PowerShell 7 is required")
    def test_unselected_review_patch_is_fail_closed_before_tools(self):
        with tempfile.TemporaryDirectory() as temp:
            unselected = Path(temp) / 'unselected-rebuild.ps1'
            source, count = re.subn(r"(?m)^\$patchHash = '[^']+'$",
                                   "$patchHash = 'PENDING_REVIEWED_NATIVE_V5_PATCH'",
                                   SCRIPT.read_text(encoding='utf-8'))
            self.assertEqual(count, 1)
            unselected.write_text(source, encoding='utf-8')
            result = subprocess.run([POWERSHELL, '-NoProfile', '-File', str(unselected),
                '-GitPath', 'not-a-real-git-tool', '-GoPath', 'not-a-real-go-tool',
                '-PythonPath', 'not-a-real-python-tool', '-OutputDirectory', str(Path(temp) / 'output')],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('publication is disabled', result.stdout + result.stderr)
            self.assertFalse((Path(temp) / 'output').exists())


@unittest.skipUnless(POWERSHELL and os.name == "nt", "Windows PowerShell 7 fake CLI acceptance")
@requires_reviewed_sources
class RebuildFakeCLITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = gates.suite_manifest(native_websockets=True)
        if (cls.manifest['cases'], cls.manifest['assertions']) != (424, 9162):
            raise AssertionError("Review rebuild gates when the complete matrix changes")
        specification = importlib.util.spec_from_file_location(
            '_rebuild_contract_fixtures', PROJECT / 'tests' / 'test_runtime_contracts.py')
        fixtures = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(fixtures)
        cls.server_schema = fixtures.synthetic_server_schema()
        cls.server_schema['config_structs']['CodexKey'].update({
            'native-websockets': 'bool', 'native-websocket-route': '*NativeWebsocketRouteConfig'})
        cls.server_schema['config_structs']['NativeWebsocketRouteConfig'] = {
            'id': 'string', 'mode': 'string', 'grants': '[]NativeWebsocketGrant'}
        cls.server_schema['config_structs']['NativeWebsocketGrant'] = {
            'provider': 'string', 'principal-sha256': 'string', 'allow-opaque': 'bool'}
        cls.server_schema['section_fields']['codex-api-key'] = sorted(cls.server_schema['config_structs']['CodexKey'])
        cls.server_schema['section_field_types']['codex-api-key'] = dict(cls.server_schema['config_structs']['CodexKey'])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="CPA rebuild mock ! ")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        runtime = self.base / "runtime"
        runtime.mkdir()
        self.script = runtime / SCRIPT.name
        # Review an inert patch only in a temporary script. Never bypass the
        # real script's independently pinned production patch.
        source, replacements = re.subn(r"(?m)^\$patchHash = '[^']+'$",
            "$patchHash = '" + hashlib.sha256(SYNTHETIC_PATCH).hexdigest() + "'", SCRIPT.read_text(encoding='utf-8'))
        self.assertEqual(replacements, 1)
        self.script.write_text(source, encoding='utf-8')
        (runtime / PATCH.name).write_bytes(SYNTHETIC_PATCH)
        for relative in ('runtime_schema_snapshot.py', 'runtime_gate_reports.py', 'runtime_gate_inventory.json',
                         'tests/test_runtime_gate_reports.py', *self.manifest['source_sha256']):
            destination = self.base / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(PROJECT / relative, destination)
        (self.base / 'tests' / '__init__.py').write_text('', encoding='utf-8')
        driver = self.base / "fake_driver.py"
        driver.write_text(FAKE_DRIVER, encoding="utf-8")
        self.tools = {}
        for name in ("git", "go", "python"):
            wrapper = self.base / ("fake-" + name + ".ps1")
            wrapper.write_text("& $env:CPA_REBUILD_REAL_PYTHON $env:CPA_REBUILD_DRIVER '" + name + "' @args\nexit $LASTEXITCODE\n", encoding="utf-8")
            self.tools[name] = wrapper
        self.events = self.base / "events.jsonl"
        schema = self.base / 'fixture-server-schema.json'
        schema.write_text(json.dumps(self.server_schema), encoding='utf-8')
        allowed = {"SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "COMSPEC", "TEMP", "TMP"}
        self.environment = {name: value for name, value in os.environ.items() if name.upper() in allowed}
        self.environment.update(CPA_REBUILD_REAL_PYTHON=sys.executable, CPA_REBUILD_DRIVER=str(driver),
                                CPA_REBUILD_EVENTS=str(self.events), CPA_REBUILD_SCHEMA=str(schema),
                                CPA_REBUILD_OUTPUT=str(self.base / 'verified output'), POWERSHELL_TELEMETRY_OPTOUT="1")
        self.output = self.base / "verified output"

    def invoke(self, failure="", *extra):
        self.events.unlink(missing_ok=True)
        result = subprocess.run([POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(self.script),
                                 "-GitPath", str(self.tools["git"]), "-GoPath", str(self.tools["go"]),
                                 "-PythonPath", str(self.tools["python"]), "-OutputDirectory", str(self.output), *extra],
                                cwd=self.base, env=dict(self.environment, CPA_REBUILD_FAILURE=failure),
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45)
        self.calls = [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()] if self.events.exists() else []
        workspaces = {Path(call['args'][-1]).parent for call in self.calls if call['step'] == 'git_clone'}
        # Manifest failures precede cloning; retain their exact diagnostic path
        # for cleanup too. Never enumerate or delete unrelated temp folders.
        workspaces.update(Path(value.strip()) for value in re.findall(
            r'Diagnostic workspace retained:\s*([^\r\n]+)', result.stdout))
        for work in workspaces:
            if work.name.startswith("cpa-runtime-rebuild-") and work.parent == Path(tempfile.gettempdir()):
                self.addCleanup(shutil.rmtree, work, True)
        return result

    def assert_blocked(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.output.exists(), "Failed gates must not publish a runtime")
        self.assertTrue(all(not call['published_descriptor_exists'] for call in self.calls))

    def test_success_publishes_matching_contract_after_all_seven_gates(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.output / "CPA-native.exe").read_bytes(), SYNTHETIC_BINARY)
        descriptor = json.loads((self.output / "capabilities.json").read_text(encoding="utf-8"))
        self.assertEqual(descriptor['schema_version'], 2)
        self.assertEqual(descriptor['server_schema'], self.server_schema)
        self.assertEqual(descriptor["source_commit"], COMMIT)
        self.assertEqual(descriptor["artifacts"][0]["sha256"], hashlib.sha256(SYNTHETIC_BINARY).hexdigest())
        self.assertEqual(set(descriptor['capabilities']), {'native-responses', 'native-messages', 'native-openai-chat', 'native-gemini', 'native-websockets'})
        verification = json.loads((self.output / "verification.json").read_text(encoding="utf-8"))
        self.assertEqual((verification["runtime_gate_cases"], verification["runtime_gate_assertions"]), (424, 9162))
        self.assertEqual((verification["parity_cases"], verification["parity_assertions"]), (46, 1407))
        self.assertEqual(verification['runtime_gate_inventory_sha256'], gates.INVENTORY_SHA256)
        self.assertEqual(len(verification['runtime_gate_report_sha256']), 7)
        schema_path = self.output / 'server-schema.json'
        self.assertEqual(json.loads(schema_path.read_text(encoding='utf-8')), self.server_schema)
        self.assertEqual(verification['server_schema_sha256'], hashlib.sha256(schema_path.read_bytes()).hexdigest())
        for filename, digest in verification['runtime_gate_report_sha256'].items():
            self.assertEqual(digest, hashlib.sha256((self.output / 'evidence' / filename).read_bytes()).hexdigest())
        steps = [call["step"] for call in self.calls]
        self.assertEqual([step for step in steps if step in SUITE_STEPS], list(SUITE_STEPS))
        self.assertEqual(steps.count('python_schema'), 1)
        for step in ('go_mod', 'go_test', 'go_build', *SUITE_STEPS, 'python_validation'):
            self.assertLess(steps.index('python_schema'), steps.index(step))
        self.assertLess(steps.index("git_patch_check"), steps.index("go_test"))
        self.assertLess(steps.index("go_test"), steps.index(SUITE_STEPS[0]))
        self.assertLess(steps.index(SUITE_STEPS[-1]), steps.index('python_validation'))
        build = next(call for call in self.calls if call["step"] == "go_build")
        self.assertIn("-trimpath", build["args"])
        self.assertIn("main.Version=v8-native-http.6", " ".join(build["args"]))
        self.assertEqual(build["env"]["GOMEMLIMIT"], "128MiB")
        self.assertEqual(build["env"]["GOMAXPROCS"], "1")
        self.assertIsNone(build["env"]["GIT_INDEX_FILE"])
        self.assertTrue(all(not call['published_descriptor_exists'] for call in self.calls))
        tests = next(call for call in self.calls if call['step'] == 'go_test')
        self.assertIn('./internal/api/...', tests['args'])
        for package in ('./internal/access/config_access', './sdk/access', './internal/pluginhost', './internal/logging'):
            self.assertIn(package, tests['args'])
        self.assertIn('-timeout=180s', tests['args'])
        schema = next(call for call in self.calls if call['step'] == 'python_schema')
        clone = next(call for call in self.calls if call['step'] == 'git_clone')
        self.assertEqual(Path(schema['args'][schema['args'].index('--source-root') + 1]), Path(clone['args'][-1]))
        codex = next(call for call in self.calls if call['step'] == SUITE_STEPS[0])
        self.assertIn('all', codex['args'])
        self.assertIn('native-responses', codex['args'])
        self.assertIn('--native', next(call for call in self.calls if call['step'] == 'python_suite_same-protocol')['args'])
        policy = next(call for call in self.calls if call['step'] == 'python_suite_native-policy')
        self.assertEqual(Path(policy['args'][0]), self.base / 'audit' / 'native-policy-parity' / 'baseline.py')
        self.assertEqual(Path(policy['args'][policy['args'].index('--output') + 1]).name, 'native-policy.json')
        ws = next(call for call in self.calls if call['step'] == 'python_suite_native-websockets')
        self.assertEqual(Path(ws['args'][0]), self.base / 'audit' / 'websocket-parity' / 'runtime_gate.py')
        self.assertEqual(Path(ws['args'][ws['args'].index('--report') + 1]).name, 'native-websockets.json')

    def test_patch_conflict_blocks_go_and_does_not_fallback(self):
        self.assert_blocked(self.invoke("git_patch_check"))
        steps = [call["step"] for call in self.calls]
        self.assertIn("git_patch_check", steps)
        self.assertNotIn("git_patch_apply", steps)
        self.assertNotIn("go_test", steps)
        self.assertEqual(steps.count("git_fetch"), 1)

    def test_wrong_origin_and_commit_block_before_apply(self):
        for failure in ("wrong_origin", "invalid_commit"):
            with self.subTest(failure=failure):
                self.assert_blocked(self.invoke(failure))
                self.assertIn("git_origin" if failure == "wrong_origin" else "git_resolve", [call["step"] for call in self.calls])
                self.assertNotIn("git_patch_apply", [call["step"] for call in self.calls])

    def test_every_suite_runner_failure_blocks_publication(self):
        for step in SUITE_STEPS:
            with self.subTest(step=step):
                self.assert_blocked(self.invoke(step))
                steps = [call['step'] for call in self.calls]
                self.assertIn(step, steps)
                self.assertNotIn('python_validation', steps)

    def test_gate_failures_and_source_drift_never_publish(self):
        for failure in ("go_mod", "go_test", "go_build", "python_validation", "git_source_unchanged"):
            with self.subTest(failure=failure):
                self.assert_blocked(self.invoke(failure))
                self.assertIn(failure, [call["step"] for call in self.calls])

    def test_schema_failure_blocks_go_gates_and_never_publishes(self):
        for failure in ('python_schema', 'schema_invalid_json'):
            with self.subTest(failure=failure):
                self.assert_blocked(self.invoke(failure))
                steps = [call['step'] for call in self.calls]
                self.assertIn('python_schema', steps)
                for step in ('go_mod', 'go_test', 'go_build', *SUITE_STEPS):
                    self.assertNotIn(step, steps)

    def test_mutation_after_successful_reports_blocks_publication(self):
        for failure in ('binary_drift', 'schema_drift', 'commit_drift'):
            with self.subTest(failure=failure):
                self.assert_blocked(self.invoke(failure))
                steps = [call['step'] for call in self.calls]
                self.assertIn('python_validation', steps)
                self.assertIn('git_final_commit', steps)

    def test_forged_or_incomplete_reports_never_publish(self):
        for failure in ("report_hash", "report_missing_case", "report_duplicate_case", "report_missing_check",
                        "report_duplicate_path", "report_failed_assertion", "report_external_upstream",
                        "report_string_pass", "report_fake_count", "report_incomplete_turn",
                        "report_disabled_cooling", "report_missing_file"):
            with self.subTest(failure=failure):
                self.assert_blocked(self.invoke(failure))
                self.assertIn("python_validation", [call["step"] for call in self.calls])

    def test_reviewed_runner_drift_blocks_before_git(self):
        runner = self.base / self.manifest['suites'][-1]['runner']
        runner.write_bytes(runner.read_bytes() + b'\n# unreviewed change\n')
        self.assert_blocked(self.invoke())
        self.assertEqual([call['step'] for call in self.calls], ['python_manifest'])

    def test_native_policy_missing_tampered_or_incomplete_evidence_never_publishes(self):
        for failure in ('policy_missing_file', 'policy_missing_check', 'policy_two_attempts', 'policy_bool_attempt',
                        'policy_raw_mismatch', 'policy_missing_cleanup', 'policy_wrong_mode', 'policy_runtime_alive'):
            with self.subTest(failure=failure):
                self.assert_blocked(self.invoke(failure))
                steps = [call['step'] for call in self.calls]
                self.assertIn('python_suite_native-policy', steps)
                self.assertIn('python_validation', steps)

    def test_websocket_missing_or_tampered_evidence_never_grants_capability(self):
        for failure in ('ws_missing_file', 'ws_missing_check', 'ws_two_attempts', 'ws_bool_attempts',
                        'ws_missing_case', 'ws_duplicate_case', 'ws_failed_negotiation',
                        'ws_runtime_alive', 'ws_source_changed'):
            with self.subTest(failure=failure):
                self.assert_blocked(self.invoke(failure))
                steps = [call['step'] for call in self.calls]
                self.assertIn('python_suite_native-websockets', steps)
                self.assertIn('python_validation', steps)

    def test_websocket_actual_schema_graph_is_required_before_go(self):
        for failure in ('bool_missing', 'bool_wrong_type', 'section_type_missing', 'section_name_missing',
                        'route_pointer_wrong', 'route_missing', 'route_field_missing', 'grant_missing',
                        'grant_field_missing', 'grant_bool_wrong_type', 'grant_unknown_field'):
            with self.subTest(failure=failure):
                self.assert_blocked(self.invoke('schema_ws_' + failure))
                steps = [call['step'] for call in self.calls]
                self.assertIn('python_schema', steps)
                self.assertNotIn('go_mod', steps)
                self.assertNotIn('go_test', steps)
                self.assertNotIn('go_build', steps)

    def test_legacy_six_suite_downgrade_cannot_publish_fifth_capability(self):
        self.assert_blocked(self.invoke('manifest_legacy_downgrade'))
        self.assertEqual([call['step'] for call in self.calls], ['python_manifest'])

    def test_existing_output_is_preserved_before_any_cli(self):
        self.output.mkdir()
        sentinel = self.output / "known-good.exe"
        sentinel.write_bytes(b"previously verified runtime")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sentinel.read_bytes(), b"previously verified runtime")
        self.assertEqual(self.calls, [])

    def test_modified_patch_fails_before_any_cli(self):
        (self.script.parent / PATCH.name).write_bytes(b"unreviewed patch")
        self.assert_blocked(self.invoke())
        self.assertEqual(self.calls, [])

    def test_output_cannot_write_into_existing_source(self):
        source = self.script.parent / "cpa-source"
        source.mkdir()
        self.output = source / "new-artifacts"
        self.assert_blocked(self.invoke())
        self.assertEqual(self.calls, [])

    def test_explicit_commit_is_requested_once_and_recorded(self):
        result = self.invoke("", "-Ref", COMMIT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        fetch = [call for call in self.calls if call["step"] == "git_fetch"]
        self.assertEqual(len(fetch), 1)
        self.assertEqual(fetch[0]["args"][-1], COMMIT)
        evidence = json.loads((self.output / "verification.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["requested_ref"], COMMIT)


if __name__ == "__main__":
    unittest.main()
