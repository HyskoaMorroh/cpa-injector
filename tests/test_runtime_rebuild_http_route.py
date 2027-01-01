"""Optional HTTP7 rebuild integration with synthetic tools and real pure validators.

All fake reports live in temporary test directories. No Go, Git, provider, or
runtime executable is invoked, and no production runtime is copied or changed.
"""
from copy import deepcopy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import unittest
from unittest.mock import patch

from tests import test_runtime_rebuild as legacy
from tests import test_runtime_build_evidence as build_fixture


PROJECT = legacy.PROJECT
gates = legacy.gates
HTTP_PATCH = build_fixture.PATCH_BYTES
HTTP_PIN = hashlib.sha256(HTTP_PATCH).hexdigest()
HTTP_SUITE = "python_suite_native-http-routes"
ENVIRONMENT_KEYS = ("GOMODCACHE", "GOCACHE", "GOPATH", "GOENV", "GOFLAGS", "GOWORK",
                    "GOTOOLCHAIN", "GOOS", "GOARCH", "CGO_ENABLED", "GOPROXY", "GOSUMDB")
PROXY_ENVIRONMENT_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                          "http_proxy", "https_proxy", "all_proxy", "no_proxy")
SYNTHETIC_PROXIES = {"HTTP_PROXY": "http://synthetic-http-proxy.invalid:18080",
                     "HTTPS_PROXY": "http://synthetic-https-proxy.invalid:18443",
                     "ALL_PROXY": "socks5://synthetic-all-proxy.invalid:19090",
                     "NO_PROXY": "synthetic-bypass.invalid"}


HTTP_DRIVER_PREFIX = r'''
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch

kind, http_args = sys.argv[1], sys.argv[2:]
failure = os.environ.get('CPA_REBUILD_FAILURE', '')
http_environment_keys = ('GOMODCACHE','GOCACHE','GOPATH','GOENV','GOFLAGS','GOWORK',
    'GOTOOLCHAIN','GOOS','GOARCH','CGO_ENABLED','GOPROXY','GOSUMDB','TEMP','TMP',
    'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY','http_proxy','https_proxy','all_proxy','no_proxy')

def http_record(step, args, env=None):
    env = os.environ if env is None else env
    with Path(os.environ['CPA_REBUILD_EVENTS']).open('a', encoding='utf-8') as output:
        output.write(json.dumps({'step':step,'args':list(map(str,args)),
            'published_descriptor_exists':Path(os.environ['CPA_REBUILD_OUTPUT'],'capabilities.json').exists(),
            'env':{name:env.get(name) for name in http_environment_keys}})+'\n')

if kind == 'python' and http_args and http_args[0] == '-c':
    mode = http_args[2]
    step = 'python_http7_environment' if mode == 'environment' else 'python_http7_verify'
    previous = []
    events_path = Path(os.environ['CPA_REBUILD_EVENTS'])
    if events_path.exists():
        previous = [json.loads(line) for line in events_path.read_text(encoding='utf-8').splitlines()]
    verify_number = 1 + sum(row['step'] == 'python_http7_verify' for row in previous)
    http_record(step, http_args)
    if failure == step:
        raise SystemExit(17)
    if mode == 'verify' and verify_number == 2:
        source, receipt, component = Path(http_args[4]), Path(http_args[5]), Path(http_args[7])
        if failure == 'http7_source_tamper':
            target = source/'cmd/server/ignored-embed.txt'
            target.write_bytes(target.read_bytes()+b'changed after runtime gates\n')
        elif failure == 'http7_receipt_tamper':
            value = json.loads(receipt.read_text(encoding='utf-8'))
            value['pass'] = False
            receipt.write_text(json.dumps(value), encoding='utf-8')
        elif failure == 'http7_component_tamper':
            value = json.loads(component.read_text(encoding='utf-8'))
            value['global_log_summary']['events'] += 1
            component.write_text(json.dumps(value), encoding='utf-8')
        elif failure == 'http7_dependency_tamper':
            target = receipt.parent/'dependency-cache-receipt.json'
            target.write_bytes(target.read_bytes()+b' ')
        elif failure.startswith('http7_suite_tamper_'):
            import runtime_gate_reports as gates
            suite_id = failure[len('http7_suite_tamper_'):]
            suite = next(row for row in gates.suite_manifest(native_websockets=True,native_http_route=True)['suites']
                         if row['id'] == suite_id)
            target = receipt.parent.parent/suite['report_filename']
            target.write_bytes(target.read_bytes()+b'\n')
        elif failure == 'http7_gate_summary_tamper':
            target = receipt.parent.parent/'runtime-gate-verification.json'
            target.write_bytes(target.read_bytes()+b'\n')
    # Execute the actual inline Python program. It is a pure environment/source/
    # digest/component check and cannot execute a real compiler or runtime.
    raise SystemExit(subprocess.run([sys.executable,*http_args],check=False).returncode)

if kind == 'python' and http_args and Path(http_args[0]).name == 'build_evidence.py':
    http_record('python_http7_build',http_args)
    if failure == 'python_http7_build':
        raise SystemExit(17)
    from tests import test_runtime_build_evidence as fixtures
    fixture = fixtures.RuntimeBuildEvidenceTests('test_success_receipt_is_accepted_by_real_component_extractor')
    fixture.setUp()
    fixture.source = Path(http_args[http_args.index('--source-root')+1])
    def synthetic_execute(argv, **kwargs):
        http_record('http7_mock_'+Path(kwargs['stdout_path']).name,argv,kwargs['env'])
        return fixture.execute(argv,**kwargs)
    try:
        with patch.object(fixture.module,'execute_command',side_effect=synthetic_execute):
            result = fixture.module.main(http_args[1:])
    finally:
        fixture.doCleanups()
    raise SystemExit(result)

if (kind == 'python' and http_args and
        Path(http_args[0]).resolve() == (Path(__file__).parent/'audit/native-http-route/runtime_gate.py').resolve()):
    http_record('python_suite_native-http-routes',http_args)
    if failure == 'python_suite_native-http-routes':
        raise SystemExit(17)
    import runtime_gate_reports as gates
    binary = Path(http_args[http_args.index('--binary')+1])
    receipt = Path(http_args[http_args.index('--build-receipt')+1])
    report = json.loads(Path(os.environ['CPA_REBUILD_HTTP_FIXTURE']).read_text(encoding='utf-8'))
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    report['runtime_sha256'] = binary_hash
    report['build_admission'] = {'binary_sha256':binary_hash,'candidate_only':True,
        'full_module_cache_integrity_proven':True,'receipt_sha256':hashlib.sha256(receipt.read_bytes()).hexdigest()}
    source_hashes = gates.suite_manifest(native_websockets=True,native_http_route=True)['source_sha256']
    report['runner_source_sha256'] = {Path(name).name:value for name,value in source_hashes.items()
        if Path(name).name in ('runtime_gate.py','inventory.py','runtime_gate_inventory.json')
        and name.startswith('audit/native-http-route/')}
    Path(http_args[http_args.index('--report')+1]).write_text(json.dumps(report),encoding='utf-8')
    raise SystemExit(0)
'''


def fake_driver():
    driver = legacy.FAKE_DRIVER.replace("(target / '.git').mkdir()",
        "(target / '.git').mkdir()\n        shutil.copytree(Path(os.environ['CPA_REBUILD_SOURCE_FIXTURE']), target, dirs_exist_ok=True)")
    driver = driver.replace("print('1767225600')", "print('1762128000')")
    driver = driver.replace("'CGO_ENABLED', 'GOTOOLCHAIN', 'GOOS', 'GOARCH', 'GOFLAGS', 'GOWORK', 'GIT_INDEX_FILE'",
        "'CGO_ENABLED', 'GOTOOLCHAIN', 'GOOS', 'GOARCH', 'GOFLAGS', 'GOWORK', 'GIT_INDEX_FILE', "
        "'GOMODCACHE', 'GOCACHE', 'GOPATH', 'GOENV', 'GOPROXY', 'GOSUMDB', 'TEMP', 'TMP', "
        "'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'")
    return HTTP_DRIVER_PREFIX + "\n" + driver


@unittest.skipUnless(legacy.POWERSHELL and os.name == "nt", "Windows PowerShell 7 fake CLI acceptance")
@legacy.requires_reviewed_sources
class HTTPRouteRebuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        legacy.RebuildFakeCLITests.setUpClass.__func__(cls)
        cls.server_schema = deepcopy(cls.server_schema)
        claude = cls.server_schema['config_structs']['ClaudeKey']
        claude['native-messages'] = 'bool'
        claude['native-http-route'] = '*NativeHTTPRouteConfig'
        cls.server_schema['config_structs']['NativeHTTPRouteConfig'] = {'id':'string','grants':'[]NativeHTTPGrant'}
        cls.server_schema['config_structs']['NativeHTTPGrant'] = {'provider':'string','principal-sha256':'string'}
        cls.server_schema['section_fields']['claude-api-key'] = sorted(claude)
        cls.server_schema['section_field_types']['claude-api-key'] = dict(claude)
        cls.http_manifest = gates.suite_manifest(native_websockets=True,native_http_route=True)

    def setUp(self):
        legacy.RebuildFakeCLITests.setUp(self)
        source, count = re.subn(r"(?m)^\$nativeHttpPatchHash = '[^']+'$",
            "$nativeHttpPatchHash = '"+HTTP_PIN+"'", self.script.read_text(encoding='utf-8'))
        self.assertEqual(count,1)
        self.script.write_text(source,encoding='utf-8')
        (self.script.parent/'native-http-v7.patch').write_bytes(HTTP_PATCH)
        for relative in ('runtime/build_evidence.py','tests/test_runtime_build_evidence.py',
                         'runtime_gate_http_route_inventory.json',
                         *self.http_manifest['source_sha256']):
            target = self.base/relative
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(PROJECT/relative,target)
        fixture = build_fixture.RuntimeBuildEvidenceTests('test_success_receipt_is_accepted_by_real_component_extractor')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        source_fixture = self.base/'synthetic-source'
        shutil.copytree(fixture.source,source_fixture)
        self.environment['CPA_REBUILD_SOURCE_FIXTURE'] = str(source_fixture)
        wire,_component = gates._http_modules()
        specification = importlib.util.spec_from_file_location('_rebuild_http_wire_fixture',
            PROJECT/'audit/native-http-route/test_report_validation.py')
        module = importlib.util.module_from_spec(specification)
        with patch.dict(sys.modules,report_validation=wire):
            specification.loader.exec_module(module)
        http_fixture = self.base/'synthetic-http-wire-fixture.json'
        http_fixture.write_text(json.dumps(module.schema_fixture_not_execution_proof()),encoding='utf-8')
        self.environment['CPA_REBUILD_HTTP_FIXTURE'] = str(http_fixture)
        Path(self.environment['CPA_REBUILD_DRIVER']).write_text(fake_driver(),encoding='utf-8')

    invoke = legacy.RebuildFakeCLITests.invoke
    assert_blocked = legacy.RebuildFakeCLITests.assert_blocked

    def http(self,failure="",*extra):
        return self.invoke(failure,'-NativeHttpRoute',*extra)

    def test_pending_http7_pin_fails_before_any_tool(self):
        source,count = re.subn(r"(?m)^\$nativeHttpPatchHash = '[^']+'$",
            "$nativeHttpPatchHash = 'PENDING_REVIEWED_NATIVE_HTTP7_PATCH'",self.script.read_text(encoding='utf-8'))
        self.assertEqual(count,1)
        self.script.write_text(source,encoding='utf-8')
        self.assert_blocked(self.http())
        self.assertEqual(self.calls,[])

    def test_success_adds_http_capability_only_after_eight_real_validator_suites(self):
        self.environment.update(SYNTHETIC_PROXIES)
        result = self.http()
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        descriptor = json.loads((self.output/'capabilities.json').read_text(encoding='utf-8'))
        verification = json.loads((self.output/'verification.json').read_text(encoding='utf-8'))
        self.assertEqual(descriptor['capabilities']['native-http-route'],
            {'section':'claude-api-key','type':'*NativeHTTPRouteConfig'})
        self.assertEqual(len(descriptor['capabilities']),6)
        self.assertEqual(verification['runtime_version'],'v8-native-http.7')
        self.assertEqual((verification['runtime_gate_cases'],verification['runtime_gate_assertions']),(458,9698))
        self.assertEqual(len(verification['runtime_gate_report_sha256']),8)
        self.assertEqual(verification['runtime_gate_verification_sha256'],hashlib.sha256(
            (self.output/'evidence/runtime-gate-verification.json').read_bytes()).hexdigest())
        for name, expected in verification['runtime_gate_report_sha256'].items():
            self.assertEqual(hashlib.sha256((self.output/'evidence'/name).read_bytes()).hexdigest(),expected)
        evidence = verification['http7_build_evidence']
        mapping = {'build_receipt_sha256':'build-receipt.json','component_receipt_sha256':'native-http-route-components.json',
            'test_log_sha256':'go-affected-tests.log','source_before_sha256':'source-before.json',
            'source_after_sha256':'source-after.json','dependency_cache_receipt_sha256':'dependency-cache-receipt.json'}
        for name,filename in mapping.items():
            self.assertEqual(evidence[name],hashlib.sha256((self.output/'evidence/http7-build'/filename).read_bytes()).hexdigest())
        self.assertFalse((self.output/'evidence/http7-build/private').exists())
        steps = [call['step'] for call in self.calls]
        suites = ['python_suite_'+suite['id'] for suite in self.http_manifest['suites']]
        self.assertEqual([name for name in steps if name in suites],suites)
        self.assertEqual(steps.count('python_http7_verify'),2)
        self.assertNotIn('go_build',steps)
        self.assertTrue(all(not row['published_descriptor_exists'] for row in self.calls))
        helper = next(row for row in self.calls if row['step']=='python_http7_build')
        self.assertIn('--allow-public-downloads',helper['args'])
        self.assertNotIn('--module-cache',helper['args'])
        schema = next(row for row in self.calls if row['step']=='python_schema')
        build = next(row for row in self.calls if row['step']=='http7_mock_go-build.log')
        for name in ENVIRONMENT_KEYS:
            self.assertEqual(schema['env'][name],build['env'][name],name)
        self.assertEqual(schema['env']['GOPROXY'],'off')
        for call in self.calls:
            if call['step'] in suites:
                for name in PROXY_ENVIRONMENT_KEYS:
                    self.assertEqual(call['env'][name],SYNTHETIC_PROXIES[name.upper()],
                                     'synthetic proxy restoration: '+call['step']+' '+name)

    def test_version_string_alone_retains_legacy_profile(self):
        result = self.invoke('','-Version','v8-native-http.7')
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        descriptor = json.loads((self.output/'capabilities.json').read_text(encoding='utf-8'))
        verification = json.loads((self.output/'verification.json').read_text(encoding='utf-8'))
        self.assertNotIn('native-http-route',descriptor['capabilities'])
        self.assertEqual((verification['runtime_gate_cases'],verification['runtime_gate_assertions']),(424,9162))
        self.assertNotIn('python_http7_build',[row['step'] for row in self.calls])
        self.assertEqual(len(verification['runtime_gate_report_sha256']),7)

    def test_helper_schema_and_http_wire_failure_never_publish(self):
        for failure in ('python_http7_build','python_schema',HTTP_SUITE):
            with self.subTest(failure=failure):
                self.assert_blocked(self.http(failure))

    def test_final_source_and_evidence_tamper_never_publish(self):
        for failure in ('http7_source_tamper','http7_receipt_tamper','http7_component_tamper','http7_dependency_tamper'):
            with self.subTest(failure=failure):
                self.assert_blocked(self.http(failure))
                self.assertEqual([row['step'] for row in self.calls].count('python_http7_verify'),2)

    def test_late_mandatory_suite_reports_never_publish(self):
        for suite in self.http_manifest['suites']:
            with self.subTest(suite=suite['id']):
                self.assert_blocked(self.http('http7_suite_tamper_'+suite['id']))
                self.assertEqual([row['step'] for row in self.calls].count('python_http7_verify'),2)

    def test_late_gate_summary_never_publish(self):
        self.assert_blocked(self.http('http7_gate_summary_tamper'))
        self.assertEqual([row['step'] for row in self.calls].count('python_http7_verify'),2)


if __name__ == '__main__':
    unittest.main()
