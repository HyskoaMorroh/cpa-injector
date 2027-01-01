"""Report gates reject forged summaries, stale sources and reduced matrices."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from contextlib import contextmanager

PROJECT = Path(__file__).resolve().parents[1]
AUDIT = Path('audit/proxy-verification-20261101')
# --- 依赖守卫：缺失即明确跳过，不当作失败也不当作通过 ---
_REQUIRED_AUDIT_FILES = ('audit/proxy-verification-20261101/validate_reports.py',)
_MISSING_AUDIT_FILES = [n for n in _REQUIRED_AUDIT_FILES if not (PROJECT / n).is_file()]
if _MISSING_AUDIT_FILES:
    raise unittest.SkipTest('audit 依赖脚本缺失（该证据目录已清理），本模块无法加载：' + ', '.join(_MISSING_AUDIT_FILES))
spec = importlib.util.spec_from_file_location('proxy_report_validation', PROJECT / AUDIT / 'validate_reports.py')
validation = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = validation
spec.loader.exec_module(validation)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ProxyReportValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Historical reports are inert shape fixtures, never current evidence.
        self.reference = json.loads((PROJECT / AUDIT / 'reference-proxy-matrix-r2.json').read_text(encoding='utf-8'))
        self.native = json.loads((PROJECT / AUDIT / 'actual-original-proxy-budget-v280-source-final.json').read_text(encoding='utf-8'))
        for relative in set(validation.REFERENCE_SOURCES.values()) | set(validation.NATIVE_SOURCES):
            self.put(relative, ('synthetic source ' + relative).encode())
        self.put(str(AUDIT / 'actual_original_proxy_budget_trap_control.py'), b'synthetic native runner')
        self.put('runtime/CPA-native.exe', b'synthetic runtime never executed')
        self.client = self.root / 'fixture-client.exe'
        self.client.write_bytes(b'synthetic client never executed')
        client_digest = digest(self.client.read_bytes())
        for name, value in [('CLIENT', self.client), ('MEASURED_CLIENT_SHA256', client_digest)]:
            setting = patch.object(validation, name, value)
            setting.start()
            self.addCleanup(setting.stop)
        self.runtime_sha = digest((self.root / 'runtime/CPA-native.exe').read_bytes())
        self.reference['source_sha256'] = {key: self.source_hash(relative)
            for key, relative in validation.REFERENCE_SOURCES.items()}
        self.reference['source_sha256']['client'] = client_digest
        self.native['source_sha256'] = {relative: self.source_hash(relative) for relative in validation.NATIVE_SOURCES}
        self.native['runner_sha256'] = self.source_hash(str(AUDIT / 'actual_original_proxy_budget_trap_control.py'))
        self.native['runtime_sha256'] = self.runtime_sha
        self.native['client_sha256'] = client_digest
        self.write_reports()

    def put(self, relative, data):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def source_hash(self, relative):
        return digest((self.root / relative).read_bytes())

    def write_reports(self):
        self.put(str(AUDIT / validation.REFERENCE_REPORT), json.dumps(self.reference).encode())
        self.put(str(AUDIT / validation.NATIVE_REPORT), json.dumps(self.native).encode())

    def test_complete_reports_return_bound_hashes_and_scope_counts(self):
        result = validation.validate_directory(self.root)
        self.assertEqual((result['reference']['cases'], result['native']['cases']), (11, 10))
        self.assertEqual(result['reference']['successes'], 8)
        self.assertEqual(result['native']['successes'], 7)
        for label, name in [('reference', validation.REFERENCE_REPORT), ('native', validation.NATIVE_REPORT)]:
            self.assertEqual(result[label]['report_sha256'], self.source_hash(str(AUDIT / name)))
        self.assertEqual(result['runtime_sha256'], self.runtime_sha)

    def test_filter_duplicate_or_relabel_case_inventory_fails_despite_pass(self):
        for which, collection in [('reference', 'results'), ('native', 'cases')]:
            original = copy.deepcopy(getattr(self, which))
            for mutation in ('filter', 'duplicate', 'relabel'):
                report = copy.deepcopy(original)
                if mutation == 'filter':
                    report[collection].pop()
                elif mutation == 'duplicate':
                    report[collection][-1] = copy.deepcopy(report[collection][0])
                elif which == 'reference':
                    report[collection][0]['mode'] = 'private-mode'
                else:
                    report[collection][0]['name'] = 'https-success'
                with self.subTest(which=which, mutation=mutation), self.assertRaises(ValueError):
                    self.validate(which, report)

    def validate(self, which, report):
        if which == 'reference':
            return validation.validate_reference(report, self.root)
        return validation.validate_native(report, self.root, self.runtime_sha)

    def test_counters_types_cleanup_and_semantics_recomputed(self):
        changes = [('reference', ['results', 0, 'origin_http_requests'], 2),
                   ('reference', ['results', 0, 'proxy', 'proxy_handshakes'], True),
                   ('reference', ['results', 0, 'client', 'max_output_tokens_environment'], 300),
                   ('reference', ['results', 0, 'client', 'semantic_success'], False),
                   ('reference', ['results', 0, 'guard', 'active_handlers'], 1),
                   ('reference', ['results', 0, 'proxy', 'auth_exact'], False),
                   ('native', ['cases', 0, 'local_gate', 'forwarded_requests'], 2),
                   ('native', ['cases', 0, 'origin', 'requests'], True),
                   ('native', ['cases', 0, 'cli', 'process_stopped'], False),
                   ('native', ['cases', 0, 'cpa_stopped'], False),
                   ('native', ['cases', -1, 'origin_trap_control', 'performed'], False),
                   ('native', ['cases', -1, 'origin', 'tls_handshakes'], 1)]
        for which, path, value in changes:
            report = copy.deepcopy(getattr(self, which))
            selected = report
            for key in path[:-1]:
                selected = selected[key]
            selected[path[-1]] = value
            with self.subTest(which=which, path=path), self.assertRaises(ValueError):
                self.validate(which, report)

    def test_false_assertions_or_mutated_safety_scope_are_rejected(self):
        for which in ('reference', 'native'):
            original = getattr(self, which)
            collection = 'results' if which == 'reference' else 'cases'
            for field in ('system_trust_modified', 'tls_verification_disabled', 'real_credentials_loaded'):
                report = copy.deepcopy(original)
                report[field] = True
                with self.subTest(which=which, field=field), self.assertRaises(ValueError):
                    self.validate(which, report)
            report = copy.deepcopy(original)
            report[collection][0]['checks'].pop(next(iter(report[collection][0]['checks'])))
            with self.assertRaises(ValueError):
                self.validate(which, report)
        native = copy.deepcopy(self.native)
        native['positive_scope'] = 'HTTPS origin proved'
        with self.assertRaises(ValueError):
            validation.validate_native(native, self.root, self.runtime_sha)

    def test_source_runner_client_runtime_drift_is_rejected(self):
        for relative in ('client_compatibility_transport.py', str(AUDIT / 'reference_runner.py'),
                         str(AUDIT / 'actual_original_proxy_budget_trap_control.py'), 'runtime/CPA-native.exe'):
            old = (self.root / relative).read_bytes()
            self.put(relative, b'changed source')
            with self.subTest(relative=relative), self.assertRaises(ValueError):
                validation.validate_directory(self.root)
            self.put(relative, old)
        self.client.write_bytes(b'changed client')
        with self.assertRaises(ValueError):
            validation.validate_directory(self.root)

    def test_reference_only_source_changed_during_native_validation_is_rejected(self):
        original = validation._sources
        def change(report, root, reference):
            if not reference:
                self.put('proxy_transport.py', b'changed during validation')
            return original(report, root, reference)
        with patch.object(validation, '_sources', side_effect=change):
            with self.assertRaises(ValueError):
                validation.validate_directory(self.root)

    def test_reports_are_bounded_unique_json_and_not_symlinked_outside_root(self):
        path = self.root / AUDIT / validation.REFERENCE_REPORT
        for raw in (b'{"pass":true,"pass":false}', b'{}' + b' ' * (2 * 1024 * 1024)):
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                validation.validate_directory(self.root)
        path.unlink()
        outside = self.root.parent / (self.root.name + '-outside.json')
        outside.write_text('{}')
        self.addCleanup(outside.unlink, missing_ok=True)
        try:
            path.symlink_to(outside)
        except OSError:
            return
        with self.assertRaises(ValueError):
            validation.validate_directory(self.root)


def load_producer(name):
    path = PROJECT / AUDIT / (name + '.py')
    spec = importlib.util.spec_from_file_location('proxy_producer_unit_' + name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ProxyProducerCompatibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = load_producer('actual_original_proxy_budget_trap_control')
        cls.reference = load_producer('reference_runner')

    def test_versioned_default_paths_match_validator_and_preserve_measured_cli(self):
        self.assertEqual(self.native.DEFAULT_REPORT.name, validation.NATIVE_REPORT)
        self.assertEqual(self.reference.DEFAULT_REPORT.name, validation.REFERENCE_REPORT)
        self.assertEqual(validation.REPORT_REVISION, 'v' + self.native.VERSION.replace('.', ''))
        self.assertNotIn('v280', validation.NATIVE_REPORT)
        self.assertNotEqual(validation.REFERENCE_REPORT, 'reference-proxy-matrix-r2.json')
        self.assertEqual(self.native.PINNED_CLI, validation.MEASURED_CLIENT_SHA256)
        self.assertEqual(self.reference.PINNED_CLI, validation.MEASURED_CLIENT_SHA256)

    def test_verified_root_contract_accepts_current_binary_without_historical_sha_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime = root / 'runtime/CPA-native.exe'
            runtime.parent.mkdir()
            runtime.write_bytes(b'synthetic current runtime; never executed')
            actual = digest(runtime.read_bytes())
            contract = SimpleNamespace(capabilities={'native-messages', 'native-http-route'},
                artifacts=[SimpleNamespace(path=runtime, sha256=actual)])
            with patch.object(self.native.runtime_contracts, 'load_verified_contract', return_value=contract) as admit:
                self.assertEqual(self.native.verified_root_runtime(root), (runtime.resolve(), actual))
                admit.assert_called_once_with(root / 'runtime/capabilities.json')

    def test_wrong_artifact_path_hash_or_protocol_cannot_authorize_root_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime = root / 'runtime/CPA-native.exe'
            runtime.parent.mkdir()
            runtime.write_bytes(b'fixed synthetic binary')
            other = root / 'different.exe'
            other.write_bytes(runtime.read_bytes())
            actual = digest(runtime.read_bytes())
            contracts = (
                SimpleNamespace(capabilities={'native-messages'}, artifacts=[SimpleNamespace(path=other, sha256=actual)]),
                SimpleNamespace(capabilities={'native-messages'}, artifacts=[SimpleNamespace(path=runtime, sha256='0' * 64)]),
                SimpleNamespace(capabilities=set(), artifacts=[SimpleNamespace(path=runtime, sha256=actual)]),
            )
            for contract in contracts:
                with self.subTest(contract=bool(contract.capabilities)), \
                     patch.object(self.native.runtime_contracts, 'load_verified_contract', return_value=contract):
                    with self.assertRaises(ValueError):
                        self.native.verified_root_runtime(root)

    def test_measured_runtime_hash_reaches_transport_without_starting_process_or_peers(self):
        @contextmanager
        def peer():
            yield SimpleNamespace(port=12345)
        runtime_sha = 'b' * 64
        with tempfile.TemporaryDirectory() as temporary, \
             patch.object(self.native, 'Origin', side_effect=peer), \
             patch.object(self.native, 'HTTPProxy', side_effect=lambda **_kwargs: peer()), \
             patch.object(self.native, 'free_port', return_value=12346), \
             patch.object(self.native.transport, '_private_configuration', side_effect=lambda candidate, **_kwargs: candidate), \
             patch.object(self.native.transport, '_cpa_process', side_effect=RuntimeError('stop before any process')) as process:
            with self.assertRaisesRegex(RuntimeError, 'stop before any process'):
                self.native.run_case(('http', 'anonymous', 'success'), Path(temporary), Path('verified.exe'),
                    Path('measured-cli.exe'), None, None, runtime_sha=runtime_sha)
            self.assertEqual(process.call_args.kwargs['expected_sha'], runtime_sha)

    def test_existing_report_paths_are_rejected_before_runtime_or_client_activity(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'preserved.json'
            report.write_bytes(b'preserve this existing report\n')
            with patch.object(self.native, 'verified_root_runtime') as admit:
                with self.assertRaises(RuntimeError):
                    self.native.main(['--report', str(report)])
                admit.assert_not_called()
            for option in ('--report', '--output'):
                with patch.object(self.reference, 'run_case') as run:
                    with self.assertRaises(ValueError):
                        self.reference.main([option, str(report)])
                    run.assert_not_called()
            self.assertEqual(report.read_bytes(), b'preserve this existing report\n')


if __name__ == '__main__':
    unittest.main()
