"""Explicit routes keep CPA's own connector and a separately named request bound."""
from contextlib import contextmanager
import copy
import hashlib
import json
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

import yaml
import client_compatibility_transport as transport
from test_client_compatibility_transport import KEY, MODEL, boundary, candidate, success


class ExplicitProxyVerificationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.client, self.runtime = self.root / 'client.exe', self.root / 'runtime.exe'
        self.client.write_bytes(b'synthetic-proxy-client')
        self.runtime.write_bytes(b'synthetic-proxy-runtime')
        self.runtime_sha = hashlib.sha256(self.runtime.read_bytes()).hexdigest()
        clients = patch.dict(transport.SUPPORTED_CLIENTS, {
            hashlib.sha256(self.client.read_bytes()).hexdigest(): '2.1.316'}, clear=True)
        clients.start()
        self.addCleanup(clients.stop)

    def call(self, document):
        return transport.verify_claude_pair(endpoint='https://fixture.invalid', key=KEY, model=MODEL,
            candidate_document=document, runtime_binary=self.runtime, runtime_sha256=self.runtime_sha,
            client_binary=self.client, enabled=True)

    def document(self, proxy):
        document = candidate()
        document['claude-api-key'][0]['base-url'] = 'https://fixture.invalid'
        document['claude-api-key'][0]['proxy-url'] = proxy
        return document

    def test_selected_direct_and_none_override_global_without_inspecting_ignored_proxy(self):
        for value in ('direct', ' NONE ', ' DiReCt '):
            document = self.document(value)
            document['proxy-url'] = 'http://unselected.invalid:1234'
            with self.subTest(value=value):
                route = transport._validate_candidate(document, 'https://fixture.invalid', KEY, MODEL)
                self.assertEqual(route.mode, 'direct')

    def test_empty_entry_inherits_selected_proxy_and_malformed_percent_is_rejected(self):
        for value in (None, '', '  '):
            document = self.document(value)
            document['proxy-url'] = 'http://user:pass@proxy.invalid:8080'
            with self.subTest(value=value):
                route = transport._validate_candidate(document, 'https://fixture.invalid', KEY, MODEL)
                self.assertEqual((route.mode, route.host, route.port), ('http', 'proxy.invalid', 8080))
        document = self.document('http://user:%zz@proxy.invalid:8080')
        with self.assertRaises(transport._Rejected):
            transport._validate_candidate(document, 'https://fixture.invalid', KEY, MODEL)

    def test_unknown_native_runtime_and_denied_proxy_stop_before_dispatch(self):
        document = self.document('http://proxy.invalid:8080')
        with patch.object(transport, '_run_cli', side_effect=AssertionError('must not run')), \
                patch.object(transport, '_StrictConnectProxy') as proxy, \
                patch.object(transport, '_local_gate_type') as gate:
            result = self.call(document)
        self.assertEqual(result['reason'], 'unverified_native_proxy_runtime')
        self.assertEqual(result['attempts'], {'direct': 0, 'cpa': 0})
        proxy.assert_not_called()
        gate.assert_not_called()
        for host in ('jianzhile.vip', 'sub.motomoto.lol', 'api.facai.cloudns.org'):
            document = self.document('http://' + host + ':8080')
            with self.subTest(host=host), patch.object(transport, '_sha256_file', side_effect=AssertionError('no reads')):
                result = self.call(document)
                self.assertEqual(result['reason'], 'denied_host')
                self.assertEqual(result['attempts'], {'direct': 0, 'cpa': 0})

    def test_reviewed_http6_and_b1_runtimes_pass_proxy_preflight_without_general_admission(self):
        client_sha = hashlib.sha256(self.client.read_bytes()).hexdigest()
        for digest in (
                '45d18de7be3f22bca36e5dbf4456e4b519d545417c2bdc55d12bc24183be91d7',
                '5fd27cd1d886b59d77b5c26554e20d413d2125f7e21e1567b5e3f0f6c6dabd7c'):
            with self.subTest(runtime=digest):
                self.runtime_sha = digest
                with patch.object(transport, '_sha256_file', side_effect=lambda path:
                                  client_sha if Path(path) == self.client else digest), \
                        patch.object(transport, '_StrictConnectProxy') as proxy, \
                        patch.object(transport, '_local_gate_type') as gate, \
                        patch.object(transport, '_run_cli', return_value={
                            **success(), 'semantic_success': False}) as run:
                    proxy.return_value.__enter__.return_value.snapshot.return_value = boundary()
                    result = self.call(self.document('http://proxy.invalid:8080'))
                self.assertEqual(result['reason'], 'direct_not_qualified')
                self.assertEqual(result['attempts'], {'direct': 1, 'cpa': 0})
                run.assert_called_once()
                gate.assert_called_once_with()
                budget = transport._native_proxy_budget(dict(forwarded_requests=1, rejected_requests=0,
                    active_handlers=0, request_bytes=100, response_bytes=200,
                    byte_budget_exceeded=False, timed_out=False), 'http', digest)
                self.assertTrue(transport._native_proxy_budget_ok(budget, digest))
        self.assertNotIn('0' * 64, transport.NATIVE_PROXY_RUNTIMES)

    def test_b1_proxy_admission_still_requires_measured_fingerprint_profile(self):
        self.runtime_sha = '5fd27cd1d886b59d77b5c26554e20d413d2125f7e21e1567b5e3f0f6c6dabd7c'
        client_sha = hashlib.sha256(self.client.read_bytes()).hexdigest()
        document = self.document('http://proxy.invalid:8080')
        document['claude-api-key'][0]['fingerprint-profile'] = 'none'
        with patch.object(transport, '_sha256_file', side_effect=lambda path:
                          client_sha if Path(path) == self.client else self.runtime_sha), \
                patch.object(transport, '_StrictConnectProxy') as proxy, \
                patch.object(transport, '_run_cli') as run:
            result = self.call(document)
        self.assertEqual(result['reason'], 'unsupported_native_proxy_profile')
        self.assertEqual(result['attempts'], {'direct': 0, 'cpa': 0})
        proxy.assert_not_called()
        run.assert_not_called()

    def test_dotted_denied_proxy_names_stop_before_any_binary_read(self):
        for host in ('jianzhile.vip.', 'A.JIANZHILE.VIP.', 'sub.api.facai.cloudns.org.', 'motomoto.lol.'):
            document = self.document('http://' + host + ':8080')
            with self.subTest(host=host), patch.object(transport, '_sha256_file', side_effect=AssertionError('no reads')):
                result = self.call(document)
                self.assertEqual(result['reason'], 'denied_host')
                self.assertEqual(result['attempts'], {'direct': 0, 'cpa': 0})

    def test_tls_read_that_needs_write_is_retried_on_writability(self):
        client, caller = socket.socketpair()
        raw, peer = socket.socketpair()
        delivered = threading.Event()
        class TLS:
            def __init__(self): self.calls = 0
            def fileno(self): return raw.fileno()
            def pending(self): return 0
            def setblocking(self, flag): raw.setblocking(flag)
            def send(self, data): return raw.send(data)
            def recv(self, size):
                self.calls += 1
                if self.calls == 1:
                    raw.recv(size)
                    raise ssl.SSLWantWriteError(ssl.SSL_ERROR_WANT_WRITE, 'synthetic control record')
                if self.calls == 2:
                    delivered.set()
                    return b'opaque-origin-bytes'
                return raw.recv(size)
            def shutdown(self, how): raw.shutdown(how)
            def close(self): raw.close()
        tls = TLS()
        worker = None
        try:
            with transport._StrictConnectProxy(host='fixture.invalid') as guard, \
                    patch.object(transport.ssl, 'SSLSocket', TLS), patch.object(transport, 'TUNNEL_TIMEOUT', 2):
                guard.register_socket(client)
                guard.register_socket(tls)
                worker = threading.Thread(target=guard.relay, args=(client, tls))
                worker.start()
                peer.sendall(b'control')
                self.assertTrue(delivered.wait(1.5), 'TLS read must retry after WANT_WRITE')
                caller.settimeout(1)
                self.assertEqual(caller.recv(64), b'opaque-origin-bytes')
                guard.stopped.set()
                worker.join(1)
                self.assertFalse(worker.is_alive())
                self.assertFalse(guard.snapshot()['tunnel_timeout'])
        finally:
            for connection in (client, caller, raw, peer):
                connection.close()
            if worker is not None:
                worker.join(1)

    def fake_pair(self, mode='socks5', *, rejected=0, direct_success=True):
        document = self.document(mode + '://proxy-user:proxy-private-password@proxy.invalid:1080')
        original = copy.deepcopy(document)
        owners, gates, configurations = [], [], []
        class Proxy:
            def __init__(self, **kwargs):
                self.url = 'http://127.0.0.1:23456'
                owners.append(kwargs)
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def snapshot(self): return boundary()
        class Gate:
            def __init__(self, **kwargs):
                self.url = 'http://127.0.0.1:23457'
                gates.append(kwargs)
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def snapshot(self):
                return dict(admitted_requests=1, forwarded_requests=1, rejected_requests=rejected,
                    active_handlers=0, request_bytes=100, response_bytes=200,
                    byte_budget_exceeded=False, timed_out=False, unclean=False)
        @contextmanager
        def process(binary, configuration, directory, port, *, receipt, **kwargs):
            configurations.append(yaml.safe_load(configuration.read_text(encoding='utf-8')))
            receipt.update(started=True, stopped=False)
            try: yield
            finally: receipt['stopped'] = True
        direct = success() if direct_success else {**success(), 'semantic_success': False}
        with patch.dict(transport.NATIVE_PROXY_RUNTIMES, {self.runtime_sha: transport.NATIVE_PROXY_CONTRACT}), \
                patch.object(transport, '_StrictConnectProxy', Proxy), \
                patch.object(transport, '_local_gate_type', return_value=Gate), \
                patch.object(transport, '_cpa_process', process), \
                patch.object(transport.time, 'sleep'), \
                patch.object(transport, '_run_cli', side_effect=[direct, success()]):
            result = self.call(document)
        self.assertEqual(document, original)
        return result, owners, gates, configurations, original

    def test_original_cpa_proxy_is_retained_with_distinct_signed_budget_contract(self):
        for mode in ('http', 'https', 'socks5', 'socks5h'):
            with self.subTest(mode=mode):
                result, owners, gates, configurations, original = self.fake_pair(mode)
                self.assertTrue(result['complete'])
                self.assertEqual(result['transport_boundary'], 'reference_guard_native_cpa')
                self.assertEqual(len(owners), 1, 'CPA must keep its original connector')
                self.assertEqual(owners[0]['route'].mode, mode)
                self.assertEqual(len(gates), 1)
                self.assertEqual(configurations[0]['claude-api-key'][0]['proxy-url'],
                                 original['claude-api-key'][0]['proxy-url'])
                self.assertNotIn('cpa_tunnel', result)
                self.assertTrue(result['native_proxy_budget']['original_proxy_connector_retained'])
                self.assertFalse(result['native_proxy_budget']['encrypted_wire_byte_bound_proven'])
                self.assertNotIn('proxy-private-password', json.dumps(result))

    def test_second_local_request_or_direct_failure_cannot_authorize_pair(self):
        result, _, _, _, _ = self.fake_pair(rejected=1)
        self.assertFalse(result['complete'])
        result, owners, gates, configurations, _ = self.fake_pair(direct_success=False)
        self.assertEqual(result['attempts'], {'direct': 1, 'cpa': 0})
        self.assertFalse(result['complete'])
        self.assertEqual((len(owners), gates, configurations), (1, [], []))


if __name__ == '__main__':
    unittest.main()
