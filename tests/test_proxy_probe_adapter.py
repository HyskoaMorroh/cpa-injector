"""Metadata proxy adapters use only synthetic credentials and loopback peers."""
import base64
import gzip
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
from pathlib import Path
import select
import socket
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import proxy_probe_adapter as adapter


def exact(stream, size):
    result = b''
    while len(result) < size:
        block = stream.recv(size - len(result))
        if not block: raise EOFError('synthetic peer ended')
        result += block
    return result


def head(stream):
    result = b''
    while not result.endswith(b'\r\n\r\n'):
        result += exact(stream, 1)
        if len(result) > 20000: raise ValueError('synthetic header limit')
    return result


@contextmanager
def origin(*, context=None, status=200, body=b'fixture-body', response_headers=None):
    records = []
    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *args): pass
        def do_GET(self):
            records.append((self.path, self.headers))
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            for name, value in (response_headers or {}).items(): self.send_header(name, value)
            if status == 302: self.send_header('Location', '/must-not-follow')
            self.end_headers()
            self.wfile.write(body)
    class Server(ThreadingHTTPServer):
        daemon_threads = True
        block_on_close = False
        def handle_error(self, *args): pass
    server = Server(('127.0.0.1', 0), Handler)
    if context is not None: server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
    thread.start()
    try: yield server.server_port, records
    finally:
        server.shutdown(); server.server_close(); thread.join(2)


@contextmanager
def proxy_peer(mode, target_port, *, context=None, reject=False, auth=True):
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0)); listener.listen(); listener.settimeout(.05)
    stopped = threading.Event(); connections = []
    state = {'connections': 0, 'targets': [], 'auth': [], 'errors': []}
    def relay(left, right):
        while not stopped.is_set():
            pending = [item for item in (left, right) if isinstance(item, ssl.SSLSocket) and item.pending()]
            readable, _, _ = select.select([left, right], [], [], .05)
            for source in dict.fromkeys(pending + readable):
                data = source.recv(65536)
                if not data: return
                (right if source is left else left).sendall(data)
    def serve():
        try:
            while not stopped.is_set():
                try: stream, _ = listener.accept()
                except TimeoutError: continue
                state['connections'] += 1; connections.append(stream); stream.settimeout(2)
                if context is not None:
                    stream = context.wrap_socket(stream, server_side=True); connections.append(stream)
                if mode in ('http', 'https'):
                    request = head(stream)
                    state['targets'].append(request.split(b'\r\n')[0])
                    headers = dict(line.split(b':', 1) for line in request.split(b'\r\n')[1:-2])
                    state['auth'].append(headers.get(b'Proxy-Authorization', b'').strip())
                    if reject:
                        stream.sendall(b'HTTP/1.1 407 Rejected\r\nContent-Length: 0\r\n\r\n')
                        stream.close(); continue
                    if not request.startswith(b'CONNECT '): raise ValueError('expected CONNECT')
                    stream.sendall(b'HTTP/1.1 200 Connected\r\n\r\n')
                else:
                    version, count = exact(stream, 2); methods = exact(stream, count)
                    selected = 2 if auth else 0
                    if version != 5 or selected not in methods: raise ValueError('greeting')
                    stream.sendall(bytes([5, selected]))
                    if selected == 2:
                        version, count = exact(stream, 2); user = exact(stream, count)
                        count = exact(stream, 1)[0]; password = exact(stream, count)
                        state['auth'].append((user, password))
                        stream.sendall(b'\x01\x00')
                    version, command, reserved, kind = exact(stream, 4)
                    if kind == 3: target = exact(stream, exact(stream, 1)[0]).decode()
                    elif kind == 1: target = str(ipaddress.ip_address(exact(stream, 4)))
                    else: target = str(ipaddress.ip_address(exact(stream, 16)))
                    target_port_received = int.from_bytes(exact(stream, 2), 'big')
                    state['targets'].append((target, target_port_received, kind))
                    stream.sendall(bytes([5, 5 if reject else 0, 0, 1]) + b'\x00' * 6)
                    if reject: stream.close(); continue
                backend = socket.create_connection(('127.0.0.1', target_port), timeout=2)
                connections.append(backend)
                relay(stream, backend)
                stream.close(); backend.close()
        except (OSError, EOFError): pass
        except Exception as error: state['errors'].append(type(error).__name__)
    thread = threading.Thread(target=serve, daemon=True); thread.start()
    try: yield listener.getsockname()[1], state
    finally:
        stopped.set(); listener.close()
        for stream in connections:
            try: stream.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            stream.close()
        thread.join(3)
        if thread.is_alive(): raise AssertionError('proxy peer did not stop')


class ProxyProbeAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='metadata-proxy-tls-')
        folder = Path(cls.temp.name); now = datetime.now(timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic Metadata CA')])
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
            .not_valid_after(now+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(ski, False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
            .add_extension(x509.KeyUsage(True,False,False,False,False,True,True,False,False), True)
            .sign(key, hashes.SHA256()))
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        leaf = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(name).public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
            .not_valid_after(now+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.DNSName('origin.invalid'),
                x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False), True)
            .sign(key, hashes.SHA256()))
        cls.ca_path = folder/'ca.pem'; cert = folder/'leaf.pem'; private = folder/'leaf.key'
        cls.ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        private.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
        cls.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_context.load_cert_chain(cert, private)
        cls.server_context.set_alpn_protocols(['http/1.1'])
        cls.sni = []
        cls.server_context.set_servername_callback(lambda stream, name, ctx: cls.sni.append(name))
    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()
    def trusted(self): return ssl.create_default_context(cafile=str(self.ca_path))

    def test_https_proxy_tls_in_tls_empty_password_auth_and_no_origin_proxy_credentials(self):
        with origin(context=self.server_context) as (port, records):
            with proxy_peer('https', port, context=self.server_context) as (proxy_port, state):
                with patch.object(adapter, '_tls_context', side_effect=self.trusted), \
                        patch.dict('os.environ', {'NO_PROXY': '*', 'HTTPS_PROXY': 'http://127.0.0.1:1'}):
                    opener = adapter.ProxyOpener('https://user:@localhost:' + str(proxy_port))
                    request = urllib.request.Request('https://origin.invalid:' + str(port) + '/models',
                        headers={'Proxy-Authorization': 'must-not-reach-origin', 'X-Test': 'keep'})
                    with opener.open(request, timeout=2) as response:
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.read(7), b'fixture')
                        self.assertEqual(response.read(100), b'-body')
                self.assertEqual(state['connections'], 1)
                self.assertEqual(state['auth'], [b'Basic ' + base64.b64encode(b'user:')])
                self.assertEqual(state['errors'], [])
            self.assertEqual(records[0][0], '/models')
            self.assertIsNone(records[0][1].get('Proxy-Authorization'))
            self.assertEqual(records[0][1]['X-Test'], 'keep')
        self.assertIn('localhost', self.sni)
        self.assertIn('origin.invalid', self.sni)

    def test_http_connect_proxy_also_uses_verified_origin_tls(self):
        with origin(context=self.server_context) as (port, _):
            with proxy_peer('http', port) as (proxy_port, state):
                with patch.object(adapter, '_tls_context', side_effect=self.trusted):
                    opener = adapter.ProxyOpener('http://user:p%25ss@127.0.0.1:' + str(proxy_port))
                    with opener.open(urllib.request.Request('https://origin.invalid:' + str(port)), timeout=2) as response:
                        self.assertEqual(response.read(99), b'fixture-body')
                self.assertEqual(state['auth'], [b'Basic ' + base64.b64encode(b'user:p%ss')])

    def test_plain_http_targets_use_explicit_http_and_https_proxy_forwarding(self):
        for scheme in ('http', 'https'):
            with self.subTest(scheme=scheme):
                with origin(context=self.server_context if scheme == 'https' else None) as (port, records):
                    with patch.object(adapter, '_tls_context', side_effect=self.trusted):
                        opener = adapter.ProxyOpener(scheme + '://user:@localhost:' + str(port))
                        with opener.open(urllib.request.Request('http://origin.invalid/models'), timeout=2) as response:
                            self.assertEqual(response.read(99), b'fixture-body')
                    self.assertEqual(len(records), 1)
                    self.assertEqual(records[0][0], 'http://origin.invalid/models')
                    self.assertEqual(records[0][1]['Proxy-Authorization'],
                                     'Basic ' + base64.b64encode(b'user:').decode())

    def test_socks5_and_socks5h_remote_dns_and_empty_password(self):
        for scheme in ('socks5', 'socks5h'):
            with self.subTest(scheme=scheme):
                with origin(context=self.server_context) as (port, records):
                    with proxy_peer(scheme, port) as (proxy_port, state):
                        with patch.object(adapter, '_tls_context', side_effect=self.trusted):
                            opener = adapter.ProxyOpener(scheme + '://user:@127.0.0.1:' + str(proxy_port))
                            with opener.open(urllib.request.Request('https://origin.invalid:' + str(port)), timeout=2) as response:
                                self.assertEqual(response.read(99), b'fixture-body')
                        self.assertEqual(state['targets'], [('origin.invalid', port, 3)])
                        self.assertEqual(state['auth'], [(b'user', b'')])
                        self.assertEqual(state['connections'], 1)
                        self.assertEqual(state['errors'], [])
                    self.assertEqual(len(records), 1)

    def test_status_errors_are_urllib_http_errors_and_redirects_never_follow(self):
        for status in (302, 429, 503):
            with self.subTest(status=status):
                with origin(status=status) as (port, records):
                    with proxy_peer('socks5', port, auth=False) as (proxy_port, _):
                        opener = adapter.ProxyOpener('socks5://127.0.0.1:' + str(proxy_port))
                        request = urllib.request.Request('http://origin.invalid:' + str(port) + '/models')
                        if status >= 400:
                            with self.assertRaises(urllib.error.HTTPError) as caught: opener.open(request, timeout=2)
                            with caught.exception as response:
                                self.assertEqual(response.code, status)
                                self.assertEqual(response.read(7), b'fixture')
                        else:
                            with opener.open(request, timeout=2) as response:
                                self.assertEqual(response.status, status)
                                self.assertEqual(response.read(99), b'fixture-body')
                    self.assertEqual(len(records), 1)

    def test_compressed_response_is_not_preloaded_or_decoded(self):
        body = gzip.compress(b'synthetic-metadata-' * 1000)
        with origin(body=body, response_headers={'Content-Encoding': 'gzip'}) as (port, records):
            with proxy_peer('socks5', port, auth=False) as (proxy_port, state):
                opener = adapter.ProxyOpener('socks5://127.0.0.1:' + str(proxy_port))
                with opener.open(urllib.request.Request('http://origin.invalid:' + str(port)), timeout=2) as response:
                    self.assertEqual(response.headers['Content-Encoding'], 'gzip')
                    self.assertEqual(response.read(10), body[:10])
                    self.assertEqual(response.read(len(body)), body[10:])
                self.assertTrue(response.closed)
                self.assertEqual(state['connections'], 1)
            self.assertEqual(len(records), 1)

    def test_https_proxy_http_error_is_not_retried_when_proxy_ca_is_trusted(self):
        with origin() as (port, records):
            with proxy_peer('https', port, context=self.server_context, reject=True) as (proxy_port, state):
                with patch.object(adapter, '_tls_context', side_effect=self.trusted):
                    opener = adapter.ProxyOpener('https://user:@localhost:' + str(proxy_port))
                    with self.assertRaises(urllib.error.URLError) as caught:
                        opener.open(urllib.request.Request('https://127.0.0.1:' + str(port)), timeout=2)
                    self.assertNotIn('localhost', str(caught.exception))
                self.assertEqual(state['connections'], 1)
                self.assertEqual(state['auth'], [b'Basic ' + base64.b64encode(b'user:')])
            self.assertEqual(records, [])

    def test_verified_socks_origin_tls_rejects_wrong_hostname(self):
        with origin(context=self.server_context) as (port, records):
            with proxy_peer('socks5h', port, auth=False) as (proxy_port, state):
                with patch.object(adapter, '_tls_context', side_effect=self.trusted):
                    opener = adapter.ProxyOpener('socks5h://127.0.0.1:' + str(proxy_port))
                    with self.assertRaises(urllib.error.URLError):
                        opener.open(urllib.request.Request('https://wrong.invalid:' + str(port)), timeout=2)
                self.assertEqual(state['connections'], 1)
                self.assertEqual(state['targets'], [('wrong.invalid', port, 3)])
            self.assertEqual(records, [])

    def test_proxy_rejection_and_bad_cert_never_fall_back_or_echo_private_uri(self):
        for scheme in ('http', 'https', 'socks5', 'socks5h'):
            with self.subTest(scheme=scheme):
                with origin() as (port, records):
                    with proxy_peer(scheme, port, context=self.server_context if scheme == 'https' else None,
                                    reject=True) as (proxy_port, state):
                        opener = adapter.ProxyOpener(scheme + '://user:private-password@127.0.0.1:' + str(proxy_port))
                        with self.assertRaises(urllib.error.URLError) as caught:
                            opener.open(urllib.request.Request('https://127.0.0.1:' + str(port)), timeout=1)
                        self.assertNotIn('private-password', str(caught.exception))
                        self.assertIsNone(caught.exception.__cause__)
                        self.assertEqual(state['connections'], 1)
                    self.assertEqual(records, [])

    def test_malformed_preflight_never_opens_socket(self):
        with patch.object(socket.socket, 'connect', side_effect=AssertionError('network forbidden')):
            for uri in ('http://user:%zz@proxy.invalid', 'ftp://proxy.invalid', 'http://proxy.invalid/private'):
                with self.subTest(proxy=True), self.assertRaises((ValueError, urllib.error.URLError)):
                    adapter.ProxyOpener(uri)
            opener = adapter.ProxyOpener('socks5://127.0.0.1:1080')
            for target in ('https://user:private@origin.invalid', 'https://origin.invalid/\nprivate',
                           'file:///private', 'https://origin.invalid:0'):
                with self.subTest(target=True), self.assertRaises(urllib.error.URLError) as caught:
                    opener.open(urllib.request.Request(target), timeout=1)
                self.assertNotIn('private', str(caught.exception))


if __name__ == '__main__': unittest.main()
