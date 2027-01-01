"""Finite proxy connector proof using local synthetic peers only."""
import base64
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
import traceback
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import proxy_transport as proxy


def exact(connection, count):
    result = b''
    while len(result) < count:
        block = connection.recv(count - len(result))
        if not block:
            raise EOFError('local peer closed')
        result += block
    return result


def headers(connection):
    result = b''
    while not result.endswith(b'\r\n\r\n'):
        result += exact(connection, 1)
        if len(result) > 20000:
            raise AssertionError('oversized local request')
    return result


@contextmanager
def peer(handler, context=None):
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    listener.settimeout(3)
    state = {'connections': 0, 'errors': []}
    stopped = threading.Event()

    def serve():
        try:
            connection, _ = listener.accept()
            state['connections'] += 1
            connection.settimeout(3)
            with connection:
                if context is not None:
                    with context.wrap_socket(connection, server_side=True) as wrapped:
                        handler(wrapped, state, stopped)
                else:
                    handler(connection, state, stopped)
        except (OSError, EOFError) as exc:
            if not stopped.is_set():
                state['errors'].append(type(exc).__name__)
        except Exception as exc:
            state['errors'].append(type(exc).__name__)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1], state
    finally:
        stopped.set()
        listener.close()
        thread.join(4)
        if thread.is_alive():
            raise AssertionError('local proxy peer did not stop')


class ProxyParsingTests(unittest.TestCase):
    def test_effective_precedence_blank_inheritance_and_explicit_bypass(self):
        self.assertEqual(proxy.effective_proxy_url(None, '', '  ', ' http://proxy.invalid ', 'direct'),
                         'http://proxy.invalid')
        self.assertEqual(proxy.effective_proxy_url(' NoNe ', 'http://proxy.invalid'), 'NoNe')
        self.assertEqual(proxy.effective_proxy_url(None, ''), '')
        for value in (False, 0, {}, []):
            with self.subTest(value=type(value).__name__), self.assertRaises(proxy.ProxyError):
                proxy.effective_proxy_url(None, value)

    def test_modes_ports_once_decoded_credentials_and_immutable_secret_repr(self):
        for mode, port in [('http', 80), ('https', 443), ('socks5', 1080), ('socks5h', 1080)]:
            with self.subTest(mode=mode):
                route = proxy.parse_proxy_url(mode + '://user%2540:private%253A@proxy.invalid')
                self.assertEqual((route.mode, route.host, route.port), (mode, 'proxy.invalid', port))
                self.assertEqual((route.username, route.password), ('user%40', 'private%3A'))
                for secret in ('private', 'user', 'proxy.invalid'):
                    self.assertNotIn(secret, repr(route))
                    self.assertNotIn(secret, str(route))
                with self.assertRaises(FrozenInstanceError):
                    route.host = 'changed.invalid'
        for value in ('direct', ' DiReCt ', 'none', ' NoNe ', '', None):
            self.assertEqual(proxy.parse_proxy_url(value).mode, 'direct')

    def test_rejects_ambiguous_proxy_uri_without_secret_diagnostics(self):
        bad = ['ftp://proxy.invalid', 'http:proxy.invalid', 'http://',
               'http://proxy.invalid:0', 'http://proxy.invalid:65536', 'http://proxy.invalid:',
               'http://proxy.invalid/path', 'http://proxy.invalid?private', 'http://proxy.invalid#private',
               'http://proxy.invalid?', 'http://proxy.invalid#', 'http://a@b@proxy.invalid',
               'http://proxy.invalid\\private', 'http://user%:private@proxy.invalid',
               'http://user%0a:private@proxy.invalid', 'http://user:private%00@proxy.invalid',
               'http://user:private\n@proxy.invalid', 'http://[::1', 'http://proxy%2einvalid',
               'http://127.1', 'http://2130706433', 'http://0x7f.1', 'http://0x7f.0.0.1',
               'http://[::1]private', 'http://[::1]:80:90',
               'http://user%3Aadmin:private@proxy.invalid',
               'http://user:private@proxy.invalid:bad']
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(proxy.ProxyError) as error:
                    proxy.parse_proxy_url(value)
                self.assertNotIn('private', str(error.exception))
                self.assertNotIn('proxy.invalid', str(error.exception))
                self.assertIsNone(error.exception.__cause__)

    def test_ipv6_proxy_and_unicode_credentials(self):
        route = proxy.parse_proxy_url('http://%E7%94%A8%E6%88%B7:@[::1]:3128')
        self.assertEqual((route.host, route.port, route.username, route.password), ('::1', 3128, '用户', ''))

    def test_invalid_direct_construction_cannot_expose_private_mode(self):
        with self.assertRaises(proxy.ProxyError) as error:
            proxy.ProxyRoute('http://user:private@proxy.invalid')
        self.assertNotIn('private', str(error.exception))

    def test_socks_credential_limits_are_utf8_bytes_and_empty_password_is_supported(self):
        self.assertEqual(proxy.parse_proxy_url('socks5://' + 'u' * 255 + ':@proxy.invalid').password, '')
        for credentials in ('u' * 256 + ':pw', '用户' * 50 + ':pw', 'user:' + 'p' * 256, ':pw'):
            with self.subTest(length=len(credentials)):
                with self.assertRaises(proxy.ProxyError):
                    proxy.parse_proxy_url('socks5://' + credentials + '@proxy.invalid')


class ProxyConnectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        cls.private = tempfile.TemporaryDirectory(prefix='proxy-unit-tls-')
        cls.addClassCleanup(cls.private.cleanup)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
        now = datetime.now(timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),
                x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
        root = Path(cls.private.name)
        cls.cert = root / 'cert.pem'
        cls.cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key_path = root / 'key.pem'
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cls.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_context.load_cert_chain(cls.cert, key_path)
        cls.server_context.set_alpn_protocols(['http/1.1'])

    def connect(self, route, host='origin.invalid', port=443, **kwargs):
        tracked = []
        try:
            result = route.connect(host, port, register_socket=tracked.append,
                                   cancelled=lambda: False, **kwargs)
        except Exception:
            for item in tracked:
                item.close()
            raise
        self.addCleanup(lambda: [item.close() for item in tracked])
        return result, tracked

    def test_http_connect_basic_empty_password_and_opaque_bytes(self):
        def handle(connection, state, stopped):
            state['request'] = headers(connection)
            connection.sendall(b'HTTP/1.1 200 Connection established\r\n\r\nopaque-origin')
            state['payload'] = exact(connection, 4)
        with peer(handle) as (port, state):
            stream, tracked = self.connect(proxy.parse_proxy_url(f'http://user:@127.0.0.1:{port}'))
            self.assertEqual(exact(stream, 13), b'opaque-origin')
            stream.sendall(b'ping')
        self.assertEqual(state['connections'], 1)
        self.assertEqual(state['payload'], b'ping')
        self.assertIn(b'CONNECT origin.invalid:443 HTTP/1.1\r\n', state['request'])
        self.assertIn(b'Proxy-Authorization: Basic ' + base64.b64encode(b'user:') + b'\r\n', state['request'])
        self.assertEqual(len(tracked), 1)

    def test_https_proxy_auth_trust_sni_alpn_and_registration_before_handshake(self):
        def handle(connection, state, stopped):
            state['alpn'] = connection.selected_alpn_protocol()
            state['request'] = headers(connection)
            connection.sendall(b'HTTP/1.1 200 OK\r\n\r\nopaque')
        context = ssl.create_default_context(cafile=str(self.cert))
        events = []
        real_wrap = context.wrap_socket
        def wrap(*args, **kwargs):
            events.append(('wrap', kwargs.get('do_handshake_on_connect'), kwargs.get('server_hostname')))
            stream = real_wrap(*args, **kwargs)
            real_handshake = stream.do_handshake
            def handshake(*a, **kw):
                self.assertEqual(events[-1], ('registered', 'SSLSocket'))
                return real_handshake(*a, **kw)
            stream.do_handshake = handshake
            return stream
        def register(stream):
            events.append(('registered', type(stream).__name__))
            self.addCleanup(stream.close)
        with peer(handle, self.server_context) as (port, state), patch.object(context, 'wrap_socket', side_effect=wrap):
            stream = proxy.parse_proxy_url(f'https://user:private@127.0.0.1:{port}').connect(
                'origin.invalid', 443, register_socket=register, cancelled=lambda: False,
                ssl_context=context)
            self.assertEqual(exact(stream, 6), b'opaque')
        self.assertEqual(state['alpn'], 'http/1.1')
        self.assertIn(('wrap', False, '127.0.0.1'), events)
        self.assertIn(b'Basic ' + base64.b64encode(b'user:private'), state['request'])
        self.assertEqual(state['connections'], 1)

    def test_https_untrusted_certificate_rejected_without_direct_fallback(self):
        def handle(connection, state, stopped):
            headers(connection)
        with peer(handle, self.server_context) as (port, state):
            with self.assertRaises(proxy.ProxyError) as error:
                self.connect(proxy.parse_proxy_url(f'https://user:private@127.0.0.1:{port}'))
        self.assertNotIn('private', str(error.exception))
        self.assertEqual(state['connections'], 1)

    def test_https_proxy_uses_proxy_dns_name_for_sni_and_never_resolves_origin(self):
        names, lookups = [], []
        self.server_context.set_servername_callback(lambda stream, name, context: names.append(name))
        self.addCleanup(self.server_context.set_servername_callback, None)
        def handle(connection, state, stopped):
            headers(connection)
            connection.sendall(b'HTTP/1.1 200 OK\r\n\r\nopaque')
        def lookup(host, port, **kwargs):
            lookups.append(host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('127.0.0.1', port))]
        context = ssl.create_default_context(cafile=str(self.cert))
        with peer(handle, self.server_context) as (port, state), patch.object(socket, 'getaddrinfo', side_effect=lookup):
            stream, _ = self.connect(proxy.parse_proxy_url(f'https://localhost:{port}'), ssl_context=context)
            self.assertEqual(exact(stream, 6), b'opaque')
        self.assertEqual(names, ['localhost'])
        self.assertEqual(lookups, ['localhost'])

    def test_socks_remote_dns_both_schemes_and_optional_authentication(self):
        for scheme in ('socks5', 'socks5h'):
            for auth in (False, True):
                with self.subTest(scheme=scheme, auth=auth):
                    def handle(connection, state, stopped):
                        self.assertEqual(exact(connection, 1), b'\x05')
                        state['methods'] = exact(connection, exact(connection, 1)[0])
                        connection.sendall(b'\x05\x02' if auth else b'\x05\x00')
                        if auth:
                            self.assertEqual(exact(connection, 1), b'\x01')
                            state['user'] = exact(connection, exact(connection, 1)[0])
                            state['password'] = exact(connection, exact(connection, 1)[0])
                            connection.sendall(b'\x01\x00')
                        self.assertEqual(exact(connection, 4), b'\x05\x01\x00\x03')
                        state['destination'] = exact(connection, exact(connection, 1)[0])
                        state['port'] = int.from_bytes(exact(connection, 2), 'big')
                        connection.sendall(b'\x05\x00\x00\x03\x03abc\x00\x00opaque')
                    with peer(handle) as (port, state):
                        route = proxy.parse_proxy_url(f'{scheme}://' + ('user:@' if auth else '') + f'127.0.0.1:{port}')
                        stream, _ = self.connect(route)
                        self.assertEqual(exact(stream, 6), b'opaque')
                    self.assertEqual(state['destination'], b'origin.invalid')
                    self.assertEqual(state['port'], 443)
                    self.assertEqual(state['methods'], b'\x00\x02' if auth else b'\x00')
                    if auth:
                        self.assertEqual((state['user'], state['password']), (b'user', b''))
                    self.assertFalse(state['errors'])

    def test_http_rejection_and_header_budget_do_not_retry_or_leak(self):
        for response in (b'HTTP/1.1 407 private credential required\r\n\r\n',
                         b'HTTP/1.1 302 private redirect\r\nLocation: http://private\r\n\r\n',
                         b'HTTP/1.1 200 OK\r\nX-Private: ' + b'x' * 16384 + b'\r\n\r\n'):
            with self.subTest(response=response[:12]):
                def handle(connection, state, stopped):
                    headers(connection)
                    connection.sendall(response)
                with peer(handle) as (port, state):
                    with self.assertRaises(proxy.ProxyError) as error:
                        self.connect(proxy.parse_proxy_url(f'http://user:private@127.0.0.1:{port}'))
                self.assertNotIn('private', str(error.exception))
                self.assertEqual(state['connections'], 1)

    def test_total_deadline_and_cancellation_during_proxy_response(self):
        for cancel in (False, True):
            with self.subTest(cancel=cancel):
                cancellation = threading.Event()
                def handle(connection, state, stopped):
                    headers(connection)
                    if cancel:
                        cancellation.set()
                    stopped.wait(1)
                tracked = []
                start = time.monotonic()
                with peer(handle) as (port, state):
                    with self.assertRaises(proxy.ProxyError) as error:
                        proxy.parse_proxy_url(f'http://127.0.0.1:{port}').connect(
                            'origin.invalid', 443, register_socket=tracked.append,
                            cancelled=cancellation.is_set, timeout=.15 if not cancel else 1)
                    elapsed = time.monotonic() - start
                    self.assertLess(elapsed, .7)
                    self.assertTrue(all(stream.fileno() == -1 for stream in tracked))
                    self.assertEqual(str(error.exception), 'proxy_cancelled' if cancel else 'proxy_timeout')

    def test_socks_fragmented_handshake_and_rejected_methods_replies(self):
        for failure in (None, 'method', 'reserved', 'address', 'auth'):
            with self.subTest(failure=failure):
                def send(connection, data):
                    for byte in data:
                        connection.sendall(bytes([byte]))
                def handle(connection, state, stopped):
                    self.assertEqual(exact(connection, 1), b'\x05')
                    exact(connection, exact(connection, 1)[0])
                    if failure == 'method':
                        send(connection, b'\x05\x03')
                        return
                    send(connection, b'\x05\x02')
                    self.assertEqual(exact(connection, 1), b'\x01')
                    exact(connection, exact(connection, 1)[0])
                    exact(connection, exact(connection, 1)[0])
                    send(connection, b'\x01\x01' if failure == 'auth' else b'\x01\x00')
                    if failure == 'auth':
                        return
                    self.assertEqual(exact(connection, 4), b'\x05\x01\x00\x03')
                    exact(connection, exact(connection, 1)[0])
                    exact(connection, 2)
                    if failure == 'reserved':
                        send(connection, b'\x05\x00\x01\x01')
                    elif failure == 'address':
                        send(connection, b'\x05\x00\x00\x09')
                    else:
                        send(connection, b'\x05\x00\x00\x04' + bytes(16) + b'\x00\x00opaque')
                with peer(handle) as (port, state):
                    route = proxy.parse_proxy_url(f'socks5://user:private@127.0.0.1:{port}')
                    if failure:
                        with self.assertRaises(proxy.ProxyError) as error:
                            self.connect(route)
                        self.assertNotIn('private', str(error.exception))
                    else:
                        stream, _ = self.connect(route)
                        self.assertEqual(exact(stream, 6), b'opaque')
                self.assertEqual(state['connections'], 1)
                self.assertFalse(state['errors'])

    def test_cancellation_during_tls_handshake_closes_both_registered_sockets(self):
        cancellation = threading.Event()
        def handle(connection, state, stopped):
            exact(connection, 1)
            cancellation.set()
            stopped.wait(1)
        tracked = []
        with peer(handle) as (port, state):
            with self.assertRaises(proxy.ProxyError) as error:
                proxy.parse_proxy_url(f'https://127.0.0.1:{port}').connect(
                    'origin.invalid', 443, register_socket=tracked.append,
                    cancelled=cancellation.is_set, timeout=1)
        self.assertEqual(str(error.exception), 'proxy_cancelled')
        self.assertEqual(len(tracked), 2)
        self.assertTrue(all(stream.fileno() == -1 for stream in tracked))

    def test_dns_is_within_deadline_and_never_starts_late_connection(self):
        release = threading.Event()
        def lookup(*args, **kwargs):
            release.wait(1)
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('127.0.0.1', 9))]
        try:
            with patch.object(socket, 'getaddrinfo', side_effect=lookup), patch.object(socket, 'socket') as opened:
                start = time.monotonic()
                with self.assertRaises(proxy.ProxyError) as error:
                    proxy.parse_proxy_url('http://proxy.invalid').connect(
                        'origin.invalid', 443, register_socket=lambda stream: None,
                        cancelled=lambda: False, timeout=.07)
                self.assertLess(time.monotonic() - start, .3)
                self.assertEqual(str(error.exception), 'proxy_timeout')
                release.set()
                time.sleep(.03)
                opened.assert_not_called()
        finally:
            release.set()

    def test_registration_failure_closes_socket_before_connect_and_hides_exception(self):
        def register(stream):
            raise RuntimeError('private proxy credential')
        with patch.object(socket, 'socket') as opened:
            with self.assertRaises(proxy.ProxyError) as error:
                proxy.parse_proxy_url('http://127.0.0.1:9').connect(
                    'origin.invalid', 443, register_socket=register, cancelled=lambda: False)
            opened.return_value.close.assert_called_once()
            opened.return_value.connect_ex.assert_not_called()
            self.assertNotIn('private', str(error.exception))

    def test_cancellation_alongside_private_callback_error_has_no_exception_chain(self):
        cancellation = threading.Event()
        def register(stream):
            cancellation.set()
            raise RuntimeError('private proxy credential')
        with patch.object(socket, 'socket'):
            with self.assertRaises(proxy.ProxyError) as error:
                proxy.parse_proxy_url('http://127.0.0.1:9').connect(
                    'origin.invalid', 443, register_socket=register, cancelled=cancellation.is_set)
        self.assertEqual(str(error.exception), 'proxy_cancelled')
        self.assertTrue(error.exception.__suppress_context__)
        self.assertNotIn('private', ''.join(traceback.format_exception(error.exception)))

    def test_pre_cancelled_route_and_bad_targets_open_no_socket(self):
        route = proxy.parse_proxy_url('http://proxy.invalid')
        with patch.object(socket, 'socket') as opened:
            with self.assertRaises(proxy.ProxyError):
                route.connect('origin.invalid', 443, register_socket=lambda stream: None,
                              cancelled=lambda: True)
            for target, port in [('bad\r\nHost: private', 443), ('origin.invalid', False), ('origin.invalid', 0)]:
                with self.assertRaises(proxy.ProxyError):
                    route.connect(target, port, register_socket=lambda stream: None, cancelled=lambda: False)
        opened.assert_not_called()

    def test_direct_stream_has_no_proxy_handshake(self):
        def handle(connection, state, stopped):
            state['payload'] = exact(connection, 4)
            connection.sendall(b'pong')
        with peer(handle) as (port, state):
            stream, _ = self.connect(proxy.parse_proxy_url('direct'), '127.0.0.1', port)
            stream.sendall(b'ping')
            self.assertEqual(exact(stream, 4), b'pong')
        self.assertEqual(state['payload'], b'ping')


if __name__ == '__main__':
    unittest.main()
