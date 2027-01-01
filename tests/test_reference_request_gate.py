"""The reference request gate uses synthetic values and loopback peers only."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import dis
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import sys
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from reference_request_gate import LocalRequestGate


MODEL = 'synthetic-model'
KEY = 'synthetic-private-local-key'
BODY = json.dumps({'model': MODEL, 'stream': True, 'max_tokens': 256}).encode()


@contextmanager
def peer(callback=None):
    records = []
    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *args): pass
        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            records.append((self.path, self.headers, body))
            if callback:
                callback(self)
            else:
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'{}')
    class Server(ThreadingHTTPServer):
        daemon_threads = True
        block_on_close = False
        def handle_error(self, *args): pass
    server = Server(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
    thread.start()
    try:
        yield server.server_port, records
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def call(gate, *, body=BODY, path='/v1/messages?beta=true', headers=None, mode='api-key'):
    auth = {'Authorization': 'Bearer ' + KEY} if mode == 'bearer' else {'X-API-Key': KEY}
    connection = http.client.HTTPConnection('127.0.0.1', urlsplit(gate.url).port, timeout=3)
    try:
        connection.request('POST', path, body=body, headers={**auth, **(headers or {})})
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        connection.close()


def raw(gate, request):
    with socket.create_connection(('127.0.0.1', urlsplit(gate.url).port), timeout=3) as connection:
        connection.sendall(request)
        connection.shutdown(socket.SHUT_WR)
        data = bytearray()
        while True:
            block = connection.recv(8192)
            if not block: return bytes(data)
            data.extend(block)


class LocalRequestGateTests(unittest.TestCase):
    def test_handler_thread_start_failure_rolls_back_ownership(self):
        error_dispatched = threading.Event()
        original_start = threading.Thread.start

        def start(worker):
            if getattr(worker._target, '__name__', '') == 'process_request_thread':
                raise RuntimeError('synthetic handler start failure')
            return original_start(worker)

        with peer() as (port, records):
            gate = LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY)
            handle_error = gate.server.handle_error

            def report_after_stop(*args):
                error_dispatched.set()
                gate.stopped.wait()
                handle_error(*args)

            with patch.object(gate.server, 'handle_error', report_after_stop), gate:
                with patch.object(threading.Thread, 'start', start):
                    with socket.create_connection(('127.0.0.1', urlsplit(gate.url).port), timeout=1) as connection:
                        connection.sendall(b'POST /v1/messages HTTP/1.1\r\n')
                        self.assertTrue(error_dispatched.wait(1))
            self.assertEqual(gate.snapshot()['active_handlers'], 0)
            self.assertTrue(gate.snapshot()['unclean'])
            self.assertEqual(records, [])

    def assert_clean(self, gate):
        self.assertEqual(gate.snapshot()['active_handlers'], 0)
        self.assertFalse(gate.snapshot()['unclean'])
        self.assertNotIn(KEY, json.dumps(gate.snapshot()))

    def wait_for_incoming_read(self, gate, phase):
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            for frame in sys._current_frames().values():
                if (frame.f_code.co_name != 'readinto'
                        or dis.opname[frame.f_code.co_code[frame.f_lasti]] != 'CALL'):
                    continue
                names, belongs = set(), False
                current = frame
                while current is not None:
                    names.add(current.f_code.co_name)
                    handler = current.f_locals.get('self')
                    if (current.f_code.co_name == 'handle_one_request'
                            and getattr(handler, 'server', None) is gate.server):
                        belongs = True
                    current = current.f_back
                actual = ('headers' if '_read_headers' in names else
                          'body' if 'do_POST' in names else 'requestline')
                if belongs and actual == phase:
                    return True
        return False

    def test_success_preserves_request_and_response_and_strips_hop_headers(self):
        with peer() as (port, records):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                status, headers, body = call(gate, headers={'Connection': 'X-Private-Hop',
                    'X-Private-Hop': KEY, 'Proxy-Authorization': KEY, 'X-Business': 'keep'})
                self.assertEqual((status, body), (200, b'{}'))
                self.assertEqual(dict(headers)['Content-Type'], 'application/json')
            self.assertEqual(len(records), 1)
            path, sent_headers, sent_body = records[0]
            self.assertEqual((path, sent_body), ('/v1/messages?beta=true', BODY))
            self.assertEqual(sent_headers['X-Business'], 'keep')
            self.assertIsNone(sent_headers.get('X-Private-Hop'))
            self.assertIsNone(sent_headers.get('Proxy-Authorization'))
            metrics = gate.snapshot()
            self.assertEqual((metrics['admitted_requests'], metrics['forwarded_requests']), (1, 1))
            self.assertEqual((metrics['request_bytes'], metrics['response_bytes']), (len(BODY), 2))
            self.assert_clean(gate)

    def test_bearer_and_compressed_json_keep_original_body(self):
        compressed = gzip.compress(BODY)
        with peer() as (port, records):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY, auth_mode='bearer') as gate:
                self.assertEqual(call(gate, mode='bearer', body=compressed,
                                      headers={'Content-Encoding': 'gzip'})[0], 200)
            self.assertEqual(records[0][2], compressed)
            self.assertEqual(records[0][1]['Authorization'], 'Bearer ' + KEY)
            self.assert_clean(gate)

    def test_http_error_is_preserved(self):
        def error(handler):
            handler.send_response(429)
            handler.send_header('Content-Type', 'application/json')
            handler.send_header('Content-Length', '7')
            handler.send_header('Retry-After', '1')
            handler.end_headers()
            handler.wfile.write(b'{"e":1}')
        with peer(error) as (port, _):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                status, headers, body = call(gate)
                self.assertEqual((status, body), (429, b'{"e":1}'))
                self.assertEqual(dict(headers)['Retry-After'], '1')
            self.assert_clean(gate)

    def test_explicit_connection_close_keeps_response_socket_readable(self):
        def close(handler):
            handler.send_response(200)
            handler.send_header('Content-Length', '5')
            handler.send_header('Connection', 'close')
            handler.end_headers()
            handler.wfile.write(b'hello')
        with peer(close) as (port, _):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                self.assertEqual(call(gate)[::2], (200, b'hello'))
            self.assert_clean(gate)

    def test_chunked_sse_is_streamed_before_backend_finishes(self):
        release = threading.Event()
        def sse(handler):
            handler.send_response(200)
            handler.send_header('Content-Type', 'text/event-stream')
            handler.send_header('Transfer-Encoding', 'chunked')
            handler.end_headers()
            handler.wfile.write(b'5\r\ndata:\r\n')
            handler.wfile.flush()
            release.wait(2)
            handler.wfile.write(b'4\r\n OK\n\r\n0\r\n\r\n')
            handler.wfile.flush()
        try:
            with peer(sse) as (port, _):
                with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                    conn = http.client.HTTPConnection('127.0.0.1', urlsplit(gate.url).port, timeout=1)
                    conn.request('POST', '/v1/messages', BODY, {'X-API-Key': KEY})
                    response = conn.getresponse()
                    self.assertIsNone(response.getheader('Transfer-Encoding'))
                    self.assertEqual(response.read(5), b'data:')
                    release.set()
                    self.assertEqual(response.read(), b' OK\n')
                    conn.close()
                self.assert_clean(gate)
        finally:
            release.set()

    def test_second_request_never_reaches_backend(self):
        with peer() as (port, records):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                self.assertEqual(call(gate)[0], 200)
                self.assertEqual(call(gate)[0], 429)
            self.assertEqual(len(records), 1)
            self.assertEqual(gate.snapshot()['rejected_requests'], 1)
            self.assert_clean(gate)

    def test_concurrent_valid_requests_admit_only_one(self):
        ready = threading.Barrier(2)
        def submit(gate):
            ready.wait(2)
            return call(gate)[0]
        with peer() as (port, records):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                with ThreadPoolExecutor(2) as pool:
                    futures = [pool.submit(submit, gate) for _ in range(2)]
                    self.assertEqual(sorted(future.result(3) for future in futures), [200, 429])
            self.assertEqual(len(records), 1)
            self.assertEqual(gate.snapshot()['forwarded_requests'], 1)
            self.assert_clean(gate)

    def test_backend_protocol_error_never_leaks_private_exception_text(self):
        def malformed(handler):
            handler.connection.sendall(b'not-http-' + KEY.encode() + b'\r\n\r\n')
            handler.close_connection = True
        with peer(malformed) as (port, _):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                result = call(gate)
                self.assertEqual(result[0], 502)
                self.assertNotIn(KEY, repr(result))
            self.assert_clean(gate)

    def test_wrong_path_auth_model_and_duplicate_json_never_forward(self):
        changes = ({'path': '/v1/models'}, {'headers': {'X-API-Key': 'wrong'}},
            {'headers': {'Authorization': 'Bearer ' + KEY}},
            {'body': b'{"model":"wrong"}'},
            {'body': ('{"model":"wrong","model":"' + MODEL + '"}').encode()},
            {'body': ('{"model":"' + MODEL + '","nested":{"x":1,"x":2}}').encode()})
        for change in changes:
            with self.subTest(change=list(change)):
                with peer() as (port, records):
                    with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                        self.assertGreaterEqual(call(gate, **change)[0], 400)
                    self.assertEqual(records, [])
                    self.assertEqual(gate.snapshot()['forwarded_requests'], 0)
                    self.assert_clean(gate)

    def test_transfer_encoding_duplicate_length_and_truncated_body_never_forward(self):
        for framing, body in ((b'Content-Length: 1\r\nContent-Length: 1\r\n', b'x'),
                              (b'Transfer-Encoding: chunked\r\n', b'0\r\n\r\n'),
                              (b'Content-Length: 100\r\n', b'{}')):
            with self.subTest(framing=framing.split(b':')[0]):
                with peer() as (port, records):
                    with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                        result = raw(gate, b'POST /v1/messages HTTP/1.1\r\nHost: localhost\r\n'
                            + b'X-API-Key: ' + KEY.encode() + b'\r\n' + framing + b'\r\n' + body)
                        self.assertRegex(result.split(b'\r\n')[0], b'HTTP/1.1 [45]')
                    self.assertEqual(records, [])
                    self.assert_clean(gate)

    def test_request_response_and_decompression_budgets(self):
        def oversized(handler):
            handler.send_response(200)
            handler.send_header('Content-Length', '10000')
            handler.end_headers()
        for kind in ('request', 'response', 'decoded'):
            with self.subTest(kind=kind):
                with peer(oversized if kind == 'response' else None) as (port, records):
                    limit = len(BODY) + 10 if kind == 'response' else 64
                    with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY, max_bytes=limit) as gate:
                        kwargs = {'body': b'x' * 100} if kind == 'request' else (
                            {'body': gzip.compress(b' ' * 10000), 'headers': {'Content-Encoding': 'gzip'}}
                            if kind == 'decoded' else {})
                        self.assertGreaterEqual(call(gate, **kwargs)[0], 400)
                    self.assertTrue(gate.snapshot()['byte_budget_exceeded'])
                    self.assertEqual(len(records), int(kind == 'response'))
                    self.assert_clean(gate)

    def test_truncated_response_is_closed_and_marked_unclean(self):
        def truncated(handler):
            handler.send_response(200)
            handler.send_header('Content-Length', '100')
            handler.end_headers()
            handler.wfile.write(b'short')
            handler.close_connection = True
        with peer(truncated) as (port, _):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                with self.assertRaises(http.client.IncompleteRead): call(gate)
            self.assertEqual(gate.snapshot()['active_handlers'], 0)
            self.assertTrue(gate.snapshot()['unclean'])

    def test_chunked_response_cannot_hide_oversize_body(self):
        def oversized(handler):
            handler.send_response(200)
            handler.send_header('Transfer-Encoding', 'chunked')
            handler.end_headers()
            handler.wfile.write(b'80\r\n' + b'x' * 128 + b'\r\n0\r\n\r\n')
        with peer(oversized) as (port, _):
            with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY,
                                  max_bytes=len(BODY) + 10) as gate:
                result = call(gate)
                self.assertEqual(result[0], 200)
                self.assertLessEqual(len(result[2]), 10)
            self.assertTrue(gate.snapshot()['byte_budget_exceeded'])
            self.assertLessEqual(gate.snapshot()['request_bytes'] + gate.snapshot()['response_bytes'], len(BODY) + 10)
            self.assert_clean(gate)

    def test_total_deadline_and_early_exit_close_waiting_sockets(self):
        release = threading.Event()
        entered = threading.Event()
        def hung(handler):
            entered.set()
            release.wait(2)
        try:
            with peer(hung) as (port, _):
                started = time.monotonic()
                with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY, timeout=.2) as gate:
                    try: call(gate)
                    except (OSError, http.client.HTTPException): pass
                self.assertLess(time.monotonic() - started, 1.5)
                self.assertTrue(gate.snapshot()['timed_out'])
                self.assertEqual(gate.snapshot()['active_handlers'], 0)
                self.assertNotIn(KEY, json.dumps(gate.snapshot()))
            with peer() as (port, _):
                connection = None
                try:
                    with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                        connection = socket.create_connection(('127.0.0.1', urlsplit(gate.url).port), timeout=1)
                        connection.sendall(b'POST /v1/messages HTTP/1.1\r\n')
                        self.assertTrue(self.wait_for_incoming_read(gate, 'headers'))
                        self.assertEqual(gate.snapshot()['active_handlers'], 1)
                    self.assert_clean(gate)
                finally:
                    if connection is not None:
                        connection.close()
        finally:
            release.set()

    def test_early_exit_cancels_each_incoming_read_before_peer_close(self):
        headers = (b'POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nX-API-Key: '
                   + KEY.encode() + b'\r\nContent-Length: ' + str(len(BODY)).encode() + b'\r\n\r\n')
        for phase, request in (('requestline', b''), ('headers', headers.split(b'\r\n')[0] + b'\r\n'),
                               ('body', headers + BODY[:1])):
            with self.subTest(phase=phase), peer() as (port, records):
                connection = None
                try:
                    with LocalRequestGate(backend_port=port, model=MODEL, local_key=KEY) as gate:
                        connection = socket.create_connection(('127.0.0.1', urlsplit(gate.url).port), timeout=1)
                        if request:
                            connection.sendall(request)
                        self.assertTrue(self.wait_for_incoming_read(gate, phase))
                    self.assert_clean(gate)
                    self.assertEqual(gate.snapshot()['forwarded_requests'], 0)
                    self.assertFalse(gate.snapshot()['timed_out'])
                    self.assertEqual(records, [])
                finally:
                    if connection is not None:
                        connection.close()

    def test_invalid_backend_and_auth_configuration_are_rejected(self):
        for extra in ({'backend_port': True}, {'backend_port': 0}, {'backend_port': 65536},
                      {'backend_port': 'http://private.invalid'}, {'auth_mode': 'fallback'},
                      {'local_key': KEY + '\r\n'}, {'timeout': 0}, {'max_bytes': True}):
            with self.subTest(fields=list(extra)), self.assertRaises(ValueError):
                LocalRequestGate(**{'backend_port': 12345, 'model': MODEL, 'local_key': KEY, **extra})


if __name__ == '__main__':
    unittest.main()
