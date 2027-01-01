"""One admitted HTTP request to a fixed loopback backend, with body-byte limits.

This gate observes local plaintext HTTP bodies. It does not observe upstream
encrypted requests, physical connections, or the CPA process's other traffic.
"""
from __future__ import annotations

import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import math
import re
import select
import socket
import threading
import time
import urllib.parse
import zlib


_HOP_HEADERS = frozenset({'connection', 'proxy-connection', 'keep-alive', 'te', 'trailer',
                         'transfer-encoding', 'upgrade', 'proxy-authorization', 'proxy-authenticate'})
_MAX_HEADERS = 64 * 1024


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON member')
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError('nonfinite JSON value')


def _hop_headers(headers):
    return _HOP_HEADERS | {value.strip().lower() for header in headers.get_all('Connection', [])
                           for value in header.split(',')}


class LocalRequestGate:
    """Forward at most one validated request; cancel every socket on exit.

    max_bytes bounds the sum of admitted request and forwarded response body
    bytes. Compressed request JSON also has an independent decoded-size bound.
    The deadline covers the entire context, including headers and slow bodies.
    """

    def __init__(self, *, backend_port, model, local_key, auth_mode='api-key',
                 max_bytes=8 * 1024 * 1024, timeout=60):
        if (type(backend_port) is not int or not 1 <= backend_port <= 65535
                or not isinstance(model, str) or not model or len(model) > 200
                or not isinstance(local_key, str) or not local_key
                or any(char in model + local_key for char in '\r\n\x00')
                or auth_mode not in ('api-key', 'bearer')
                or type(max_bytes) is not int or max_bytes < 1
                or type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
            raise ValueError('invalid local request gate configuration')
        self.backend_port, self.model, self.local_key = backend_port, model, local_key
        self.auth_mode, self.max_bytes, self.timeout = auth_mode, max_bytes, timeout
        self.lock, self.stopped = threading.Lock(), threading.Event()
        self.handlers_changed = threading.Condition(self.lock)
        self.sockets = set()
        self._wakeup_cleanup_ready = self._wakeup_closed = False
        self.deadline = None
        self.metrics = dict(admitted_requests=0, forwarded_requests=0, rejected_requests=0,
                            active_handlers=0, request_bytes=0, response_bytes=0,
                            byte_budget_exceeded=False, timed_out=False, unclean=False)
        owner = self

        class Reader(io.RawIOBase):
            def __init__(self, connection, original):
                super().__init__()
                self.connection, self.original = connection, original

            def readable(self):
                return True

            def readinto(self, buffer):
                if not buffer:
                    return 0
                timeout = self.connection.gettimeout()
                end = None if timeout is None else time.monotonic() + timeout
                while True:
                    if owner.stopped.is_set():
                        return 0
                    remaining = owner.remaining()
                    if end is not None:
                        remaining = min(remaining, end - time.monotonic())
                        if remaining <= 0:
                            raise TimeoutError('local request read timed out')
                    ready, _, _ = select.select([self.connection, owner._read_wakeup], [], [], remaining)
                    if owner.stopped.is_set() or owner._read_wakeup in ready:
                        return 0
                    if not ready:
                        owner.remaining()
                        raise TimeoutError('local request read timed out')
                    self.connection.setblocking(False)
                    try:
                        return self.connection.recv_into(buffer)
                    except BlockingIOError:
                        continue
                    finally:
                        self.connection.settimeout(timeout)

            def close(self):
                if not self.closed:
                    try:
                        self.original.close()
                    finally:
                        super().close()

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def setup(self):
                super().setup()
                # Retain the original makefile until this worker finishes, so
                # closing the gate cannot close a handle still used by select.
                self.rfile = io.BufferedReader(Reader(self.connection, self.rfile))

            def log_message(self, *args):
                pass

            def reject(self, status=400):
                with owner.lock:
                    owner.metrics['rejected_requests'] += 1
                self.close_connection = True
                # A short bounded drain avoids discarding the error response
                # with a TCP reset when a local client already sent its body.
                unread = getattr(self, '_unread_body', None)
                headers = getattr(self, 'headers', None)
                if unread is None and headers is not None:
                    lengths = headers.get_all('Content-Length', [])
                    if (len(lengths) == 1 and not headers.get_all('Transfer-Encoding')
                            and re.fullmatch(r'[0-9]{1,12}', lengths[0])):
                        unread = int(lengths[0])
                if unread is not None and 0 < unread <= 65536 and not owner.stopped.is_set():
                    try:
                        self.connection.settimeout(min(.05, owner.remaining()))
                        self.rfile.read(unread)
                    except OSError:
                        pass
                try:
                    self.send_response_only(status)
                    self.send_header('Content-Length', '0')
                    self.send_header('Connection', 'close')
                    self.end_headers()
                except OSError:
                    pass

            def send_error(self, code, message=None, explain=None):
                self.reject(code)

            def handle_expect_100(self):
                self.reject(417)
                return False

            def do_GET(self):
                self.reject(405)

            do_CONNECT = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = do_GET

            def do_POST(self):
                backend = None
                connection = None
                response = None
                self._unread_body = None
                committed = False
                self.close_connection = True
                try:
                    parsed = urllib.parse.urlsplit(self.path)
                    if (not self.path.startswith('/') or len(self.path) > 8192 or parsed.scheme
                            or parsed.netloc or parsed.path != '/v1/messages' or parsed.fragment):
                        self.reject(403)
                        return
                    field = 'Authorization' if owner.auth_mode == 'bearer' else 'X-API-Key'
                    other = 'X-API-Key' if owner.auth_mode == 'bearer' else 'Authorization'
                    expected = 'Bearer ' + owner.local_key if owner.auth_mode == 'bearer' else owner.local_key
                    supplied = self.headers.get_all(field, [])
                    if (len(supplied) != 1 or self.headers.get_all(other)
                            or not hmac.compare_digest(supplied[0].encode(), expected.encode())):
                        self.reject(401)
                        return
                    with owner.lock:
                        already_admitted = owner.metrics['admitted_requests'] != 0
                    if already_admitted or owner.stopped.is_set():
                        self.reject(429)
                        return
                    lengths = self.headers.get_all('Content-Length', [])
                    if (self.headers.get_all('Transfer-Encoding') or self.headers.get_all('Expect')
                            or len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,12}', lengths[0])
                            or sum(len(key) + len(value) + 4 for key, value in self.headers.items()) > _MAX_HEADERS):
                        self.reject(400)
                        return
                    length = int(lengths[0])
                    if length > owner.max_bytes:
                        owner.exceeded()
                        self.reject(413)
                        return
                    chunks, remaining = [], length
                    self._unread_body = remaining
                    while remaining:
                        self.connection.settimeout(owner.remaining())
                        block = self.rfile.read(min(65536, remaining))
                        if not block:
                            self.reject(400)
                            return
                        remaining -= len(block)
                        self._unread_body = remaining
                        if not owner.count_bytes('request_bytes', len(block)):
                            self.reject(413)
                            return
                        chunks.append(block)
                    body = b''.join(chunks)
                    encodings = self.headers.get_all('Content-Encoding', [])
                    if len(encodings) > 1:
                        self.reject(400)
                        return
                    encoding = encodings[0].strip().lower() if encodings else 'identity'
                    if encoding in ('gzip', 'deflate'):
                        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS if encoding == 'gzip' else zlib.MAX_WBITS)
                        decoded = decoder.decompress(body, owner.max_bytes + 1)
                        if len(decoded) > owner.max_bytes or decoder.unconsumed_tail:
                            owner.exceeded()
                            self.reject(413)
                            return
                        if not decoder.eof or decoder.unused_data:
                            self.reject(400)
                            return
                    elif encoding == 'identity':
                        decoded = body
                    else:
                        self.reject(415)
                        return
                    value = json.loads(decoded, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
                    if not isinstance(value, dict) or value.get('model') != owner.model:
                        self.reject(400)
                        return
                    hops = _hop_headers(self.headers)
                    if (hops - _HOP_HEADERS) & {'authorization', 'x-api-key', 'content-length',
                                                       'content-encoding', 'content-type', 'host'}:
                        self.reject(400)
                        return
                    with owner.lock:
                        admitted = owner.metrics['admitted_requests'] == 0 and not owner.stopped.is_set()
                        if admitted:
                            owner.metrics['admitted_requests'] = 1
                    if not admitted:
                        self.reject(429)
                        return
                    backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    owner.track(backend)
                    backend.settimeout(owner.remaining())
                    backend.connect(('127.0.0.1', owner.backend_port))
                    connection = http.client.HTTPConnection('127.0.0.1', owner.backend_port,
                                                            timeout=owner.remaining())
                    connection.sock = backend
                    with owner.lock:
                        owner.metrics['forwarded_requests'] += 1
                    connection.putrequest('POST', self.path, skip_host=True, skip_accept_encoding=True)
                    for name, content in self.headers.items():
                        if name.lower() not in hops | {'host', 'content-length'}:
                            connection.putheader(name, content)
                    connection.putheader('Host', '127.0.0.1:' + str(owner.backend_port))
                    connection.putheader('Content-Length', str(len(body)))
                    connection.putheader('Connection', 'close')
                    connection.endheaders(body)
                    # Keep ownership of the tracked socket even when backend
                    # Connection: close would make HTTPConnection release it.
                    response = http.client.HTTPResponse(backend, method='POST')
                    response.begin()
                    response_lengths = response.headers.get_all('Content-Length', [])
                    transfers = response.headers.get_all('Transfer-Encoding', [])
                    if (response.status < 200 or len(response_lengths) > 1 or len(transfers) > 1
                            or transfers and (response_lengths or transfers[0].strip().lower() != 'chunked')
                            or response_lengths and not re.fullmatch(r'[0-9]{1,12}', response_lengths[0])
                            or sum(len(key) + len(content) + 4 for key, content in response.getheaders()) > _MAX_HEADERS):
                        self.reject(502)
                        return
                    expected_length = response.length
                    with owner.lock:
                        available = owner.max_bytes - owner.metrics['request_bytes'] - owner.metrics['response_bytes']
                    if expected_length is not None and expected_length > available:
                        owner.exceeded()
                        self.reject(502)
                        return
                    self.connection.settimeout(owner.remaining())
                    self.send_response_only(response.status)
                    response_hops = _hop_headers(response.headers)
                    for name, content in response.getheaders():
                        if name.lower() not in response_hops:
                            self.send_header(name, content)
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    committed = True
                    received = 0
                    while expected_length is None or received < expected_length:
                        backend.settimeout(owner.remaining())
                        block = response.read1(65536)
                        if not block:
                            if expected_length is not None and received != expected_length:
                                owner.mark_unclean()
                            break
                        if not owner.count_bytes('response_bytes', len(block)):
                            break
                        received += len(block)
                        self.connection.settimeout(owner.remaining())
                        self.wfile.write(block)
                        self.wfile.flush()
                except (ValueError, TypeError, RecursionError, zlib.error):
                    if not committed:
                        self.reject(400)
                    else:
                        owner.mark_unclean()
                except TimeoutError:
                    if not owner.stopped.is_set():
                        owner.timeout_now()
                    if committed:
                        owner.mark_unclean()
                except (OSError, http.client.HTTPException):
                    if not committed and not owner.stopped.is_set():
                        self.reject(502)
                    elif committed:
                        owner.mark_unclean()
                finally:
                    if response is not None:
                        response.close()
                    if connection is not None:
                        connection.close()
                    if backend is not None:
                        owner.close_socket(backend)

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            block_on_close = False
            allow_reuse_address = False

            def get_request(self):
                connection, address = super().get_request()
                try:
                    owner.track(connection)
                    connection.settimeout(owner.remaining())
                    return connection, address
                except OSError:
                    owner.close_socket(connection)
                    raise

            def process_request(self, request, client_address):
                # Ownership begins before the worker can run. Failed thread
                # creation must not leave a permanently active handler count.
                stopped = False
                try:
                    with owner.handlers_changed:
                        stopped = owner.stopped.is_set()
                        if not stopped:
                            worker = threading.Thread(target=self.process_request_thread,
                                args=(request, client_address), daemon=True,
                                name='local-request-gate-handler')
                            owner.metrics['active_handlers'] += 1
                            try:
                                worker.start()
                            except Exception:
                                owner.metrics['active_handlers'] -= 1
                                owner.metrics['unclean'] = True
                                owner.handlers_changed.notify_all()
                                raise
                except BaseException:
                    owner.close_socket(request)
                    raise
                if stopped:
                    owner.close_socket(request)

            def process_request_thread(self, request, client_address):
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    owner.close_socket(request)
                    with owner.handlers_changed:
                        owner.metrics['active_handlers'] -= 1
                        owner.handlers_changed.notify_all()
                    owner.close_wakeup()

            def handle_error(self, *args):
                if not owner.stopped.is_set():
                    owner.mark_unclean()

        self.server = Server(('127.0.0.1', 0), Handler)
        try:
            self._read_wakeup, self._write_wakeup = socket.socketpair()
            self._write_wakeup.setblocking(False)
        except BaseException:
            self.server.server_close()
            raise
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={'poll_interval': .02}, daemon=True)
        self.watchdog = threading.Thread(target=self.expire, daemon=True)

    @property
    def url(self):
        return 'http://127.0.0.1:' + str(self.server.server_port)

    def remaining(self):
        remaining = 0 if self.deadline is None else self.deadline - time.monotonic()
        if self.stopped.is_set() or remaining <= 0:
            if remaining <= 0 and not self.stopped.is_set():
                self.timeout_now()
            raise TimeoutError('local request gate stopped')
        return remaining

    def track(self, connection):
        with self.lock:
            self.sockets.add(connection)
            stopped = self.stopped.is_set()
        if stopped:
            self.close_socket(connection)
            raise OSError('local request gate stopped')

    def close_socket(self, connection):
        try:
            connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        connection.close()
        with self.lock:
            self.sockets.discard(connection)

    def close_sockets(self):
        # Keep the signal readable for every waiting handler. Windows shutdown
        # alone does not reliably wake a read on a socket owned by makefile.
        try:
            self._write_wakeup.send(b'\0')
        except OSError:
            pass
        with self.lock:
            connections = tuple(self.sockets)
        for connection in connections:
            self.close_socket(connection)

    def close_wakeup(self):
        with self.lock:
            if (self._wakeup_cleanup_ready and not self._wakeup_closed
                    and self.metrics['active_handlers'] == 0):
                self._wakeup_closed = True
                self._read_wakeup.close()
                self._write_wakeup.close()

    def exceeded(self):
        with self.lock:
            self.metrics['byte_budget_exceeded'] = True

    def mark_unclean(self):
        with self.lock:
            self.metrics['unclean'] = True

    def count_bytes(self, field, size):
        with self.lock:
            if self.metrics['request_bytes'] + self.metrics['response_bytes'] + size > self.max_bytes:
                self.metrics['byte_budget_exceeded'] = True
                return False
            self.metrics[field] += size
            return True

    def snapshot(self):
        with self.lock:
            return dict(self.metrics)

    def expire(self):
        if not self.stopped.wait(self.timeout):
            self.timeout_now()

    def timeout_now(self):
        with self.lock:
            self.metrics['timed_out'] = True
        self.stopped.set()
        self.close_sockets()

    def __enter__(self):
        self.deadline = time.monotonic() + self.timeout
        self.thread.start()
        self.watchdog.start()
        return self

    def __exit__(self, *args):
        self.stopped.set()
        self.close_sockets()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)
        self.watchdog.join(3)
        with self.handlers_changed:
            self._wakeup_cleanup_ready = not self.thread.is_alive() and not self.watchdog.is_alive()
            handlers_stopped = self.handlers_changed.wait_for(lambda: self.metrics['active_handlers'] == 0, 3)
        if not handlers_stopped or self.thread.is_alive() or self.watchdog.is_alive():
            self.mark_unclean()
        self.close_wakeup()
