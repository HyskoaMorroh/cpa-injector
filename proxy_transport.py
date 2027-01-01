"""One finite proxy connection, leaving origin TLS completely opaque.

Proxy settings and peer responses are private inputs. Public exceptions contain
only fixed codes; routes deliberately omit addresses and credentials from repr.
"""
from dataclasses import dataclass, field
import base64
import errno
import ipaddress
import math
import queue
import re
import select
import socket
import ssl
import threading
import time
from urllib.parse import unquote, urlsplit


_ERRORS = frozenset({
    'invalid_proxy_value', 'invalid_proxy_url', 'invalid_proxy_auth',
    'invalid_proxy_target', 'invalid_proxy_timeout', 'proxy_cancelled',
    'proxy_timeout', 'proxy_connection_failed', 'proxy_tls_failed',
    'proxy_protocol_error', 'proxy_connect_rejected', 'proxy_auth_rejected',
    'proxy_header_limit',
})
MAX_CONNECT_HEADERS = 16 * 1024
_POLL_SECONDS = .05


class ProxyError(ValueError):
    """A secret-free fixed diagnostic, including for malformed peer messages."""

    def __init__(self, code):
        self.code = code if code in _ERRORS else 'proxy_connection_failed'
        super().__init__(self.code)


def effective_proxy_url(*values):
    """Select entry then global, preserving explicit direct/none overrides."""
    for value in values:
        if value is None:
            continue
        if not isinstance(value, str):
            raise ProxyError('invalid_proxy_value')
        if value.strip():
            return value.strip()
    return ''


def _host(value):
    if (not isinstance(value, str) or not value or len(value) > 253
            or any(character.isspace() or ord(character) < 32 or ord(character) == 127
                   for character in value)
            or any(character in value for character in '/\\@%?#[]')):
        raise ProxyError('invalid_proxy_target')
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        socket.inet_aton(value)
    except OSError:
        pass
    else:
        # The OS accepts legacy hex/octal/short IPv4 spellings that canonical
        # address parsing rejects. Do not interpret a supposed DNS name as one.
        raise ProxyError('invalid_proxy_target')
    try:
        result = value.encode('idna').decode('ascii').lower()
    except (UnicodeError, ValueError):
        raise ProxyError('invalid_proxy_target') from None
    labels = result.rstrip('.').split('.')
    if (len(result) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                     for label in labels)
            or re.fullmatch(r'[0-9.]+', result)
            or re.fullmatch(r'0x[0-9a-f]+', result)):
        raise ProxyError('invalid_proxy_target')
    return result


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ProxyError('invalid_proxy_target')
    return value


def _credential(value):
    try:
        result = unquote(value, encoding='utf-8', errors='strict')
        encoded = result.encode('utf-8')
    except (UnicodeError, ValueError):
        raise ProxyError('invalid_proxy_auth') from None
    if any(ord(character) < 32 or ord(character) == 127 for character in result):
        raise ProxyError('invalid_proxy_auth')
    return result, encoded


def parse_proxy_url(value):
    """Parse one explicit route; reject ignored URI components and ambiguity."""
    raw = effective_proxy_url(value)
    if not raw or raw.lower() in ('direct', 'none'):
        return ProxyRoute('direct', raw_uri=raw)
    try:
        if (len(raw) > 8192 or any(character.isspace() or ord(character) < 32
                                 or ord(character) == 127 for character in raw)
                or '\\' in raw or '?' in raw or '#' in raw
                or re.search(r'%(?![0-9A-Fa-f]{2})', raw)):
            raise ProxyError('invalid_proxy_url')
        parsed = urlsplit(raw)
        if (parsed.scheme not in ('http', 'https', 'socks5', 'socks5h')
                or not parsed.netloc or parsed.path or parsed.query or parsed.fragment
                or parsed.netloc.count('@') > 1):
            raise ProxyError('invalid_proxy_url')
        authority = parsed.netloc.rsplit('@', 1)[-1]
        authority_pattern = r'\[[^\[\]]+\](?::[0-9]+)?' if authority.startswith('[') else r'[^:\[\]]+(?::[0-9]+)?'
        if '%' in authority or re.fullmatch(authority_pattern, authority) is None:
            raise ProxyError('invalid_proxy_url')
        host = _host(parsed.hostname)
        port = parsed.port
        if port is None:
            port = {'http': 80, 'https': 443, 'socks5': 1080, 'socks5h': 1080}[parsed.scheme]
        _port(port)
        username = password = None
        if '@' in parsed.netloc:
            userinfo = parsed.netloc.rsplit('@', 1)[0]
            user, separator, secret = userinfo.partition(':')
            username, encoded_user = _credential(user)
            password, encoded_password = _credential(secret if separator else '')
            if parsed.scheme in ('http', 'https') and ':' in username:
                raise ProxyError('invalid_proxy_auth')
            if parsed.scheme.startswith('socks') and (not encoded_user or len(encoded_user) > 255
                                                       or len(encoded_password) > 255):
                raise ProxyError('invalid_proxy_auth')
        return ProxyRoute(parsed.scheme, host, port, username, password, raw)
    except ProxyError as exc:
        code = exc.code if exc.code == 'invalid_proxy_auth' else 'invalid_proxy_url'
        raise ProxyError(code) from None
    except (ValueError, TypeError, UnicodeError, AttributeError):
        raise ProxyError('invalid_proxy_url') from None


class _Budget:
    def __init__(self, timeout, cancelled):
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout) or timeout <= 0):
            raise ProxyError('invalid_proxy_timeout')
        self.deadline = time.monotonic() + timeout
        self.cancelled = cancelled

    def remaining(self):
        try:
            cancelled = self.cancelled() if callable(self.cancelled) else self.cancelled.is_set()
        except Exception:
            raise ProxyError('proxy_cancelled') from None
        if cancelled:
            raise ProxyError('proxy_cancelled')
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ProxyError('proxy_timeout')
        return remaining


def _wait(stream, budget, *, writing=False):
    while True:
        delay = min(_POLL_SECONDS, budget.remaining())
        readable, writable, failed = select.select([] if writing else [stream],
                                                   [stream] if writing else [], [stream], delay)
        budget.remaining()
        if failed:
            raise ProxyError('proxy_connection_failed')
        if readable or writable:
            return


def _send(stream, data, budget):
    pending = memoryview(data)
    while pending:
        budget.remaining()
        try:
            sent = stream.send(pending)
            if not sent:
                raise ProxyError('proxy_connection_failed')
            pending = pending[sent:]
        except (BlockingIOError, ssl.SSLWantWriteError):
            _wait(stream, budget, writing=True)
        except ssl.SSLWantReadError:
            _wait(stream, budget)


def _receive(stream, count, budget):
    result = bytearray()
    while len(result) < count:
        budget.remaining()
        try:
            block = stream.recv(count - len(result))
            if not block:
                raise ProxyError('proxy_protocol_error')
            result.extend(block)
        except (BlockingIOError, ssl.SSLWantReadError):
            _wait(stream, budget)
        except ssl.SSLWantWriteError:
            _wait(stream, budget, writing=True)
    return bytes(result)


def _resolve(host, port, budget):
    try:
        address = ipaddress.ip_address(host)
        if address.version == 4:
            return socket.AF_INET, socket.SOCK_STREAM, 0, '', (host, port)
        return socket.AF_INET6, socket.SOCK_STREAM, 0, '', (host, port, 0, 0)
    except ValueError:
        pass
    # Resolver calls are not cancellable in the socket API. A daemon does only
    # name resolution; it never owns a socket or starts a late connection.
    resolved = queue.Queue(maxsize=1)

    def resolve():
        try:
            addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            resolved.put(addresses[0] if addresses else None)
        except Exception:
            resolved.put(None)

    threading.Thread(target=resolve, daemon=True, name='finite-proxy-dns').start()
    while True:
        try:
            result = resolved.get(timeout=min(_POLL_SECONDS, budget.remaining()))
        except queue.Empty:
            continue
        budget.remaining()
        if result is None:
            raise ProxyError('proxy_connection_failed')
        return result


def _tcp(host, port, budget, register_socket, opened):
    family, kind, protocol, _, address = _resolve(host, port, budget)
    budget.remaining()
    stream = socket.socket(family, kind, protocol)
    opened.append(stream)
    register_socket(stream)
    budget.remaining()
    stream.setblocking(False)
    status = stream.connect_ex(address)
    pending = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY,
               getattr(errno, 'WSAEWOULDBLOCK', 10035), getattr(errno, 'WSAEINPROGRESS', 10036)}
    if status and status not in pending:
        raise ProxyError('proxy_connection_failed')
    if status:
        _wait(stream, budget, writing=True)
        if stream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
            raise ProxyError('proxy_connection_failed')
    return stream


def _proxy_tls(stream, host, context, budget, register_socket, opened):
    if context is None:
        context = ssl.create_default_context()
    if context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True:
        raise ProxyError('proxy_tls_failed')
    context.set_alpn_protocols(['http/1.1'])
    try:
        secured = context.wrap_socket(stream, server_hostname=host, do_handshake_on_connect=False)
        opened.append(secured)
        register_socket(secured)
        while True:
            budget.remaining()
            try:
                secured.do_handshake()
                return secured
            except ssl.SSLWantReadError:
                _wait(secured, budget)
            except ssl.SSLWantWriteError:
                _wait(secured, budget, writing=True)
    except ssl.SSLError:
        raise ProxyError('proxy_tls_failed') from None


def _connect_http(stream, route, target_host, target_port, budget):
    authority = ('[' + target_host + ']' if ':' in target_host else target_host) + ':' + str(target_port)
    request = ('CONNECT ' + authority + ' HTTP/1.1\r\nHost: ' + authority + '\r\n').encode('ascii')
    if route.username is not None:
        token = base64.b64encode((route.username + ':' + (route.password or '')).encode('utf-8'))
        request += b'Proxy-Authorization: Basic ' + token + b'\r\n'
    request += b'\r\n'
    if len(request) > MAX_CONNECT_HEADERS:
        raise ProxyError('invalid_proxy_auth')
    _send(stream, request, budget)
    response = bytearray()
    # Reading one byte prevents consuming a coalesced opaque origin-TLS prefix.
    while not response.endswith(b'\r\n\r\n'):
        if len(response) >= MAX_CONNECT_HEADERS:
            raise ProxyError('proxy_header_limit')
        response.extend(_receive(stream, 1, budget))
    status = re.fullmatch(rb'HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?', response.split(b'\r\n', 1)[0])
    if status is None:
        raise ProxyError('proxy_protocol_error')
    if status.group(1) != b'200':
        raise ProxyError('proxy_auth_rejected' if status.group(1) == b'407' else 'proxy_connect_rejected')
    for header in response.split(b'\r\n')[1:-2]:
        if (not re.fullmatch(rb'[!#$%&\x27*+.^_`|~0-9A-Za-z-]+:[\t\x20-\x7e\x80-\xff]*', header)):
            raise ProxyError('proxy_protocol_error')


def _connect_socks(stream, route, target_host, target_port, budget):
    methods = b'\x00\x02' if route.username is not None else b'\x00'
    _send(stream, b'\x05' + bytes([len(methods)]) + methods, budget)
    version, selected = _receive(stream, 2, budget)
    if version != 5 or selected not in methods:
        raise ProxyError('proxy_auth_rejected')
    if selected == 2:
        user, password = route.username.encode('utf-8'), (route.password or '').encode('utf-8')
        if not 1 <= len(user) <= 255 or len(password) > 255:
            raise ProxyError('invalid_proxy_auth')
        _send(stream, b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password, budget)
        if _receive(stream, 2, budget) != b'\x01\x00':
            raise ProxyError('proxy_auth_rejected')
    try:
        address = ipaddress.ip_address(target_host)
        destination = (b'\x01' if address.version == 4 else b'\x04') + address.packed
    except ValueError:
        encoded = target_host.encode('ascii')
        if not 1 <= len(encoded) <= 255:
            raise ProxyError('invalid_proxy_target')
        destination = b'\x03' + bytes([len(encoded)]) + encoded
    _send(stream, b'\x05\x01\x00' + destination + target_port.to_bytes(2, 'big'), budget)
    version, status, reserved, kind = _receive(stream, 4, budget)
    if version != 5 or reserved != 0:
        raise ProxyError('proxy_protocol_error')
    if status != 0:
        raise ProxyError('proxy_connect_rejected')
    if kind in (1, 4):
        count = 4 if kind == 1 else 16
    elif kind == 3:
        count = _receive(stream, 1, budget)[0]
        if count == 0:
            raise ProxyError('proxy_protocol_error')
    else:
        raise ProxyError('proxy_protocol_error')
    _receive(stream, count + 2, budget)


@dataclass(frozen=True, repr=False, slots=True)
class ProxyRoute:
    mode: str
    host: str | None = field(default=None, repr=False)
    port: int | None = field(default=None, repr=False)
    username: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)
    raw_uri: str = field(default='', repr=False)

    def __post_init__(self):
        if type(self.mode) is not str or self.mode not in ('direct', 'http', 'https', 'socks5', 'socks5h'):
            raise ProxyError('invalid_proxy_url')

    def __repr__(self):
        return 'ProxyRoute(mode=' + repr(self.mode) + ')'

    def connect(self, target_host, target_port, *, register_socket, cancelled, timeout=10, ssl_context=None):
        """Return an origin byte stream through this one route, without retries."""
        opened = []
        succeeded = False
        budget = None
        try:
            budget = _Budget(timeout, cancelled)
            budget.remaining()
            target_host, target_port = _host(target_host), _port(target_port)
            if not callable(register_socket):
                raise ProxyError('proxy_connection_failed')
            if self.mode == 'direct':
                stream = _tcp(target_host, target_port, budget, register_socket, opened)
            elif self.mode in ('http', 'https', 'socks5', 'socks5h'):
                stream = _tcp(self.host, self.port, budget, register_socket, opened)
                if self.mode == 'https':
                    stream = _proxy_tls(stream, self.host, ssl_context, budget, register_socket, opened)
                if self.mode in ('http', 'https'):
                    _connect_http(stream, self, target_host, target_port, budget)
                else:
                    _connect_socks(stream, self, target_host, target_port, budget)
            else:
                raise ProxyError('invalid_proxy_url')
            stream.settimeout(budget.remaining())
            succeeded = True
            return stream
        except ProxyError:
            raise
        except Exception:
            code = 'proxy_connection_failed'
            if budget is not None:
                try:
                    budget.remaining()
                except ProxyError as exc:
                    code = exc.code
            raise ProxyError(code) from None
        finally:
            if not succeeded:
                for stream in reversed(opened):
                    try:
                        stream.close()
                    except Exception:
                        pass
