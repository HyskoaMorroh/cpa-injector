"""Explicit proxy HTTP transport for bounded, caller-read metadata probes.

urllib3 ProxyManager owns HTTPS proxy TLS-in-TLS. SOCKS uses the existing
single-route connector beneath urllib3's normal verified origin TLS layer.
Neither route consults ambient proxy variables or follows redirects/retries.
"""
import base64
import math
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

import urllib3
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError

import proxy_transport


def _tls_context():
    return ssl.create_default_context()


def _close_owner(owner):
    try:
        if isinstance(owner, urllib3.PoolManager): owner.clear()
        else: owner.close()
    except Exception:
        pass


def _target(request, timeout):
    if (not isinstance(request, urllib.request.Request)
            or type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError('invalid metadata request')
    url = request.full_url
    if (not isinstance(url, str) or any(ord(char) < 33 or ord(char) == 127 for char in url)
            or '\\' in url):
        raise ValueError('invalid metadata URL')
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme not in ('http', 'https') or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment or parsed.port is not None and not 1 <= parsed.port <= 65535):
        raise ValueError('invalid metadata URL')
    if request.data is not None and not isinstance(request.data, bytes):
        raise ValueError('invalid metadata body')
    headers = {}
    for name, value in request.header_items():
        if (not isinstance(name, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                or not isinstance(value, str) or any(char in value for char in '\r\n\x00')):
            raise ValueError('invalid metadata header')
        if name.lower() not in ('proxy-authorization', 'proxy-connection'):
            headers[name] = value
    method = request.get_method()
    if not isinstance(method, str) or not re.fullmatch(r'[A-Z]+', method):
        raise ValueError('invalid metadata method')
    return url, parsed, headers, method


def _socks_pool(route, parsed, timeout, context):
    class RoutedConnection:
        # urllib3 2.7's protected _new_conn is the socket-acquisition seam.
        # HTTPSConnection.connect still performs the normal origin TLS checks.
        def _new_conn(self):
            try:
                return route.connect(self._dns_host, self.port, register_socket=lambda stream: None,
                                     cancelled=lambda: False, timeout=self.timeout)
            except Exception:
                raise NewConnectionError(self, 'explicit SOCKS connection failed') from None

    class RoutedHTTPConnection(RoutedConnection, HTTPConnection):
        pass

    class RoutedHTTPSConnection(RoutedConnection, HTTPSConnection):
        pass

    class RoutedHTTPPool(HTTPConnectionPool):
        ConnectionCls = RoutedHTTPConnection

    class RoutedHTTPSPool(HTTPSConnectionPool):
        ConnectionCls = RoutedHTTPSConnection

    if parsed.scheme == 'https':
        return RoutedHTTPSPool(parsed.hostname, parsed.port or 443, timeout=timeout,
                               ssl_context=context, cert_reqs=ssl.CERT_REQUIRED)
    return RoutedHTTPPool(parsed.hostname, parsed.port or 80, timeout=timeout)


class _Response:
    def __init__(self, response, owner):
        self._response, self._owner = response, owner
        self.status, self.headers = response.status, response.headers
        self.closed = False

    def read(self, amount=None):
        try:
            return self._response.read(amount, decode_content=False)
        except Exception:
            self.close()
            raise urllib.error.URLError('explicit proxy response read failed') from None

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self._response.close()
            except Exception:
                pass
            finally:
                _close_owner(self._owner)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class ProxyOpener:
    def __init__(self, proxy_uri):
        try:
            self._route = proxy_transport.parse_proxy_url(proxy_uri)
        except Exception:
            raise urllib.error.URLError('invalid explicit proxy configuration') from None

    def __repr__(self):
        return 'ProxyOpener(mode=' + repr(self._route.mode) + ')'

    def open(self, request, timeout=60):
        owner = None
        try:
            url, parsed, headers, method = _target(request, timeout)
            route = self._route
            context = _tls_context()
            if route.mode in ('http', 'https'):
                authority = ('[' + route.host + ']' if ':' in route.host else route.host) + ':' + str(route.port)
                proxy_url = route.mode + '://' + authority
                proxy_headers = {}
                if route.username is not None:
                    token = base64.b64encode((route.username + ':' + (route.password or '')).encode()).decode('ascii')
                    proxy_headers['Proxy-Authorization'] = 'Basic ' + token
                owner = urllib3.ProxyManager(proxy_url, proxy_headers=proxy_headers,
                    ssl_context=context, proxy_ssl_context=_tls_context() if route.mode == 'https' else None,
                    cert_reqs=ssl.CERT_REQUIRED, use_forwarding_for_https=False)
                target = url
            elif route.mode in ('socks5', 'socks5h'):
                owner = _socks_pool(route, parsed, timeout, context)
                target = urllib.parse.urlunsplit(('', '', parsed.path or '/', parsed.query, ''))
            else:
                owner = urllib3.PoolManager(ssl_context=context, cert_reqs=ssl.CERT_REQUIRED)
                target = url
            response = owner.urlopen(method, target, body=request.data, headers=headers, timeout=timeout,
                retries=False, redirect=False, preload_content=False, decode_content=False)
            wrapped = _Response(response, owner)
        except Exception:
            if owner is not None:
                _close_owner(owner)
            raise urllib.error.URLError('explicit proxy request failed') from None
        if wrapped.status >= 400:
            raise urllib.error.HTTPError(url, wrapped.status, 'HTTP response error', wrapped.headers, wrapped)
        return wrapped
