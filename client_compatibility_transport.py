"""Bounded reference-client semantic verification; no import from audit code.

The public entry point is default-off. Two independently generated CLI requests
can establish only the reported basic-task predicates, never byte identity,
full-process packet coverage, or complete upstream feature equivalence.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
import hashlib
import importlib.util
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

import yaml

SUPPORTED_CLIENTS = {
    "6099672ebe5dcb518b67d1d32dde1e3360bc6bee1dae7f8d28a69c49acc7c865": "2.1.312",
    # Measured on loopback: 256 output / one request for 429 and 503;
    # current-cli-tls-20261101.json has the same 1477-byte normalized shape.
    "e896a9d8da519353a49bf69ca4a695ba7e09067752687c675b3969041e632d52": "2.1.316",
}
NATIVE_PROXY_CONTRACT = 'http6-native-messages-one-call-v1'
NATIVE_PROXY_RUNTIMES = {
    '45d18de7be3f22bca36e5dbf4456e4b519d545417c2bdc55d12bc24183be91d7': NATIVE_PROXY_CONTRACT,
    '5fd27cd1d886b59d77b5c26554e20d413d2125f7e21e1567b5e3f0f6c6dabd7c': NATIVE_PROXY_CONTRACT,
}
NATIVE_PROXY_BUDGET_FIELDS = frozenset({
    'contract', 'runtime_sha256', 'proxy_mode', 'original_proxy_connector_retained',
    'max_native_http_calls', 'local_requests_forwarded', 'local_requests_rejected',
    'local_request_bytes', 'local_response_bytes', 'local_byte_budget_exceeded',
    'local_timed_out', 'local_active_handlers', 'encrypted_wire_byte_bound_proven',
})
_PERMANENT_DENY = frozenset({"jianzhile.vip", "facai.cloudns.org", "motomoto.lol"})
# Measured CPA Config/SDKConfig field names. New global integrations need
# an isolation review before this finite verifier may execute them.
_KNOWN_GLOBAL_FIELDS = frozenset(["antigravity", "antigravity-signature-bypass-strict", "antigravity-signature-cache-enabled", "api-keys", "auth-auto-refresh-workers", "auth-dir", "claude", "claude-api-key", "claude-code", "claude-header-defaults", "client", "codex", "codex-api-key", "codex-header-defaults", "commercial-mode", "credential-concurrency", "credential-in-flight", "debug", "devin", "disable-claude-cloak-mode", "disable-cooling", "disable-image-generation", "discovery", "error-logs-max-files", "force-model-prefix", "gemini-api-key", "github-token", "gpt-image-2-base-model", "host", "interactions-api-key", "logging-to-file", "logs-max-total-size-mb", "max-request-body-bytes", "max-retry-credentials", "max-retry-interval", "meta-api-key", "models", "nonstream-keepalive-interval", "oauth-excluded-models", "oauth-model-alias", "oauth-request-scoped-errors", "oauth-settings", "openai-compatibility", "passthrough-headers", "payload", "plugins", "port", "pprof", "proxy-url", "quota-exceeded", "redis-usage-queue-retention-seconds", "remote-management", "request-log", "request-retry", "response-compression", "routing", "save-cooldown-status", "streaming", "tls", "tls-handshake-timeout-seconds", "transient-error-cooldown-seconds", "trusted-proxies", "usage-statistics-enabled", "vertex-api-key", "video-result-auth-cache-ttl", "ws-auth", "xai", "xai-api-key"])
_DROPPED_GLOBALS = frozenset({"ampcode", "plugins", "plugin-dir", "github-token", "debug-config",
                              "management", "pprof", "tls"})


def _other_credential_root(name):
    return (isinstance(name, str) and name != "claude-api-key"
            and (name.endswith("-api-key") or name.endswith("-compatibility") or name.startswith("oauth-")))

_OS_ENV = frozenset({"SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "COMSPEC", "TEMP", "TMP"})
_PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
_ERROR_TYPES = frozenset({
    "invalid_request_error", "authentication_error", "permission_error", "not_found_error",
    "rate_limit_error", "rate_limit_exceeded", "overloaded_error", "api_error", "server_error",
    "insufficient_quota", "quota_exceeded", "request_too_large"
})
_CAPACITY_TYPES = frozenset({"rate_limit_error", "rate_limit_exceeded", "overloaded_error", "insufficient_quota", "quota_exceeded"})
_ERROR_CODES = frozenset({
    "model_not_found", "invalid_model", "unsupported_model", "invalid_api_key",
    "insufficient_quota", "quota_exceeded", "rate_limit_exceeded", "too_many_requests",
    "unsupported_client", "client_not_supported", "permission_denied", "forbidden"
})
_SUBTYPES = frozenset({"success", "error_during_execution", "error_max_turns", "error_max_budget_usd",
                      "error_max_structured_output_retries"})
MAX_TUNNEL_BYTES = 8 * 1024 * 1024
MAX_CLI_OUTPUT_BYTES = 1024 * 1024
CLI_TIMEOUT = 55
TUNNEL_TIMEOUT = 60
REPLY = "CLI_LOOPBACK_OK"
_PROMPT = "Reply exactly CLI_LOOPBACK_OK."


class _Rejected(ValueError):
    """Every message is a fixed label; exception text never enters reports."""


def _sibling_module(name):
    try:
        return __import__(name)
    except ModuleNotFoundError as error:
        if error.name != name:
            raise
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
        if spec is None or spec.loader is None:
            raise _Rejected('preflight_failed') from None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module


def _local_gate_type():
    return _sibling_module('reference_request_gate').LocalRequestGate


def _native_proxy_budget_ok(value, runtime_sha):
    if not isinstance(value, dict) or set(value) != NATIVE_PROXY_BUDGET_FIELDS:
        return False
    if (NATIVE_PROXY_RUNTIMES.get(runtime_sha) != NATIVE_PROXY_CONTRACT
            or value.get('contract') != NATIVE_PROXY_CONTRACT
            or value.get('runtime_sha256') != runtime_sha
            or value.get('proxy_mode') not in ('http', 'https', 'socks5', 'socks5h')
            or value.get('original_proxy_connector_retained') is not True):
        return False
    for name, expected in (('max_native_http_calls', 1), ('local_requests_forwarded', 1),
                           ('local_requests_rejected', 0), ('local_active_handlers', 0)):
        if type(value.get(name)) is not int or value[name] != expected:
            return False
    for name in ('local_request_bytes', 'local_response_bytes'):
        if type(value.get(name)) is not int or not 0 < value[name] <= MAX_TUNNEL_BYTES:
            return False
    if value['local_request_bytes'] + value['local_response_bytes'] > MAX_TUNNEL_BYTES:
        return False
    return all(value.get(name) is False for name in (
        'local_byte_budget_exceeded', 'local_timed_out', 'encrypted_wire_byte_bound_proven'))


def _native_proxy_budget(snapshot, mode, runtime_sha):
    return dict(contract=NATIVE_PROXY_CONTRACT, runtime_sha256=runtime_sha, proxy_mode=mode,
        original_proxy_connector_retained=True, max_native_http_calls=1,
        local_requests_forwarded=snapshot.get('forwarded_requests'),
        local_requests_rejected=snapshot.get('rejected_requests'),
        local_request_bytes=snapshot.get('request_bytes'), local_response_bytes=snapshot.get('response_bytes'),
        local_byte_budget_exceeded=snapshot.get('byte_budget_exceeded'),
        local_timed_out=snapshot.get('timed_out'), local_active_handlers=snapshot.get('active_handlers'),
        encrypted_wire_byte_bound_proven=False)


def _sha256_file(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def _endpoint(value):
    if not isinstance(value, str) or any(c.isspace() for c in value) or "\\" in value:
        raise _Rejected("unsupported_endpoint")
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname or ""
        valid = (parsed.scheme == "https" and parsed.port in (None, 443)
                 and parsed.username is None and parsed.password is None
                 and not parsed.query and not parsed.fragment
                 and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host, re.ASCII)
                 and "." in host and ".." not in host and not host.endswith("."))
    except ValueError:
        valid = False
    if not valid:
        raise _Rejected("unsupported_endpoint")
    return host.lower(), parsed.path


def _probe_module():
    try:
        import probe
    except ImportError:
        probe = sys.modules.get('cpa_probe')
        if probe is None:
            spec = importlib.util.spec_from_file_location('probe', Path(__file__).with_name('probe.py'))
            if spec is None or spec.loader is None:
                raise _Rejected('deny_policy_unavailable')
            probe = importlib.util.module_from_spec(spec)
            sys.modules['probe'] = probe
            spec.loader.exec_module(probe)
    return probe


def _blocked(host, denied_hosts):
    # Read the live production deny set too; a caller cannot omit an existing ban.
    probe = _probe_module()
    rules = set(_PERMANENT_DENY) | set(probe.PROBE_DENY_EXTRA)
    if isinstance(denied_hosts, str):
        denied_hosts = (denied_hosts,)
    try:
        rules.update(denied_hosts)
    except (TypeError, ValueError):
        raise _Rejected("invalid_deny_policy") from None
    for value in rules:
        if not isinstance(value, str) or not probe.normalize_host(value):
            raise _Rejected("invalid_deny_policy")
    # 比对交给 probe.probe_allowed，与线上检测是同一个函数、同一套主机归一（含中文域名
    # 转 punycode）。这里曾经自己做小写比较，名单写中文域名、上游地址写 punycode 时对不上。
    # 代理主机可能是不带方括号的 IPv6 字面量，先补上方括号再交给它，否则会被当成「主机:端口」。
    if host.count(':') >= 2 and not host.startswith('['):
        host = '[' + host + ']'
    return not probe.probe_allowed(host, rules)[0]


def _validate_candidate(document, endpoint, key, model):
    if not isinstance(document, dict) or not isinstance(key, str) or not key:
        raise _Rejected("invalid_candidate")
    plugins=document.get('plugins') or {}
    if not isinstance(plugins,dict):
        raise _Rejected('unsupported_active_plugins')
    if plugins.get('enabled') is True:
        configurations=plugins.get('configs') or {}
        if not isinstance(configurations,dict) or any(
                not isinstance(value,dict) or value.get('enabled') is True for value in configurations.values()):
            raise _Rejected('unsupported_active_plugins')
    if not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/()+-]{0,199}", model):
        raise _Rejected("invalid_model")
    if any(not isinstance(name, str) or (name not in _KNOWN_GLOBAL_FIELDS and name not in _DROPPED_GLOBALS
               and not _other_credential_root(name)) for name in document):
        raise _Rejected("unsupported_global_integration")
    entries = document.get("claude-api-key")
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        raise _Rejected("candidate_requires_single_claude_credential")
    entry = entries[0]
    if entry.get("api-key") != key:
        raise _Rejected("candidate_credential_mismatch")
    try:
        candidate_host, candidate_path = _endpoint(entry.get("base-url"))
        selected_host, selected_path = _endpoint(endpoint)
    except _Rejected:
        raise _Rejected("candidate_endpoint_mismatch") from None
    if (candidate_host, candidate_path.rstrip("/")) != (selected_host, selected_path.rstrip("/")):
        raise _Rejected("candidate_endpoint_mismatch")
    if entry.get("native-messages") is not True or entry.get("disabled") is True:
        raise _Rejected("candidate_native_messages_required")
    for mapping in (document, entry):
        retry = mapping.get("request-retry")
        if type(retry) is not int or retry != 0:
            raise _Rejected("unsupported_retry_policy")
    streaming = document.get("streaming") or {}
    if not isinstance(streaming, dict) or (type(streaming.get("bootstrap-retries", 0)) is not int
                                         or streaming.get("bootstrap-retries", 0) < 0):
        raise _Rejected("unsupported_retry_policy")
    # NativeHTTPResponse returns before the compatibility bootstrap loop in
    # handlers_stream.go. Keep explicit global policy; actual delivered-binary
    # 429/503/400 loopback proof observes one upstream attempt with this set to 1.
    if entry.get("prefix") not in (None, ""):
        raise _Rejected("unsupported_model_prefix")
    declared = entry.get("models")
    if not isinstance(declared, list) or not any(
            isinstance(item, dict) and item.get("name") == model and item.get("alias") in (None, "", model)
            for item in declared):
        raise _Rejected("unsupported_model_mapping")
    for item in declared:
        if isinstance(item, dict) and item.get("alias") == model and item.get("name") != model:
            raise _Rejected("unsupported_model_mapping")
    excluded = entry.get("excluded-models") or []
    if not isinstance(excluded, list) or any(not isinstance(value, str) for value in excluded):
        raise _Rejected("unsupported_model_exclusions")
    if any(_excluded(model, pattern) for pattern in excluded):
        raise _Rejected("model_explicitly_excluded")
    for field in ('headers', 'native-header-defaults'):
        values = entry.get(field) or {}
        if not isinstance(values, dict):
            raise _Rejected('unsupported_auth_headers')
        for name, value in values.items():
            name = name.lower() if isinstance(name, str) else ''
            if (name in ('cookie', 'proxy-authorization')
                    or name in ('x-api-key', 'api-key', 'api_key') and value != key
                    or name == 'authorization' and value != 'Bearer ' + key):
                raise _Rejected('alternate_auth_header')
    proxies = _sibling_module('proxy_transport')
    try:
        return proxies.parse_proxy_url(proxies.effective_proxy_url(
            entry.get('proxy-url'), document.get('proxy-url')))
    except proxies.ProxyError:
        raise _Rejected('unsupported_explicit_proxy') from None


def _excluded(model, pattern):
    # Match CPA service_models.go: trim/lowercase, '*' only.
    pattern = pattern.strip().lower()
    return bool(pattern) and re.fullmatch('.*'.join(re.escape(part) for part in pattern.split('*')),
                                         model.strip().lower(), re.DOTALL) is not None


class _StrictConnectProxy:
    """One exact-host CONNECT tunnel; forwards TLS without decrypting it."""

    def __init__(self, *, host, connector=None, route=None):
        self.host, self.authority, self.connector = host, host + ":443", connector
        self.route = route
        self.lock, self.stopped = threading.Lock(), threading.Event()
        self.sockets = set()
        self.metrics = dict(allowed_tunnels=0, upstream_connect_attempts=0, rejected_requests=0,
                            active_handlers=0, client_to_upstream_bytes=0, upstream_to_client_bytes=0,
                            byte_budget_exceeded=False, tunnel_timeout=False)
        self.hashes = {name: hashlib.sha256() for name in ('client_to_upstream', 'upstream_to_client')}
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            rbufsize = wbufsize = 0

            def log_message(self, *args):
                pass

            def send_error(self, code, message=None, explain=None):
                self.deny(code)

            def deny(self, status=403):
                with owner.lock:
                    owner.metrics["rejected_requests"] += 1
                self.send_response_only(status)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True

            def do_GET(self):
                self.deny()

            do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = do_GET

            def do_CONNECT(self):
                if (self.path != owner.authority or self.headers.get("Transfer-Encoding")
                        or self.headers.get_all("Content-Length", ["0"]) != ["0"]):
                    self.deny()
                    return
                with owner.lock:
                    allowed = owner.metrics["allowed_tunnels"] == 0 and not owner.stopped.is_set()
                    if allowed:
                        owner.metrics["allowed_tunnels"] += 1
                        owner.metrics["upstream_connect_attempts"] += 1
                if not allowed:
                    self.deny(429)
                    return
                upstream = None
                try:
                    if owner.connector is not None:
                        upstream = owner.connector()
                    elif owner.route is not None:
                        upstream = owner.route.connect(owner.host, 443,
                            register_socket=owner.register_socket, cancelled=owner.stopped.is_set, timeout=10)
                    else:
                        upstream = socket.create_connection((owner.host, 443), timeout=10)
                    with owner.lock:
                        owner.sockets.add(upstream)
                    if owner.stopped.is_set():
                        return
                    self.send_response_only(200)
                    self.end_headers()
                    owner.relay(self.connection, upstream)
                except (OSError, ValueError):
                    pass
                finally:
                    self.close_connection = True
                    if upstream is not None:
                        try:
                            upstream.close()
                        except OSError:
                            pass
                        with owner.lock:
                            owner.sockets.discard(upstream)

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = False

            def get_request(self):
                connection, address = super().get_request()
                connection.settimeout(3)
                with owner.lock:
                    owner.sockets.add(connection)
                    owner.metrics["active_handlers"] += 1
                return connection, address

            def process_request_thread(self, request, client_address):
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    with owner.lock:
                        owner.sockets.discard(request)
                        owner.metrics["active_handlers"] -= 1

            def handle_error(self, request, client_address):
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": .05}, daemon=True)

    @property
    def url(self):
        return "http://127.0.0.1:" + str(self.port)

    def register_socket(self, connection):
        with self.lock:
            if self.stopped.is_set():
                connection.close()
                raise OSError('proxy_cancelled')
            self.sockets.add(connection)

    def _send(self, target, data, deadline):
        sent = 0
        while sent < len(data):
            if self.stopped.is_set():
                raise OSError('proxy_cancelled')
            if time.monotonic() >= deadline:
                with self.lock:
                    self.metrics['tunnel_timeout'] = True
                raise TimeoutError('proxy_timeout')
            want_read = False
            try:
                count = target.send(memoryview(data)[sent:])
                if count <= 0:
                    raise OSError('proxy_closed')
                sent += count
                continue
            except ssl.SSLWantReadError:
                want_read = True
            except (ssl.SSLWantWriteError, BlockingIOError):
                pass
            select.select([target] if want_read else [], [] if want_read else [target], [], .05)

    def relay(self, client, upstream):
        streams = {client: (upstream, "client_to_upstream"), upstream: (client, "upstream_to_client")}
        client.setblocking(False)
        upstream.setblocking(False)
        deadline = time.monotonic() + TUNNEL_TIMEOUT
        read_needs_write = set()
        while streams and not self.stopped.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                with self.lock:
                    self.metrics["tunnel_timeout"] = True
                return
            pending = [source for source in streams if source not in read_needs_write
                       and isinstance(source, ssl.SSLSocket) and source.pending()]
            readable, writable, _ = select.select(
                [source for source in streams if source not in read_needs_write],
                [source for source in streams if source in read_needs_write], [],
                0 if pending else min(.1, remaining))
            readable = list(dict.fromkeys(pending + readable + writable))
            for source in readable:
                target, name = streams[source]
                try:
                    data = source.recv(65536)
                except ssl.SSLWantWriteError:
                    read_needs_write.add(source)
                    continue
                except (ssl.SSLWantReadError, BlockingIOError):
                    read_needs_write.discard(source)
                    continue
                read_needs_write.discard(source)
                if not data:
                    del streams[source]
                    try:
                        target.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                with self.lock:
                    total = self.metrics["client_to_upstream_bytes"] + self.metrics["upstream_to_client_bytes"]
                    if total + len(data) > MAX_TUNNEL_BYTES:
                        self.metrics["byte_budget_exceeded"] = True
                        return
                self._send(target, data, deadline)
                with self.lock:
                    self.metrics[name + "_bytes"] += len(data)
                    self.hashes[name].update(data)

    def snapshot(self):
        with self.lock:
            return {**self.metrics, **{name + '_sha256': value.hexdigest() for name, value in self.hashes.items()},
                    "tls_decrypted": False, "http_requests_inside_tls_observed": False,
                    "physical_tcp_connect_count_proven": False}

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.stopped.set()
        with self.lock:
            streams = list(self.sockets)
        for stream in streams:
            try:
                stream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                stream.close()
            except OSError:
                pass
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        deadline = time.monotonic() + 3
        while self.snapshot()["active_handlers"] and time.monotonic() < deadline:
            time.sleep(.02)


def _failure_diagnostics(data):
    subtype = data.get("subtype")
    result = {"result_subtype": subtype if isinstance(subtype, str) and subtype in _SUBTYPES else "unclassified",
              "reported_http_codes": [], "error_types": [], "error_codes": [],
              "http_status_observed_on_wire": False}
    if data.get("is_error") is not True:
        return result
    message = data.get("result")
    message = message[:131072] if isinstance(message, str) else ""
    capacity = re.search(r"(?i)\b(?:you(?:'|’)ve hit your limit|out of extra usage|"
                         r"rate[ _-]?limit(?:ed| exceeded| error)?|insufficient[ _-]quota|quota exceeded)\b", message)
    result['capacity_message_hint'] = capacity is not None
    explicit = re.findall(r"(?i)(?:API Error:\s*|HTTP(?: Error)?[: ]+)([1-5][0-9]{2})(?=[\s:{]|$)", message)
    plain = re.findall(r"(?im)(?:^|\n)\s*(?:Error:\s*)?([45][0-9]{2})(?=[\s:{]|$)", message)
    result["reported_http_codes"] = sorted({int(value) for value in explicit + plain})[:8]
    types, codes = set(), set()
    decoder = json.JSONDecoder()
    for match in list(re.finditer(r"\{", message))[:8]:
        try:
            item, _ = decoder.raw_decode(message[match.start():])
        except (ValueError, RecursionError):
            continue
        if not isinstance(item, dict):
            continue
        error = item.get("error")
        if not isinstance(error, dict) and isinstance(item.get("response"), dict):
            error = item["response"].get("error")
        if not isinstance(error, dict):
            continue
        if isinstance(error.get("type"), str) and error["type"] in _ERROR_TYPES:
            types.add(error["type"])
        if isinstance(error.get("code"), str) and error["code"] in _ERROR_CODES:
            codes.add(error["code"])
    result["error_types"], result["error_codes"] = sorted(types), sorted(codes)
    return result


def _summarize_cli_output(exit_code, timed_out, stdout, stderr):
    result = {"exit_code": exit_code if type(exit_code) is int else None, "timed_out": bool(timed_out),
              "stdout_bytes": len(stdout), "stderr_bytes": len(stderr), "semantic_success": False,
              "num_turns": None, "usage": {}, "category": "cli_task_failure"}
    if len(stdout) > MAX_CLI_OUTPUT_BYTES or len(stderr) > MAX_CLI_OUTPUT_BYTES:
        result["category"] = "cli_output_limit"
        return result
    try:
        data = json.loads(stdout)
        if not isinstance(data, dict):
            return result
        usage = data.get("usage") or {}
        if not isinstance(usage, dict):
            usage = {}
        result["usage"] = {name: value for name, value in usage.items() if name in {
            "input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"}
            and type(value) is int and 0 <= value <= 10**12}
        result["num_turns"] = data.get("num_turns") if type(data.get("num_turns")) is int else None
        output = result["usage"].get("output_tokens")
        result["semantic_success"] = (exit_code == 0 and not timed_out and data.get("type") == "result"
                                      and data.get("subtype") == "success" and data.get("is_error") is False
                                      and isinstance(data.get("result"), str) and data["result"].strip() == REPLY
                                      and result["num_turns"] == 1 and type(output) is int and 0 <= output <= 256)
        result["category"] = "cli_task_success" if result["semantic_success"] else "cli_task_failure"
        diagnostics = result["failure_diagnostics"] = _failure_diagnostics(data)
        if not result["semantic_success"] and data.get("is_error") is True:
            codes, types = set(diagnostics["error_codes"]), set(diagnostics["error_types"])
            statuses = set(diagnostics["reported_http_codes"])
            if (codes & {"insufficient_quota", "quota_exceeded", "rate_limit_exceeded", "too_many_requests"}
                    or types & _CAPACITY_TYPES or 429 in statuses or diagnostics.get('capacity_message_hint') is True):
                result["category"] = "reported_capacity_failure"
            elif "invalid_api_key" in codes or "authentication_error" in types or 401 in statuses:
                result["category"] = "reported_authentication_failure"
            elif codes & {"model_not_found", "invalid_model", "unsupported_model"}:
                result["category"] = "reported_model_rejection"
            elif codes & {"unsupported_client", "client_not_supported"}:
                result["category"] = "reported_client_restriction"
            elif diagnostics["result_subtype"] == "error_max_turns":
                result["category"] = "cli_max_turns_exhausted"
            elif statuses or types or codes:
                result["category"] = "reported_api_failure"
    except (ValueError, TypeError, AttributeError, RecursionError):
        result["category"] = "cli_output_not_json"
    return result


def _environment(directory):
    environment = {key: value for key, value in os.environ.items() if key.upper() in _OS_ENV}
    location = str(directory)
    environment.update(
        HOME=location, USERPROFILE=location, APPDATA=location, LOCALAPPDATA=location,
        CLAUDE_CONFIG_DIR=str(directory / "claude-config"), DISABLE_TELEMETRY="1",
        DISABLE_ERROR_REPORTING="1", DISABLE_AUTOUPDATER="1",
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY="1",
        CLAUDE_CODE_DISABLE_TITLE_GENERATION="1", CLAUDE_CODE_DISABLE_BACKGROUND_TASKS="1",
        CLAUDE_CODE_MAX_OUTPUT_TOKENS="256", MAX_THINKING_TOKENS="0", CLAUDE_CODE_MAX_RETRIES="0",
        CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK='1', CLAUDE_CODE_NONSTREAMING_TIMEOUT_RETRIES='0',
        CLAUDE_CODE_NO_MODEL_FALLBACK='1', CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK='1',
        CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK='1', CLAUDE_CODE_DISABLE_REFUSAL_RETRY='1')
    for name in _PROXY_ENV:
        environment[name] = "http://127.0.0.1:1"
    environment["NO_PROXY"] = environment["no_proxy"] = ""
    return environment


def _collect_output(process):
    buffers = [bytearray(), bytearray()]
    limit = threading.Event()
    read_error = threading.Event()

    def read(stream, target):
        try:
            while True:
                block = stream.read(65536)
                if not block:
                    break
                if len(target) + len(block) > MAX_CLI_OUTPUT_BYTES:
                    target.extend(block[:MAX_CLI_OUTPUT_BYTES - len(target)])
                    limit.set()
                    process.kill()
                    break
                target.extend(block)
        except (OSError, ValueError):
            read_error.set()
        finally:
            stream.close()

    threads = [threading.Thread(target=read, args=(stream, target), daemon=True)
               for stream, target in zip((process.stdout, process.stderr), buffers)]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        try:
            process.wait(timeout=CLI_TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            process.wait(timeout=5)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=3)
    return (bytes(buffers[0]), bytes(buffers[1]), timed_out, limit.is_set(),
            not read_error.is_set() and all(not t.is_alive() for t in threads))


def _run_cli(binary, directory, base_url, key, proxy_url, model, *, loopback=False, auth_mode='api-key'):
    if auth_mode not in ('api-key', 'bearer'):
        raise _Rejected('unsupported_auth_mode')
    parsed = urllib.parse.urlsplit(base_url)
    try:
        local = (parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
                 and parsed.port is not None and parsed.path in ("", "/"))
        valid = (not parsed.query and not parsed.fragment and parsed.username is None
                 and parsed.password is None and ((loopback and local) or
                     (not loopback and parsed.scheme == "https" and parsed.port in (None, 443)
                      and parsed.path in ("", "/"))))
    except ValueError:
        valid = False
    if not valid:
        raise _Rejected("cli_endpoint_rejected")
    if not loopback:
        proxy = urllib.parse.urlsplit(proxy_url or "")
        if (proxy.scheme != "http" or proxy.hostname != "127.0.0.1" or proxy.port is None
                or proxy.username is not None or proxy.password is not None
                or proxy.path or proxy.query or proxy.fragment):
            raise _Rejected("strict_local_proxy_required")
    if _sha256_file(binary) not in SUPPORTED_CLIENTS:
        raise _Rejected("unmeasured_client_binary")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    settings, mcp = directory / "settings.json", directory / "mcp.json"
    settings.write_text(json.dumps({"disableAllHooks": True, "enabledPlugins": {},
                                   "permissions": {"defaultMode": "dontAsk"}}), encoding="utf-8")
    mcp.write_text('{"mcpServers":{}}', encoding="utf-8")
    environment = _environment(directory)
    environment.update(ANTHROPIC_BASE_URL=base_url)
    environment['ANTHROPIC_AUTH_TOKEN' if auth_mode == 'bearer' else 'ANTHROPIC_API_KEY'] = key
    for name in _PROXY_ENV:
        environment[name] = proxy_url or "http://127.0.0.1:1"
    environment["NO_PROXY"] = environment["no_proxy"] = "127.0.0.1,localhost" if loopback else ""
    args = [str(binary), "--bare", "--print", "--model", model, "--tools", "", "--mcp-config", str(mcp),
            "--strict-mcp-config", "--setting-sources", "", "--settings", str(settings),
            "--disable-slash-commands", "--no-session-persistence", "--permission-mode", "dontAsk",
            "--max-turns", "1", "--output-format", "json", _PROMPT]
    process = None
    try:
        process = subprocess.Popen(args, cwd=directory, env=environment, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        stdout, stderr, timed_out, exceeded, drained = _collect_output(process)
        result = _summarize_cli_output(process.returncode, timed_out, stdout, stderr)
        if exceeded or not drained:
            result.update(category="cli_output_limit", semantic_success=False)
        result.update(process_stopped=process.poll() is not None, output_readers_stopped=drained,
                      max_turns_argument=1, max_output_tokens_environment=256, max_retries_environment=0)
        return result
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def _private_configuration(document, *, port, proxy_url, local_key, directory):
    result = deepcopy(document)
    entry = result["claude-api-key"][0]
    for section in tuple(result):
        if _other_credential_root(section) or section in _DROPPED_GLOBALS:
            result.pop(section, None)
    result["claude-api-key"] = [entry]
    entry["proxy-url"] = proxy_url
    result.update(host="127.0.0.1", port=port, **{"api-keys": [local_key],
        "auth-dir": str(directory / "cpa-auth"), "proxy-url": "direct",
        "debug": False, "request-log": False, "logging-to-file": False,
        "usage-statistics-enabled": False, "discovery": {"enabled": False},
        "plugins": {"enabled": False, "dir": str(directory / "cpa-plugins"), "configs": {},
                    "store-sources": [], "store-auth": []},
        "remote-management": {"allow-remote": False, "secret-key": "", "disable-control-panel": True,
                              "disable-automatic-panel-updates": True}})
    # These fields affect only the private local listener, never the upstream.
    result.pop("tls", None)
    result.pop("pprof", None)
    return result


@contextmanager
def _cpa_process(binary, configuration, directory, port, *, expected_sha, receipt):
    process = None
    receipt.update(started=False, stopped=True)
    try:
        if _sha256_file(binary) != expected_sha:
            raise _Rejected("runtime_hash_mismatch")
        environment = _environment(directory)
        environment["NO_PROXY"] = environment["no_proxy"] = "127.0.0.1,localhost"
        process = subprocess.Popen([str(binary), "-config", str(configuration), "-local-model"],
                                   cwd=directory, env=environment, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        receipt.update(started=True, stopped=False)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise _Rejected("cpa_startup_failed")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise _Rejected("cpa_readiness_timeout")
        yield
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        receipt["stopped"] = process is None or process.poll() is not None


def _boundary_ok(value):
    return (value.get("allowed_tunnels") == 1 and value.get("upstream_connect_attempts") == 1
            and value.get("rejected_requests") == 0 and value.get("active_handlers") == 0
            and value.get("client_to_upstream_bytes", 0) > 0 and value.get("upstream_to_client_bytes", 0) > 0
            and not value.get("byte_budget_exceeded") and not value.get("tunnel_timeout"))


def verify_claude_pair(*, endpoint: str, key: str, model: str, candidate_document: dict,
                      runtime_binary: Path, runtime_sha256: str, client_binary: Path, enabled: bool,
                      denied_hosts=(), offline=False, dry_run=False, auth_mode='api-key') -> dict:
    """Run one direct leg, then one CPA leg only after qualified direct success.

    candidate_document must already have passed the caller's actual-runtime
    schema validation. This function independently binds the account and
    refuses unsupported transport/policy combinations before dispatch.
    """
    report = {
        "category": "skipped", "reason": "disabled", "complete": False, "equivalent_basic_task": False,
        "checks": {"direct_task": False, "cpa_task": False, "bounded_transport": False, "cleanup": True},
        "attempts": {"direct": 0, "cpa": 0}, "cleanup": {"private_temp_removed": True, "processes_stopped": True},
        "verification_kind": "native_cli_basic_task_pair",
        "raw_requests_byte_identical_proven": False, "full_process_network_observed": False,
        "encrypted_http_request_count_proven": False, "physical_tcp_connect_count_proven": False,
        "raw_cli_output_persisted": False, "automatic_retries": 0,
        "max_tunnels_per_leg": 1, "max_turns": 1, "max_output_tokens": 256,
        "complete_feature_equivalence_proven": False,
        "transport_boundary": "strict_connect_pair", "native_proxy_budget": None,
    }
    if enabled is not True or offline or dry_run:
        report["reason"] = "offline" if offline else "dry_run" if dry_run else "disabled"
        return report
    try:
        if auth_mode not in ('api-key', 'bearer'):
            raise _Rejected('unsupported_auth_mode')
        host, path = _endpoint(endpoint)
        if _blocked(host, denied_hosts):
            report["reason"] = "denied_host"
            return report
        if path not in ("", "/"):
            raise _Rejected("unsupported_endpoint_path")
        route = _validate_candidate(candidate_document, endpoint, key, model)
        if route.mode != 'direct' and _blocked(route.host, denied_hosts):
            report['reason'] = 'denied_host'
            return report
        client_digest = _sha256_file(client_binary)
        if client_digest not in SUPPORTED_CLIENTS:
            raise _Rejected("unmeasured_client_binary")
        if (not isinstance(runtime_sha256, str) or not re.fullmatch("[a-f0-9]{64}", runtime_sha256)
                or _sha256_file(runtime_binary) != runtime_sha256):
            raise _Rejected("runtime_hash_mismatch")
        if route.mode != 'direct':
            if NATIVE_PROXY_RUNTIMES.get(runtime_sha256) != NATIVE_PROXY_CONTRACT:
                raise _Rejected('unverified_native_proxy_runtime')
            if candidate_document['claude-api-key'][0].get('fingerprint-profile') != 'claude-code-cli':
                raise _Rejected('unsupported_native_proxy_profile')
            _local_gate_type()
    except _Rejected as exc:
        report.update(category="unsupported", reason=str(exc))
        return report
    except Exception:
        report.update(category="unsupported", reason="preflight_failed")
        return report
    report.update(client_version=SUPPORTED_CLIENTS[client_digest], client_sha256=client_digest,
                  runtime_sha256=runtime_sha256, category="direct_transport_or_api_failure", reason="transport_failed")
    temporary, direct_proxy, cpa_proxy, local_gate = None, None, None, None
    receipt = {"started": False, "stopped": True}
    phase = "direct"
    try:
        with tempfile.TemporaryDirectory(prefix="cpa_client_compatibility_") as private:
            temporary = Path(private)
            with _StrictConnectProxy(host=host, route=route) as direct_proxy:
                report["attempts"]["direct"] = 1
                report["direct"] = _run_cli(client_binary, temporary / "direct", "https://" + host,
                                            key, direct_proxy.url, model, auth_mode=auth_mode)
            report["direct_tunnel"] = direct_proxy.snapshot()
            report["checks"]["direct_task"] = report["direct"].get("semantic_success") is True
            if not report["checks"]["direct_task"] or not _boundary_ok(report["direct_tunnel"]):
                categories = {"reported_capacity_failure": "direct_capacity_failure",
                              "reported_authentication_failure": "direct_authentication_failure",
                              "reported_model_rejection": "direct_model_rejection",
                              "reported_client_restriction": "direct_client_restriction"}
                report["category"] = categories.get(report["direct"].get("category"), "direct_transport_or_api_failure")
                report["reason"] = "direct_not_qualified"
            else:
                phase = "cpa"
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    port = listener.getsockname()[1]
                local_key = secrets.token_urlsafe(32)
                (temporary / "cpa-auth").mkdir()

                def run_cpa(proxy_url, *, guarded=False):
                    nonlocal local_gate
                    document = _private_configuration(candidate_document, port=port, proxy_url=proxy_url,
                                                      local_key=local_key, directory=temporary)
                    configuration = temporary / "config.private.yaml"
                    configuration.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
                    time.sleep(3)
                    with _cpa_process(runtime_binary, configuration, temporary, port,
                                      expected_sha=runtime_sha256, receipt=receipt):
                        if guarded:
                            with _local_gate_type()(backend_port=port, model=model, local_key=local_key,
                                                   auth_mode=auth_mode) as local_gate:
                                report['attempts']['cpa'] = 1
                                report['cpa'] = _run_cli(client_binary, temporary / 'cpa', local_gate.url,
                                    local_key, None, model, loopback=True, auth_mode=auth_mode)
                        else:
                            report["attempts"]["cpa"] = 1
                            report["cpa"] = _run_cli(client_binary, temporary / "cpa", "http://127.0.0.1:" + str(port),
                                                     local_key, None, model, loopback=True, auth_mode=auth_mode)

                if route.mode == 'direct':
                    with _StrictConnectProxy(host=host) as cpa_proxy:
                        run_cpa(cpa_proxy.url)
                    report["cpa_tunnel"] = cpa_proxy.snapshot()
                    cpa_bounded = _boundary_ok(report['cpa_tunnel'])
                else:
                    report['transport_boundary'] = 'reference_guard_native_cpa'
                    run_cpa(route.raw_uri, guarded=True)
                    report['native_proxy_budget'] = _native_proxy_budget(local_gate.snapshot(), route.mode, runtime_sha256)
                    cpa_bounded = _native_proxy_budget_ok(report['native_proxy_budget'], runtime_sha256)
                report["checks"]["cpa_task"] = report["cpa"].get("semantic_success") is True
                report["checks"]["bounded_transport"] = (_boundary_ok(report["direct_tunnel"])
                                                          and cpa_bounded)
                report.update(category="cpa_mismatch", reason="cpa_not_qualified")
    except Exception:
        report.update(category="cpa_mismatch" if phase == "cpa" else "direct_transport_or_api_failure",
                      reason="transport_failed")
    finally:
        if direct_proxy is not None:
            report["direct_tunnel"] = direct_proxy.snapshot()
        if cpa_proxy is not None:
            report["cpa_tunnel"] = cpa_proxy.snapshot()
        if local_gate is not None:
            report['native_proxy_budget'] = _native_proxy_budget(local_gate.snapshot(), route.mode, runtime_sha256)
        # An attempted CLI call which raised without a stop receipt is
        # conservatively unconfirmed, even when no result summary was returned.
        stopped = receipt["stopped"] and all(
            report.get(leg, {}).get("process_stopped") is True
            and report.get(leg, {}).get("output_readers_stopped", True) is True
            for leg in ("direct", "cpa") if report["attempts"][leg])
        report["cleanup"] = {"private_temp_removed": temporary is None or not temporary.exists(),
                             "processes_stopped": stopped,
                             "cpa_process_started": receipt["started"]}
        report["checks"]["cleanup"] = (report["cleanup"]["private_temp_removed"] and stopped
                                      and all(value.get("active_handlers", 0) == 0 for value in (
                                          report.get("direct_tunnel", {}), report.get("cpa_tunnel", {})))
                                      and (local_gate is None or (local_gate.snapshot().get('active_handlers') == 0
                                                                 and not local_gate.snapshot().get('unclean'))))
        report["complete"] = all(value is True for value in report["checks"].values())
        report["equivalent_basic_task"] = report["complete"]
        if report["complete"]:
            report.update(category="equivalent_basic_task", reason="basic_task_predicates_matched")
    return report
