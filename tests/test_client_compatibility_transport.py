"""Finite client verification uses synthetic data and loopback peers only."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import hashlib
import io
import json
import os
import subprocess
from pathlib import Path
import socket
import tempfile
import threading
import unittest
import sys
from unittest.mock import patch

import client_compatibility_transport as transport


KEY = "synthetic-upstream-secret"
MODEL = "gpt-6.1-sol"


def candidate():
    return {"request-retry": 0, "proxy-url": "direct", "payload": {"filter": []},
            "claude-api-key": [{"api-key": KEY, "base-url": "https://anyrouter.top",
                                "request-retry": 0, "native-messages": True,
                                "models": [{"name": MODEL, "alias": ""}],
                                "cloak": {"mode": "always"}, "fingerprint-profile": "claude-code-cli"}]}


def success():
    return {"semantic_success": True, "category": "cli_task_success", "process_stopped": True,
            "num_turns": 1, "usage": {"output_tokens": 1}}


def boundary():
    return {"allowed_tunnels": 1, "upstream_connect_attempts": 1, "rejected_requests": 0,
            "active_handlers": 0, "client_to_upstream_bytes": 10, "upstream_to_client_bytes": 11,
            "byte_budget_exceeded": False, "tunnel_timeout": False}


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.client, self.runtime = self.root / "client.exe", self.root / "runtime.exe"
        self.client.write_bytes(b"synthetic-client")
        self.runtime.write_bytes(b"synthetic-runtime")
        self.client_sha = hashlib.sha256(self.client.read_bytes()).hexdigest()
        self.runtime_sha = hashlib.sha256(self.runtime.read_bytes()).hexdigest()
        self.kwargs = dict(endpoint="https://anyrouter.top", key=KEY, model=MODEL,
                           candidate_document=candidate(), runtime_binary=self.runtime,
                           runtime_sha256=self.runtime_sha, client_binary=self.client, enabled=True)
        self.clients = patch.dict(transport.SUPPORTED_CLIENTS, {self.client_sha: "2.1.312"}, clear=True)
        self.clients.start()
        self.addCleanup(self.clients.stop)
        self.addCleanup(self.directory.cleanup)

    def call(self, **overrides):
        return transport.verify_claude_pair(**{**self.kwargs, **overrides})

    def assert_no_dispatch(self, **overrides):
        with patch.object(transport, "_run_cli", side_effect=AssertionError("must not dispatch")):
            result = self.call(**overrides)
        self.assertEqual(result["attempts"], {"direct": 0, "cpa": 0})
        self.assertFalse(result["equivalent_basic_task"])
        return result

    def test_disabled_offline_and_preview_precede_binary_reads_and_temporaries(self):
        for flags in ({"enabled": False}, {"offline": True}, {"dry_run": True}):
            with self.subTest(flags=flags), patch.object(transport, "_sha256_file", side_effect=AssertionError("no file reads")), patch.object(transport.tempfile, "TemporaryDirectory", side_effect=AssertionError("no setup")):
                self.assertEqual(self.assert_no_dispatch(**flags)["category"], "skipped")

    def test_case_insensitive_exclusions_and_alternate_auth_are_rejected(self):
        for field, value in (("excluded-models", [" GPT-* "]),
                             ("headers", {"X-API-Key": "synthetic-different-account"}),
                             ("native-header-defaults", {"Authorization": "Bearer synthetic-different-account"})):
            with self.subTest(field=field):
                document = candidate()
                document['claude-api-key'][0][field] = value
                result = self.assert_no_dispatch(candidate_document=document)
                self.assertEqual(result['category'], 'unsupported')

    def test_isolated_source_load_reaches_deny_policy(self):
        script = """import importlib.util,sys
p=sys.argv[1]
spec=importlib.util.spec_from_file_location('client_compatibility_transport',p)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
assert m._blocked('a.jianzhile.vip', ())
assert m._blocked('fixture.invalid', ('fixture.invalid:443',))
print('isolated_deny_passed')
"""
        result = subprocess.run([sys.executable, '-I', '-c', script, str(Path(transport.__file__))],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('isolated_deny_passed', result.stdout)

    def test_cli_capacity_message_only_exports_fixed_hint(self):
        data = {'is_error': True, 'type': 'result', 'subtype': 'success', 'num_turns': 1,
                'usage': {'output_tokens': 0},
                'result': "You've hit your limit · resets at synthetic-private-time"}
        result = transport._summarize_cli_output(1, False, json.dumps(data).encode(), b'')
        self.assertEqual(result['category'], 'reported_capacity_failure')
        self.assertNotIn('synthetic-private-time', json.dumps(result))

    def test_prefixed_http_error_status_is_a_reported_hint_only(self):
        value={'type':'result','subtype':'success','is_error':True,'num_turns':1,
               'result':'prefix: API Error: 401 synthetic-only','usage':{'output_tokens':0}}
        result=transport._summarize_cli_output(1,False,json.dumps(value).encode(),b'')
        self.assertEqual(result['category'],'reported_authentication_failure')
        self.assertEqual(result['failure_diagnostics']['reported_http_codes'],[401])
        self.assertFalse(result['failure_diagnostics']['http_status_observed_on_wire'])

    def test_reference_environment_disables_all_measured_automatic_fallbacks(self):
        env=transport._environment(self.root)
        for key in ('CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK','CLAUDE_CODE_NO_MODEL_FALLBACK',
                    'CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK','CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK',
                    'CLAUDE_CODE_DISABLE_REFUSAL_RETRY'):
            self.assertEqual(env.get(key),'1')

    def test_native_stream_path_preserves_configured_bootstrap_policy(self):
        document = candidate()
        document['streaming'] = {'bootstrap-retries': 1}
        transport._validate_candidate(document, 'https://anyrouter.top', KEY, MODEL)

    def test_permanent_denied_hosts_and_subdomains_precede_binary_reads(self):
        for host in ("jianzhile.vip", "a.jianzhile.vip", "api.facai.cloudns.org",
                     "sub.api.facai.cloudns.org", "motomoto.lol", "sub.motomoto.lol"):
            with self.subTest(host=host), patch.object(transport, "_sha256_file", side_effect=AssertionError("no reads")):
                result = self.assert_no_dispatch(endpoint="https://" + host)
                self.assertEqual(result["reason"], "denied_host")

    def test_additional_probe_deny_is_enforced(self):
        import probe
        with patch.object(probe, "PROBE_DENY_EXTRA", {"anyrouter.top"}):
            self.assertEqual(self.assert_no_dispatch()["reason"], "denied_host")
        self.assertEqual(self.assert_no_dispatch(denied_hosts=("anyrouter.top",))["reason"], "denied_host")

    def test_endpoint_ambiguities_and_paths_are_not_rewritten(self):
        for endpoint in ("http://anyrouter.top", "https://anyrouter.top:444", "https://user@anyrouter.top",
                         "https://anyrouter.top/path", "https://anyrouter.top/v1",
                         "https://anyrouter.top?token=private", "https://anyrouter.top#private",
                         "https://anyrouter.top\\private", "https://anyrouter.top."):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(self.assert_no_dispatch(endpoint=endpoint)["category"], "unsupported")

    def test_unknown_or_tampered_binaries_have_no_traffic(self):
        self.client.write_bytes(b"other-client")
        self.assertEqual(self.assert_no_dispatch()["reason"], "unmeasured_client_binary")
        self.client.write_bytes(b"synthetic-client")
        self.runtime.write_bytes(b"other-runtime")
        self.assertEqual(self.assert_no_dispatch()["reason"], "runtime_hash_mismatch")

    def test_exact_credential_endpoint_and_single_account_are_required(self):
        for change in ("key", "url", "extra", "no-native"):
            doc = candidate()
            entry = doc["claude-api-key"][0]
            if change == "key": entry["api-key"] = "different-secret"
            if change == "url": entry["base-url"] = "https://agentrouter.org"
            if change == "extra": doc["claude-api-key"].append(copy.deepcopy(entry))
            if change == "no-native": entry["native-messages"] = False
            with self.subTest(change=change):
                self.assertEqual(self.assert_no_dispatch(candidate_document=doc)["category"], "unsupported")

    def test_unsupported_proxy_retry_prefix_and_alias_never_dispatch(self):
        variants = []
        for section in ("global", "entry"):
            for field, value in (("proxy-url", "http://proxy-secret.invalid:1234"), ("request-retry", 1),
                                 ("request-retry", None), ("request-retry", False)):
                d = candidate()
                (d if section == "global" else d["claude-api-key"][0])[field] = value
                variants.append(d)
            d = candidate()
            (d if section == "global" else d["claude-api-key"][0]).pop("request-retry")
            variants.append(d)
        for field, value in (("prefix", "private"), ("models", [{"name": "other", "alias": MODEL}]),
                             ("excluded-models", [MODEL]), ("disabled", True)):
            d = candidate(); d["claude-api-key"][0][field] = value; variants.append(d)
        for d in variants:
            self.assertEqual(self.assert_no_dispatch(candidate_document=d)["category"], "unsupported")

    def test_stream_bootstrap_retry_policy_is_not_silently_disabled(self):
        d = candidate(); d["streaming"] = {"bootstrap-retries": 2}
        transport._validate_candidate(d, 'https://anyrouter.top', KEY, MODEL)
        self.assertEqual(d['streaming'], {'bootstrap-retries': 2})
        d['streaming']['bootstrap-retries'] = -1
        self.assertEqual(self.assert_no_dispatch(candidate_document=d)["reason"], "unsupported_retry_policy")

    def test_private_config_keeps_upstream_policy_and_removes_other_credentials(self):
        d = candidate()
        d.update({"codex-api-key": [{"api-key": "other"}], "openai-compatibility": [{"api-key": "third"}]})
        d["claude-api-key"][0].update({"headers": {"custom": "private-header"},
                                     "request-scoped-errors": [{"status-code": 400, "action": "return"}]})
        original = copy.deepcopy(d)
        out = transport._private_configuration(d, port=12345, proxy_url="http://127.0.0.1:23456",
                                               local_key="synthetic-local-key", directory=self.root)
        self.assertEqual(d, original)
        self.assertNotIn("codex-api-key", out)
        self.assertNotIn("openai-compatibility", out)
        self.assertEqual(out["api-keys"], ["synthetic-local-key"])
        for field in ("headers", "request-scoped-errors", "models", "cloak", "fingerprint-profile"):
            self.assertEqual(out["claude-api-key"][0][field], d["claude-api-key"][0][field])
        self.assertEqual(out["payload"], d["payload"])
        self.assertEqual(out["claude-api-key"][0]["api-key"], KEY)
        self.assertEqual(out["claude-api-key"][0]["proxy-url"], "http://127.0.0.1:23456")
        self.assertFalse(out["logging-to-file"])

    def test_private_clone_removes_dynamic_provider_and_plugin_credentials(self):
        d = candidate()
        private = "synthetic-other-provider-secret"
        for name in ("interactions-api-key", "meta-api-key", "xai-api-key", "future-api-key",
                     "future-compatibility", "oauth-credentials"):
            d[name] = [{"api-key": private}]
        d.update({"plugins": {"enabled": True, "dir": private, "store-auth": [{"token": private}]},
                  "ampcode": {"upstream-api-key": private}, "github-token": private,
                  "plugin-dir": private, "debug-config": {"url": private}})
        original = copy.deepcopy(d)
        out = transport._private_configuration(d, port=12345, proxy_url="http://127.0.0.1:23456",
                                               local_key="synthetic-local-key", directory=self.root)
        self.assertEqual(d, original)
        self.assertNotIn(private, json.dumps(out))
        self.assertFalse(out["plugins"]["enabled"])
        self.assertEqual(out["plugins"]["dir"], str(self.root / "cpa-plugins"))
        self.assertEqual(out["auth-dir"], str(self.root / "cpa-auth"))

    def test_unknown_global_integration_is_unsupported_before_any_dispatch(self):
        d = candidate(); d["future-webhook"] = {"endpoint": "https://private.invalid"}
        result = self.assert_no_dispatch(candidate_document=d)
        self.assertEqual(result["reason"], "unsupported_global_integration")

    def test_active_plugin_interceptors_are_not_dropped_for_a_successful_pair(self):
        document=candidate()
        document['plugins']={'enabled':True,'configs':{'rewrite':{'enabled':True}}}
        self.assertEqual(self.assert_no_dispatch(candidate_document=document)['reason'],'unsupported_active_plugins')
        document['plugins']['enabled']=False
        transport._validate_candidate(document,'https://anyrouter.top',KEY,MODEL)

    def fake_pair(self, direct, via=None, direct_boundary=None):
        owners = []
        class Proxy:
            def __init__(inner, **kwargs):
                inner.url = "http://127.0.0.1:23456"
                inner.index = len(owners)
                owners.append(inner)
            def __enter__(inner): return inner
            def __exit__(inner, *args): pass
            def snapshot(inner):
                return direct_boundary if inner.index == 0 and direct_boundary is not None else boundary()
        @contextmanager
        def cpa(*args, receipt, **kwargs):
            receipt.update(started=True, stopped=False)
            try: yield
            finally: receipt["stopped"] = True
        results = [direct] + ([] if via is None else [via])
        with patch.object(transport, "_StrictConnectProxy", Proxy), patch.object(transport, "_run_cli", side_effect=results) as run, patch.object(transport, "_cpa_process", cpa):
            value = self.call()
            self.last_auth_modes = [call.kwargs.get('auth_mode') for call in run.call_args_list]
        return value, run.call_count

    def test_direct_capacity_failure_skips_cpa_and_applies_nothing(self):
        direct = {**success(), "semantic_success": False, "category": "reported_capacity_failure"}
        result, count = self.fake_pair(direct)
        self.assertEqual(count, 1)
        self.assertEqual(result["category"], "direct_capacity_failure")
        self.assertEqual(result["attempts"], {"direct": 1, "cpa": 0})
        self.assertTrue(result["cleanup"]["private_temp_removed"])
        self.assertTrue(result["cleanup"]["processes_stopped"])

    def test_direct_boundary_failure_also_skips_cpa(self):
        result, count = self.fake_pair(success(), direct_boundary={**boundary(), "rejected_requests": 1})
        self.assertEqual(count, 1)
        self.assertEqual(result["category"], "direct_transport_or_api_failure")

    def test_pair_semantics_never_claims_byte_identity_or_packet_observation(self):
        result, count = self.fake_pair(success(), success())
        self.assertEqual(count, 2)
        self.assertEqual(result["category"], "equivalent_basic_task")
        self.assertTrue(result["equivalent_basic_task"])
        self.assertIs(result["complete"], True)
        self.assertEqual(result["checks"], {"direct_task": True, "cpa_task": True,
                                           "bounded_transport": True, "cleanup": True})
        self.assertFalse(result["raw_requests_byte_identical_proven"])
        self.assertFalse(result["full_process_network_observed"])
        self.assertFalse(result["encrypted_http_request_count_proven"])
        self.assertEqual(result["attempts"], {"direct": 1, "cpa": 1})
        self.assertTrue(result["cleanup"]["private_temp_removed"])
        self.assertTrue(result["cleanup"]["processes_stopped"])

    def test_bearer_client_mode_is_identical_for_direct_and_cpa(self):
        self.kwargs['auth_mode'] = 'bearer'
        result, count = self.fake_pair(success(), success())
        self.assertTrue(result['complete'])
        self.assertEqual(self.last_auth_modes, ['bearer', 'bearer'])
        self.assertEqual(count, 2)
        invalid = self.assert_no_dispatch(auth_mode='automatic-fallback')
        self.assertEqual(invalid['reason'], 'unsupported_auth_mode')

    def test_cpa_failure_is_a_mismatch_without_retry_or_raw_error(self):
        failure = {**success(), "semantic_success": False, "category": "reported_api_failure"}
        result, count = self.fake_pair(success(), failure)
        self.assertEqual(count, 2)
        self.assertEqual(result["category"], "cpa_mismatch")
        self.assertNotIn(KEY, json.dumps(result))
        self.assertNotIn("synthetic-local-key", json.dumps(result))

    def test_dispatched_cli_without_a_stop_receipt_cannot_claim_cleanup(self):
        result, count = self.fake_pair(OSError(KEY))
        self.assertEqual(count, 1)
        self.assertFalse(result["cleanup"]["processes_stopped"])
        self.assertFalse(result["checks"]["cleanup"])
        self.assertFalse(result["complete"])
        self.assertNotIn(KEY, json.dumps(result))

    def test_transport_errors_are_fixed_labels_and_no_secret_exception_escape(self):
        with patch.object(transport, "_StrictConnectProxy", side_effect=OSError(KEY)):
            result = self.call()
        self.assertNotIn(KEY, json.dumps(result))
        self.assertEqual(result["category"], "direct_transport_or_api_failure")
        self.assertTrue(result["cleanup"]["private_temp_removed"])


class DiagnosticsTests(unittest.TestCase):
    def result(self, message, *, is_error=True):
        return json.dumps({"type": "result", "subtype": "error_during_execution" if is_error else "success",
                           "is_error": is_error, "result": message, "num_turns": 1,
                           "usage": {"output_tokens": 0}}).encode()

    def test_fixed_error_enums_and_status_hints_survive_without_error_text(self):
        for status, kind, code, category in (
            (401, "authentication_error", "invalid_api_key", "reported_authentication_failure"),
            (429, "rate_limit_error", "insufficient_quota", "reported_capacity_failure"),
            (403, "permission_error", "unsupported_client", "reported_client_restriction"),
            (404, "not_found_error", "model_not_found", "reported_model_rejection")):
            raw = self.result("API Error: " + str(status) + " " + json.dumps({"error": {
                "type": kind, "code": code, "message": KEY}}))
            value = transport._summarize_cli_output(1, False, raw, KEY.encode())
            self.assertEqual(value["category"], category)
            self.assertFalse(value["failure_diagnostics"]["http_status_observed_on_wire"])
            self.assertEqual(value["failure_diagnostics"]["reported_http_codes"], [status])
            self.assertNotIn(KEY, json.dumps(value))

    def test_success_looking_error_text_is_not_treated_as_wire_error(self):
        value = transport._summarize_cli_output(0, False, self.result("API Error: 401 {}", is_error=False), b"")
        self.assertEqual(value["failure_diagnostics"]["reported_http_codes"], [])
        self.assertFalse(value["semantic_success"])

    def test_only_exact_reply_one_turn_and_integer_budget_is_success(self):
        data = {"type": "result", "subtype": "success", "is_error": False, "result": transport.REPLY,
                "num_turns": 1, "usage": {"output_tokens": 1}}
        self.assertTrue(transport._summarize_cli_output(0, False, json.dumps(data).encode(), b"")["semantic_success"])
        for field, value in (("num_turns", True), ("num_turns", 2), ("usage", {"output_tokens": 257}),
                             ("usage", {"output_tokens": True}), ("result", "other")):
            changed = {**data, field: value}
            self.assertFalse(transport._summarize_cli_output(0, False, json.dumps(changed).encode(), b"")["semantic_success"])

    def test_arbitrary_json_structures_and_bad_output_cannot_leak(self):
        for raw in (b"[]", b"null", b"not-json", self.result(KEY), self.result(
                'API Error: 422 {"error":{"type":"secret-type","code":"secret-code","message":"' + KEY + '"}}')):
            value = transport._summarize_cli_output(1, False, raw, KEY.encode())
            for secret in (KEY, "secret-type", "secret-code"):
                self.assertNotIn(secret, json.dumps(value))


def connect(proxy, authority, extra=b""):
    s = socket.create_connection(("127.0.0.1", proxy.port), timeout=3)
    s.sendall(("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n").encode() + extra)
    response = b""
    while not response.endswith(b"\r\n\r\n"):
        chunk = s.recv(1)
        if not chunk: break
        response += chunk
    return s, response


class TunnelTests(unittest.TestCase):
    def test_only_exact_authority_and_no_plain_http_can_connect(self):
        with transport._StrictConnectProxy(host="anyrouter.top", connector=lambda: self.fail("not allowed")) as proxy:
            for authority in ("sub.anyrouter.top:443", "anyrouter.top:444", "jianzhile.vip:443",
                              "user@anyrouter.top:443"):
                conn, response = connect(proxy, authority)
                self.assertIn(b"403", response); conn.close()
            conn = socket.create_connection(("127.0.0.1", proxy.port), timeout=3)
            conn.sendall(b"GET http://anyrouter.top/ HTTP/1.1\r\nHost: anyrouter.top\r\n\r\n")
            self.assertIn(b"403", conn.recv(512)); conn.close()
        self.assertEqual(proxy.snapshot()["upstream_connect_attempts"], 0)
        self.assertEqual(proxy.snapshot()["rejected_requests"], 5)
        self.assertEqual(proxy.snapshot()["active_handlers"], 0)

    def test_pipelined_bytes_and_half_close_survive_opaque_relay(self):
        listener = socket.socket(); listener.bind(("127.0.0.1", 0)); listener.listen()
        captured = []
        def peer():
            conn, _ = listener.accept()
            chunks = []
            while True:
                data = conn.recv(1024)
                if not data: break
                chunks.append(data)
            captured.append(b"".join(chunks)); conn.sendall(b"synthetic-reply"); conn.close()
        t = threading.Thread(target=peer); t.start()
        try:
            with transport._StrictConnectProxy(host="anyrouter.top", connector=lambda: socket.create_connection(listener.getsockname(), timeout=3)) as proxy:
                conn, response = connect(proxy, "anyrouter.top:443", b"synthetic-hello")
                self.assertIn(b"200", response)
                conn.shutdown(socket.SHUT_WR)
                self.assertEqual(conn.recv(1024), b"synthetic-reply")
                conn.close()
            t.join(timeout=3)
        finally: listener.close()
        self.assertEqual(captured, [b"synthetic-hello"])
        self.assertEqual(proxy.snapshot()["allowed_tunnels"], 1)
        self.assertEqual(proxy.snapshot()["active_handlers"], 0)

    def test_second_tunnel_has_no_second_upstream_attempt(self):
        peers = []
        def connector():
            a, b = socket.socketpair(); peers.append(b); return a
        try:
            with transport._StrictConnectProxy(host="anyrouter.top", connector=connector) as proxy:
                first, response = connect(proxy, "anyrouter.top:443")
                self.assertIn(b"200", response)
                second, response = connect(proxy, "anyrouter.top:443")
                self.assertIn(b"429", response)
                second.close(); first.close()
            self.assertEqual(proxy.snapshot()["upstream_connect_attempts"], 1)
            self.assertEqual(proxy.snapshot()["rejected_requests"], 1)
        finally:
            for p in peers: p.close()


class ProcessTests(unittest.TestCase):
    def test_isolated_environment_drops_inherited_credentials_and_user_settings(self):
        with patch.dict(os.environ, {"ANTHROPIC_AUTH_TOKEN": KEY, "ANTHROPIC_API_KEY": KEY,
                                     "ANTHROPIC_CUSTOM_HEADERS": KEY, "CLAUDE_CONFIG_DIR": KEY}):
            env = transport._environment(Path("synthetic-private-home"))
        self.assertNotIn(KEY, json.dumps(env))
        self.assertEqual(env["CLAUDE_CODE_MAX_RETRIES"], "0")
        self.assertEqual(env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], "256")
        self.assertEqual(env["MAX_THINKING_TOKENS"], "0")
        self.assertEqual(env["HOME"], "synthetic-private-home")

    def test_cli_argv_and_persisted_settings_contain_no_upstream_secret(self):
        data = json.dumps({"type": "result", "subtype": "success", "is_error": False,
                           "result": transport.REPLY, "num_turns": 1,
                           "usage": {"output_tokens": 1}}).encode()
        class Process:
            stdout, stderr = io.BytesIO(data), io.BytesIO(KEY.encode())
            returncode = 0
            def wait(self, timeout): return 0
            def poll(self): return 0
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(transport, "_sha256_file", return_value=next(iter(transport.SUPPORTED_CLIENTS))), patch.object(transport.subprocess, "Popen", return_value=Process()) as popen:
                result = transport._run_cli(Path("synthetic-client.exe"), Path(folder),
                    "https://anyrouter.top", KEY, "http://127.0.0.1:12345", MODEL)
            args, kwargs = popen.call_args
            self.assertNotIn(KEY, " ".join(args[0]))
            self.assertEqual(kwargs["env"]["ANTHROPIC_API_KEY"], KEY)
            self.assertIn("--bare", args[0])
            self.assertIn("--no-session-persistence", args[0])
            self.assertIn("--strict-mcp-config", args[0])
            self.assertEqual(args[0][args[0].index("--tools") + 1], "")
            self.assertEqual(args[0][args[0].index("--max-turns") + 1], "1")
            self.assertTrue(result["semantic_success"])
            for file in Path(folder).rglob("*"):
                if file.is_file():
                    self.assertNotIn(KEY.encode(), file.read_bytes())
        self.assertNotIn(KEY, json.dumps(result))

    def test_process_timeout_kills_and_drains_without_raw_output(self):
        class Process:
            stdout, stderr = io.BytesIO(b"{}"), io.BytesIO(KEY.encode())
            killed = False
            returncode = 1
            def wait(self, timeout):
                if not self.killed: raise subprocess.TimeoutExpired("synthetic", timeout)
                return 1
            def kill(self): self.killed = True
            def poll(self): return 1 if self.killed else None
        process = Process()
        out, err, timed_out, exceeded, drained = transport._collect_output(process)
        self.assertTrue(process.killed)
        self.assertTrue(timed_out)
        self.assertFalse(exceeded)
        self.assertTrue(drained)
        self.assertNotIn(KEY, json.dumps(transport._summarize_cli_output(1, timed_out, out, err)))

    def test_reader_failure_cannot_attest_complete_output_collection(self):
        class FailingStream(io.BytesIO):
            def read(self, size): raise OSError(KEY)
        class Process:
            stdout, stderr = io.BytesIO(b"{}"), FailingStream()
            returncode = 1
            def wait(self, timeout): return 1
            def poll(self): return 1
        out, err, timed_out, exceeded, drained = transport._collect_output(Process())
        self.assertFalse(drained)

    def test_process_output_is_capped_and_child_killed(self):
        class Process:
            stdout = io.BytesIO(b"x" * (transport.MAX_CLI_OUTPUT_BYTES + 1))
            stderr = io.BytesIO()
            killed = False
            returncode = 1
            def wait(self, timeout): return 1
            def kill(self): self.killed = True
            def poll(self): return 1
        process = Process()
        out, err, timed_out, exceeded, drained = transport._collect_output(process)
        self.assertTrue(process.killed)
        self.assertTrue(exceeded)
        self.assertTrue(drained)
        self.assertLessEqual(len(out), transport.MAX_CLI_OUTPUT_BYTES)
        self.assertLessEqual(len(err), transport.MAX_CLI_OUTPUT_BYTES)

    def test_cpa_readiness_failure_stops_private_process_without_output(self):
        class Process:
            terminated = False
            def poll(self): return 1 if self.terminated else None
            def terminate(self): self.terminated = True
            def wait(self, timeout): return 1
        process, receipt = Process(), {}
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(transport, "_sha256_file", return_value="a" * 64), patch.object(transport.subprocess, "Popen", return_value=process) as popen, patch.object(transport.time, "monotonic", side_effect=[0, 16]):
                with self.assertRaises(transport._Rejected):
                    with transport._cpa_process(Path("synthetic-runtime.exe"), Path(folder) / "config.yaml",
                            Path(folder), 12345, expected_sha="a" * 64, receipt=receipt):
                        self.fail("not ready")
        self.assertTrue(receipt["stopped"])
        self.assertTrue(process.terminated)
        self.assertIs(popen.call_args.kwargs["stdout"], subprocess.DEVNULL)
        self.assertIs(popen.call_args.kwargs["stderr"], subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
