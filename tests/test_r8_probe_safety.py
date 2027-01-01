"""线上检测的安全边界：尊重禁探名单，遇到站点封锁后立即停手。

覆盖的行为：
  1. 自定义禁探名单（global.probe-deny）不因 --no-sites、声明文件读不到而失效；
     名单读不出来时全量检测必须失败关闭，定点检测不得带空名单发请求；
  2. 429 与明确 WAF 403 停止该站；账号权限 403 不跨账号阻断，但不继续对该凭据做身份生成请求；
     身份检测需完成的同凭据对照后，403 / 429 也停止该站后续目标；
  3. 站方返回畸形 HTTP 响应时只算这个目标失败，不让整次生成中止；
  4. --probe-identity 不重复请求同一条线路的模型清单；
  5. 界面勾了「不联网」又选了检测时，运行记录里写明检测未执行；
  6. 客户端配对验证的禁探比对与检测路径用同一套主机归一（含中文域名）。
全部为合成数据。所有传输入口都打了桩，任何真实网络调用都会让测试失败。
"""
from fixture_generation import generate_fixture
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import builtins
import copy
import http.client
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import probe as pm
import site_inventory
import client_compatibility as binding
import client_compatibility_transport as transport

ALLOWED = "allowed.fixture.invalid"
DENIED = "mydenied.fixture.invalid"
SITE = "site.fixture.invalid"
MODELS = {"claude": ["claude-opus-9-1"], "codex": ["gpt-9.1"],
          "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"]}
CONFIG = f"""port: 8317
codex-api-key:
  - api-key: "synthetic-key-keep"
    base-url: "https://{ALLOWED}/v1"
    models:
      - name: "gpt-9.1"
        alias: ""
  - api-key: "synthetic-key-mine"
    base-url: "https://{DENIED}/v1"
    models:
      - name: "gpt-9.1"
        alias: ""
"""
ACCOUNTS = (f"https://{ALLOWED},synthetic-key-keep,codex\n"
            f"https://{DENIED},synthetic-key-mine,codex\n")
DECLARED = f"version: 1\nglobal:\n  probe-deny:\n    - {DENIED}\nsites: []\n"
MODEL_LIST = json.dumps({"data": [{"id": "claude-synthetic-1"}, {"id": "gpt-synthetic-1"}]}).encode()


def forbid_network(stack):
    """真实传输入口一律抛错：测试里只允许走各用例自己装的假传输。"""
    for target, name in ((socket, "create_connection"), (socket.socket, "connect"),
                         (urllib.request, "urlopen"), (urllib.request, "build_opener")):
        stack.enter_context(patch.object(target, name, side_effect=AssertionError("network forbidden")))


class _Response:
    def __init__(self, status, body, headers=None):
        self.status, self._body, self.headers = status, body, headers or {}

    def read(self, _limit=None):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class FakeSiteCase(unittest.TestCase):
    """用假时钟和假传输驱动 probe.py：记录每一个本该发出去的请求。"""

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        forbid_network(self.stack)
        self.clock = [0.0]
        fake_time = SimpleNamespace(
            sleep=lambda seconds: self.clock.__setitem__(0, self.clock[0] + max(0.0, seconds)),
            monotonic=lambda: self.clock[0], strftime=time.strftime, time=time.time)
        self.stack.enter_context(patch.object(pm, "time", fake_time))
        self.stack.enter_context(patch.object(
            pm, "random", SimpleNamespace(uniform=lambda low, high: high, choice=lambda seq: seq[0])))
        self.stack.enter_context(patch.object(pm, "pick_probe_question", return_value="synthetic question"))
        self.stack.enter_context(patch.dict(pm._HOST_LAST_FINISHED, clear=True))
        self.stack.enter_context(patch.dict(pm._HOST_COOLDOWN_UNTIL, clear=True))
        self.stack.enter_context(patch.object(pm, "PROBE_DENY_EXTRA", set()))
        self.sent = []

    def serve(self, server):
        """server(方法, 路径, 密钥尾号, 第几个请求) -> (状态码, 正文, 响应头) 或抛异常。"""
        case = self

        class Opener:
            def open(self, req, timeout=None):
                url = urllib.parse.urlsplit(req.full_url)
                key = (req.get_header("Authorization") or "")[-2:]
                case.sent.append((req.get_method(), url.hostname, url.path, key))
                status, body, headers = server(req.get_method(), url.path, key, len(case.sent))
                if status >= 400:
                    raise urllib.error.HTTPError(req.full_url, status, "x", headers, io.BytesIO(body))
                return _Response(status, body, headers)

        self.stack.enter_context(patch.object(pm, "_opener", lambda proxy_url="": Opener()))

    @staticmethod
    def target(key, identity=False, host=SITE, section="claude-api-key"):
        return {"host": host, "section": section, "origin": "https://" + host,
                "api_key": "synthetic-key-" + key, "enabled": True, "headers": (), "proxy_url": "",
                "want_tls_hint": False, "want_identity": identity, "identity_model": "claude-synthetic-1"}

    def methods(self):
        return [(method, key) for method, _host, _path, key in self.sent]


class BlockedSiteStopsEverythingTests(FakeSiteCase):
    def test_permission_403_skips_identity_but_keeps_independent_account_probe(self):
        del self.sent[:]
        pm._HOST_LAST_FINISHED.clear()
        self.serve(lambda *_a: (403, b'{"error":"model access denied"}', {}))
        results = pm.probe_many([self.target("k1", True), self.target("k2", True)], concurrency=1)
        self.assertEqual(self.methods(), [("GET", "k1"), ("GET", "k2")])
        self.assertIsNone(results[0].requires_client_identity)
        self.assertIsNone(results[1].requires_client_identity)
        self.assertTrue(all(result.attempted for result in results))

    def test_rate_limit_on_model_list_stops_the_remaining_targets(self):
        del self.sent[:]
        pm._HOST_LAST_FINISHED.clear()
        pm._HOST_COOLDOWN_UNTIL.clear()
        self.serve(lambda *_a: (429, b'{"error":"rate limit"}', {}))
        results = pm.probe_many([self.target("k1", True), self.target("k2", True)], concurrency=1)
        self.assertEqual(self.methods(), [("GET", "k1")])
        self.assertIsNone(results[0].requires_client_identity)
        self.assertFalse(results[1].attempted)
        self.assertIn("已停止", results[1].errors[0])

    def test_identity_403_stops_the_remaining_targets(self):
        def server(method, _path, _key, _count):
            return (200, MODEL_LIST, {}) if method == "GET" else (403, b'{"error":"waf"}', {})
        for concurrency in (1, 4):
            with self.subTest(concurrency=concurrency):
                del self.sent[:]
                pm._HOST_LAST_FINISHED.clear()
                self.serve(server)
                results = pm.probe_many([self.target("k1", True), self.target("k2", True)],
                                        concurrency=concurrency)
                first = self.sent[0][3]
                self.assertEqual(self.methods(), [("GET", first), ("POST", first)])
                self.assertEqual(sum(1 for r in results if r.attempted), 1)
                self.assertEqual(sum(1 for r in results if any("已停止" in e for e in r.errors)), 1)

    def test_identity_429_stops_the_remaining_targets(self):
        def server(method, _path, _key, _count):
            return (200, MODEL_LIST, {}) if method == "GET" else (429, b'{"error":"rate"}', {})
        for concurrency in (1, 4):
            with self.subTest(concurrency=concurrency):
                del self.sent[:]
                pm._HOST_LAST_FINISHED.clear()
                pm._HOST_COOLDOWN_UNTIL.clear()
                self.serve(server)
                pm.probe_many([self.target("k1", True), self.target("k2", True)], concurrency=concurrency)
                first = self.sent[0][3]
                self.assertEqual(self.methods(), [("GET", first), ("POST", first)])

    def test_block_during_identity_round_skips_later_keys_in_generator_order(self):
        # 生成器的编排：先各取一次清单，再逐把 Key 做身份检测。
        def server(method, _path, _key, _count):
            return (200, MODEL_LIST, {}) if method == "GET" else (403, b'{"error":"waf"}', {})
        self.serve(server)
        results = pm.probe_many([self.target("k1"), self.target("k2"),
                                 self.target("k1", True), self.target("k2", True)], concurrency=1)
        self.assertEqual(self.methods(), [("GET", "k1"), ("GET", "k2"), ("POST", "k1")])
        self.assertEqual(results[2].blocked_status, 403)
        self.assertFalse(results[3].attempted)
        # 前两把 Key 已经取到的清单不受后面被拦的影响。
        self.assertEqual([len(r.models) for r in results[:2]], [2, 2])

    def test_identity_signal_403_also_ends_the_site(self):
        # 朴素请求 403、带客户端外壳的请求成功：这是「只认特定客户端」的结论，照常给出；
        # 但 403 已经出现过，同站其余 Key 不再去碰。
        replies = iter([(200, MODEL_LIST, {}), (403, b'{"error":"client"}', {}), (200, b"{}", {})])
        self.serve(lambda *_a: next(replies))
        results = pm.probe_many([self.target("k1", True), self.target("k2", True)], concurrency=1)
        self.assertTrue(results[0].requires_client_identity)
        self.assertEqual(len(self.sent), 3)
        self.assertFalse(results[1].attempted)

    def test_other_sites_keep_running_after_one_site_is_blocked(self):
        def server(method, _path, key, _count):
            return (403, b"{}", {}) if key == "k1" else (200, MODEL_LIST, {})
        self.serve(server)
        results = pm.probe_many([self.target("k1"), self.target("k1", True),
                                 self.target("k2", host="other.fixture.invalid")], concurrency=1)
        self.assertEqual([(m, h) for m, h, _p, _k in self.sent],
                         [("GET", SITE), ("GET", "other.fixture.invalid")])
        self.assertEqual(len(results[2].models), 2)


class MalformedResponseTests(FakeSiteCase):
    BROKEN = (http.client.BadStatusLine("GARBAGE NOT HTTP"),
              http.client.IncompleteRead(b""),
              http.client.LineTooLong("header line"))

    def test_serial_paths_report_failure_instead_of_raising(self):
        for broken in self.BROKEN:
            for label, targets in (
                    ("single", [self.target("k1", host="bad.fixture.invalid", section="codex-api-key")]),
                    ("serial", [self.target("k1", host="bad.fixture.invalid", section="codex-api-key"),
                                self.target("k2", host="good.fixture.invalid", section="codex-api-key")])):
                with self.subTest(error=type(broken).__name__, path=label):
                    del self.sent[:]
                    pm._HOST_LAST_FINISHED.clear()

                    def server(_method, _path, key, _count, _broken=broken):
                        if key == "k1":
                            raise _broken
                        return 200, MODEL_LIST, {}
                    self.serve(server)
                    results = pm.probe_many(targets, concurrency=1)
                    self.assertEqual(len(results), len(targets))
                    self.assertEqual(results[0].models, [])
                    self.assertIsNone(results[0].http_status)
                    self.assertTrue(results[0].errors)
                    self.assertNotIn("synthetic-key-k1", " ".join(results[0].errors))
                    if label == "serial":
                        self.assertEqual(len(results[1].models), 2)

    def test_low_level_request_never_raises_on_malformed_response(self):
        def server(*_a):
            raise http.client.BadStatusLine("GARBAGE synthetic-key-k1")
        self.serve(server)
        code, body, _headers, error, _ms = pm._request(
            "https://bad.fixture.invalid/v1/models", {"authorization": "Bearer synthetic-key-k1"}, enabled=True)
        self.assertIsNone(code)
        self.assertEqual(body, b"")
        self.assertIn("BadStatusLine", error)
        self.assertNotIn("synthetic-key-k1", error)

    def test_unexpected_exception_in_serial_path_becomes_a_failed_result(self):
        boom = RuntimeError("boom synthetic-key-k1")
        ok = pm.ProbeResult(host="good.fixture.invalid", section="codex-api-key", attempted=True,
                            models=["gpt-synthetic-1"])
        targets = [self.target("k1", host="bad.fixture.invalid"), self.target("k2", host="good.fixture.invalid")]
        with patch.object(pm, "probe_site", side_effect=[boom, ok]):
            results = pm.probe_many(targets, concurrency=1)
        self.assertEqual(len(results), 2)
        self.assertIn("RuntimeError", results[0].errors[0])
        self.assertNotIn("synthetic-key-k1", results[0].errors[0])
        self.assertIs(results[1], ok)


class ModelListFetchedOncePerRouteTests(FakeSiteCase):
    def setUp(self):
        super().setUp()
        self.serve(lambda method, *_a: (200, MODEL_LIST if method == "GET" else b"{}", {}))

    def count(self):
        counts = {}
        for method, _host, _path, key in self.sent:
            counts[(method, key)] = counts.get((method, key), 0) + 1
        return counts

    def test_identity_target_reuses_the_list_of_the_same_route(self):
        for concurrency in (1, 4):
            with self.subTest(concurrency=concurrency):
                del self.sent[:]
                pm._HOST_LAST_FINISHED.clear()
                results = pm.probe_many([self.target("k1"), self.target("k2"),
                                         self.target("k1", True), self.target("k2", True)],
                                        concurrency=concurrency)
                self.assertEqual(self.count(), {("GET", "k1"): 1, ("GET", "k2"): 1,
                                                ("POST", "k1"): 2, ("POST", "k2"): 2})
                # 下游按结果里的清单汇总，身份目标的结果必须带着同一份清单。
                self.assertEqual([r.models for r in results], [["claude-synthetic-1", "gpt-synthetic-1"]] * 4)
                self.assertEqual([r.requires_client_identity for r in results], [None, None, False, False])
                self.assertTrue(all(r.attempted for r in results))

    def test_different_routes_are_not_merged(self):
        other_origin = dict(self.target("k1"), origin="https://" + SITE + "/team")
        pm.probe_many([self.target("k1"), other_origin, self.target("k1", section="codex-api-key")],
                      concurrency=1)
        self.assertEqual(self.count(), {("GET", "k1"): 3})

    def test_generator_rejects_identity_checks_for_every_key(self):
        lines = ["claude-api-key:"]
        for index in (1, 2, 3):
            lines += [f"  - api-key: synthetic-key-a{index}", f"    base-url: https://{SITE}",
                      "    models:", "      - name: claude-synthetic-1"]
        args = SimpleNamespace(offline=False, dry_run=False, probe=False, probe_all=False, probe_site=[SITE],
                               probe_identity=True, probe_concurrency=None, probe_tls=False,
                               probe_keys_per_site=None)
        self.addCleanup(core.reset_model_state)
        with patch.object(core, "_load_probe_module", return_value=pm), \
                patch.object(core, "PROBE_ENABLED_HOSTS", set()), patch.object(core, "PROBE_DENY_EXTRA", set()), \
                patch.object(core, "PROBE_DENY_PROBLEM", "", create=True), \
                patch.object(core, "log"), patch.object(core, "warn"):
            core._run_probes(args, [], lines)
        self.assertEqual(self.count(), {})

    def test_catalog_fetch_and_selection_stay_with_each_key(self):
        replies = {"a1": "gpt-6-astra", "a2": "gpt-6-astra", "a3": "gpt-6.1-sol"}
        self.serve(lambda method, path, key, count: (200, json.dumps({"data": [{"id": replies[key]}]}).encode(), {}))
        url = "https://" + SITE + "/v1"
        lines = ["codex-api-key:"]
        for key in replies:
            lines += [f"  - api-key: synthetic-key-{key}", f"    base-url: {url}"]
        args = SimpleNamespace(probe_site=[SITE], probe_concurrency=1)
        self.addCleanup(core.reset_model_state)
        with patch.object(core, "_load_probe_module", return_value=pm), \
                patch.multiple(core, PROBE_ENABLED_HOSTS=set(), PROBE_DENY_EXTRA=set(), PROBE_DENY_PROBLEM=""), \
                patch.object(core, "log"), patch.object(core, "warn"):
            core._run_probes(args, [], lines)
            self.assertEqual(self.count(), {})
            import site_inventory
            for key in replies:
                args.probe_binding = site_inventory.credential_model_binding(
                    core.normalize_base_url(url, core.SECTION_CODEX), "synthetic-key-" + key, core.SECTION_CODEX)
                with patch.object(pm, "probe_many", return_value=[]) as dispatch:
                    core._run_probes(args, [], lines)
                target, = dispatch.call_args.args[0]
                self.assertEqual(target["api_key"], "synthetic-key-" + key)
                self.assertTrue(target["catalog_only"])


class GeneratorHarness(unittest.TestCase):
    """经 core.main 全流程：probe_many 换成只记录目标的替身。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.config = self.base / "source.yaml"
        self.accounts = self.base / "accounts.txt"
        self.sites = self.base / "sites.yaml"
        self.default_sites = self.base / core.SITES_FILE_NAME
        self.output = self.base / "output" / "config.yaml"
        self.config.write_text(CONFIG, encoding="utf-8")
        self.accounts.write_text(ACCOUNTS, encoding="utf-8")
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name in ("SECTION_FIELDS", "SECTION_FIELD_TYPES", "CONFIG_STRUCTS", "SITE_SECTIONS",
                     "ACTIVE_CATALOG", "MODEL_ENTRY_FIELDS_BY_SECTION", "MODEL_ENTRY_FIELD_TYPES_BY_SECTION",
                     "PROBE_DENY_EXTRA", "PROBE_ENABLED_HOSTS", "UPDATE_ENABLED_HOSTS"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        for name, value in (("PROBE_ALL", False), ("PROBE_DENY_PROBLEM", "")):
            self.stack.enter_context(patch.object(core, name, value, create=True))
        self.stack.enter_context(patch.object(core, "program_dir", return_value=str(self.base)))
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value={}))
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)))
        self.logged = []
        for name in ("log", "warn"):
            self.stack.enter_context(patch.object(
                core, name, side_effect=lambda *parts, **_kw: self.logged.append(" ".join(map(str, parts)))))
        forbid_network(self.stack)
        self.stack.enter_context(patch.object(pm, "PROBE_DENY_EXTRA", set()))
        self.stack.enter_context(patch.object(core, "_load_probe_module", return_value=pm))
        self.probed = []
        self.stack.enter_context(patch.object(
            pm, "probe_many", side_effect=lambda targets, **_kw: self.probed.extend(targets) or []))
        self.addCleanup(core.reset_model_state)

    def run_main(self, *extra):
        del self.probed[:]
        del self.logged[:]
        args = ["--target", "official", "--config", str(self.config), "--accounts", str(self.accounts),
                "--out", str(self.output), "--no-contracts", "--no-vendor-sources", *extra]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, args)

    def hosts(self):
        return sorted({target["host"] for target in self.probed})

    def refused(self):
        return [line for line in self.logged if "未执行" in line and "禁探名单" in line]


class CustomDenyListTests(GeneratorHarness):
    def test_declared_list_is_enforced_with_declarations_loaded(self):
        self.sites.write_text(DECLARED, encoding="utf-8")
        self.assertEqual(self.run_main("--sites", str(self.sites), "--probe-site", ALLOWED), 0)
        self.assertEqual(self.hosts(), [ALLOWED])

    def test_no_sites_still_enforces_the_list(self):
        self.default_sites.write_text(DECLARED, encoding="utf-8")
        self.sites.write_text(DECLARED, encoding="utf-8")
        for extra in (("--no-sites",), ("--no-sites", "--sites", str(self.sites))):
            with self.subTest(extra=extra):
                self.assertEqual(self.run_main(*extra, "--probe-site", ALLOWED), 0)
                self.assertEqual(self.hosts(), [ALLOWED])
                self.assertEqual(self.run_main(*extra, "--probe-site", DENIED), 0)
                self.assertEqual(self.hosts(), [])
                self.assertEqual(self.run_main(*extra, "--probe-site", DENIED, "--probe-site", ALLOWED), 0)
                self.assertEqual(self.hosts(), [ALLOWED])

    def test_no_sites_keeps_ignoring_model_declarations(self):
        # --no-sites 的本义不变：站点的模型声明、检测开关都不读，只读禁探名单。
        self.default_sites.write_text(
            f"version: 1\nglobal:\n  probe-all: true\n  probe-deny: [{DENIED}]\n"
            f"sites:\n  - host: {ALLOWED}\n    probe: true\n    sections:\n"
            "      codex-api-key:\n        mode: replace\n        models: [gpt-declared-only]\n",
            encoding="utf-8")
        self.assertEqual(self.run_main("--no-sites", "--probe-site", ALLOWED), 0)
        self.assertEqual(self.hosts(), [ALLOWED])
        self.assertEqual(core.SITE_SECTIONS, {})
        self.assertEqual(core.PROBE_ENABLED_HOSTS, set())
        self.assertNotIn("gpt-declared-only", self.output.read_text(encoding="utf-8"))

    def test_missing_default_declaration_means_no_custom_list(self):
        self.assertEqual(self.run_main("--no-sites", "--probe-site", ALLOWED), 0)
        self.assertEqual(self.hosts(), [ALLOWED])
        self.assertEqual(self.refused(), [])

    def test_mistyped_declaration_path_refuses_detection(self):
        self.sites.write_text(DECLARED, encoding="utf-8")
        wrong = str(self.base / "site.yaml")
        for extra in (("--sites", wrong), ("--no-sites", "--sites", wrong)):
            with self.subTest(extra=extra):
                self.assertEqual(self.run_main(*extra, "--probe-site", ALLOWED), 0)
                self.assertEqual(self.probed, [])
                self.assertEqual(len(self.refused()), 1)
                self.assertTrue(self.output.is_file())

    def test_unreadable_declaration_refuses_detection(self):
        self.sites.write_text(DECLARED, encoding="utf-8")
        real_open = builtins.open
        locked = os.path.abspath(self.sites)

        def locked_open(path, *args, **kwargs):
            if isinstance(path, (str, os.PathLike)) and os.path.abspath(os.fspath(path)) == locked:
                raise PermissionError(13, "synthetic: file locked")
            return real_open(path, *args, **kwargs)

        with patch.object(builtins, "open", locked_open):
            self.assertEqual(self.run_main("--sites", str(self.sites), "--probe-site", ALLOWED), 0)
        self.assertEqual(self.probed, [])
        self.assertEqual(len(self.refused()), 1)

    def test_broken_declaration_refuses_detection_under_no_sites(self):
        for label, text in (("yaml", "global: [unterminated\n"),
                            ("top", "- just\n- a list\n"),
                            ("global", "global: text\nsites: []\n"),
                            ("scalar", f"global:\n  probe-deny: {DENIED}\nsites: []\n"),
                            ("encoding", None)):
            with self.subTest(case=label):
                if text is None:
                    self.default_sites.write_bytes("global:\n  probe-deny: [站点]\n".encode("gbk"))
                else:
                    self.default_sites.write_text(text, encoding="utf-8")
                self.assertEqual(self.run_main("--no-sites", "--probe-site", ALLOWED), 0)
                self.assertEqual(self.probed, [])
                self.assertEqual(len(self.refused()), 1)
                # 不带检测参数时 --no-sites 照旧不读这个文件，坏文件不影响生成，也不多一句告警。
                self.assertEqual(self.run_main("--no-sites"), 0)
                self.assertEqual(self.refused(), [])

    def test_entry_that_cannot_be_matched_refuses_detection(self):
        # 写成通配符的条目匹配不到任何主机。悄悄丢掉它等于这一行没写，所以整次不检测。
        self.default_sites.write_text(
            f"global:\n  probe-deny:\n    - '*.{DENIED}'\nsites: []\n", encoding="utf-8")
        for extra in (("--no-sites",), ()):
            with self.subTest(extra=extra):
                self.assertEqual(self.run_main(*extra, "--probe-site", ALLOWED), 0)
                self.assertEqual(self.probed, [])
                self.assertEqual(len(self.refused()), 1)

    def test_refusal_does_not_leak_into_the_next_run(self):
        self.assertEqual(self.run_main("--sites", str(self.base / "site.yaml"), "--probe-site", ALLOWED), 0)
        self.assertEqual(self.probed, [])
        self.assertEqual(self.run_main("--no-sites", "--probe-site", ALLOWED), 0)
        self.assertEqual(self.hosts(), [ALLOWED])

    def test_refusal_messages_carry_no_file_content(self):
        # 声明文件里有按密钥写的属性；名单读不出来的说明只能带路径和固定文字。
        # 标记放在 YAML 解析器报错时会引用的那一行：说明里一旦带上解析器的原话，标记就会出现。
        self.default_sites.write_text(
            "global:\n  probe-deny: [synthetic-secret-marker\nsites: []\n",
            encoding="utf-8")
        self.assertEqual(self.run_main("--no-sites", "--probe-site", ALLOWED), 0)
        self.assertEqual(len(self.refused()), 1)
        self.assertNotIn("synthetic-secret-marker", "\n".join(self.logged))
        # 声明照常加载的那条路径：整次中止，报错里同样只有路径和位置。
        with self.assertRaises(core.InjectorError) as caught:
            self.run_main("--probe-site", ALLOWED)
        self.assertIn("不是合法 YAML", str(caught.exception))
        self.assertIn("行", str(caught.exception))
        self.assertNotIn("synthetic-secret-marker", str(caught.exception))
        self.assertEqual(self.probed, [])

    def test_retired_probe_switches_reject_before_writing(self):
        for args in (("--probe-identity",), ("--probe-tls",), ("--probe-all", "--probe-identity")):
            with self.subTest(args=args):
                self.assertEqual(self.run_main("--no-sites", *args), 2)
                self.assertEqual(self.probed, [])
                self.assertFalse(self.output.exists())
                self.assertTrue(any("已停用" in line for line in self.logged))
        self.assertEqual(self.run_main("--no-sites"), 0)
        self.assertTrue(self.output.is_file())

    def test_reference_client_verification_gets_the_list_under_no_sites(self):
        self.default_sites.write_text(DECLARED, encoding="utf-8")
        args = SimpleNamespace(sites=None, no_sites=True, probe=False, probe_all=False, probe_site=None,
                               verify_client="claude-code", offline=False, dry_run=False)
        core.PROBE_DENY_EXTRA = set()
        core._refresh_probe_deny(args)
        self.assertEqual(core.PROBE_DENY_EXTRA, {DENIED})
        self.assertEqual(core.PROBE_DENY_PROBLEM, "")
        self.default_sites.write_text("global: [unterminated\n", encoding="utf-8")
        core._refresh_probe_deny(args)
        self.assertTrue(core.PROBE_DENY_PROBLEM)
        self.assertEqual(len(self.refused()), 1)

    def test_international_names_match_in_both_spellings(self):
        self.default_sites.write_text(
            "global:\n  probe-deny:\n    - bücher.fixture.invalid\nsites: []\n", encoding="utf-8")
        self.config.write_text(CONFIG.replace(DENIED, "xn--bcher-kva.fixture.invalid"), encoding="utf-8")
        self.accounts.write_text(ACCOUNTS.replace(DENIED, "xn--bcher-kva.fixture.invalid"), encoding="utf-8")
        for extra in (("--no-sites",), ()):
            with self.subTest(extra=extra):
                self.assertEqual(self.run_main(*extra, "--probe-site", ALLOWED), 0)
                self.assertEqual(self.hosts(), [ALLOWED])


class ReferenceClientDenyTests(unittest.TestCase):
    PUNYCODE = "xn--bcher-kva.fixture.invalid"
    UNICODE = "bücher.fixture.invalid"

    def test_both_gates_match_international_names(self):
        for gate in (binding._blocked, transport._blocked):
            with self.subTest(gate=gate.__module__):
                self.assertTrue(gate(self.PUNYCODE, (self.UNICODE,)))
                self.assertTrue(gate("api." + self.PUNYCODE, (self.UNICODE,)))
                self.assertTrue(gate(self.PUNYCODE, ("https://BÜCHER.fixture.invalid:8443/v1",)))
                self.assertFalse(gate("other.fixture.invalid", (self.UNICODE,)))
                self.assertFalse(gate("notbucher.fixture.invalid", (self.UNICODE,)))
        self.assertTrue(binding._blocked(self.UNICODE, (self.PUNYCODE,)))

    def test_existing_spellings_keep_working(self):
        for gate in (binding._blocked, transport._blocked):
            with self.subTest(gate=gate.__module__):
                self.assertTrue(gate("a.jianzhile.vip", ()))
                self.assertTrue(gate("fixture.invalid", ("fixture.invalid:443",)))
                self.assertTrue(gate("mixed.fixture.invalid", ("Mixed.Fixture.Invalid:8443",)))
                self.assertFalse(gate("fixture.invalid", ()))
        self.assertTrue(binding._blocked("mixed.fixture.invalid:8443", ("mixed.fixture.invalid",)))
        with self.assertRaises(transport._Rejected):
            transport._blocked("fixture.invalid", ("",))
        self.assertFalse(transport._blocked("2001:db8::1", ("fixture.invalid",)))
        self.assertTrue(transport._blocked("2001:db8::1", ("[2001:db8::1]",)))

    def test_gates_and_detection_share_one_rule(self):
        with patch.object(pm, "PROBE_DENY_EXTRA", set()):
            self.assertEqual(pm.probe_allowed(self.PUNYCODE, (self.UNICODE,))[0], False)
            self.assertEqual(pm.probe_allowed("other.fixture.invalid", (self.UNICODE,))[0], True)
            # 认不出来的条目不能当作没写。
            self.assertEqual(pm.probe_allowed("other.fixture.invalid", ("*.fixture.invalid",))[0], False)
            self.assertEqual(pm.probe_allowed("other.fixture.invalid")[0], True)

    def test_verification_is_refused_while_the_list_is_unknown(self):
        calls = []
        fake_core = SimpleNamespace(host_of=core.host_of, PROBE_DENY_EXTRA=set(),
                                    PROBE_DENY_PROBLEM="synthetic: declaration unreadable")
        request = binding.VerificationRequest(client="claude-code", account_row=1, model="gpt-9.1-sol",
                                              client_binary=Path("synthetic-client.exe"), enabled=True)
        accounts = [core.Account(1, "https://fixture.invalid", "synthetic-secret-key", ("claude",))]
        lines = ["port: 8317"]
        result, report = binding.verify_and_apply(fake_core, lines, accounts, None, request,
                                                  driver=lambda **kw: calls.append(kw))
        self.assertEqual(report["reason"], "deny_policy_unavailable")
        self.assertFalse(report["applied"])
        self.assertEqual(result, lines)
        self.assertEqual(calls, [])
        self.assertNotIn("synthetic", json.dumps(report))


try:
    import cpa_gui as gui
except Exception:  # noqa: BLE001  没有图形环境的机器上跳过界面用例
    gui = None


class _Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value


@unittest.skipIf(gui is None, "cpa_gui 无法导入")
class GuiProbeArgumentTests(unittest.TestCase):
    def tab(self, offline=False, preview=False, no_sites=False, glob=None, sites=(), official=False, v8=False):
        keys = ("no_sites", "no_unsuppress", "no_update_existing", "no_regroup", "no_fix_base_urls",
                "no_fix_comments", "no_contracts", "no_vendor_sources")
        skip = {key: _Var(False) for key in keys}
        skip["no_sites"] = _Var(no_sites)
        self.written = []
        return SimpleNamespace(
            skip_vars=skip, inplace_var=_Var(False), out_var=_Var(""), preview_var=_Var(preview),
            offline_var=_Var(offline), official_var=_Var(official), v8_export_var=_Var(v8), no_policy_var=_Var(False),
            affinity_var=_Var(True), ttl_var=_Var(""), cooldown_var=_Var(""), keep_debug_var=_Var(False),
            save_cooldown_var=_Var(True), codex_pri_var=_Var(""), claude_pri_var=_Var(""),
            preserve_var=_Var(True), multi_host_var=_Var(False), force_var=_Var(False),
            site_inventory_var=_Var(True), refresh_inventory_var=_Var(True), browser_inventory_var=_Var(True),
            browser_login_var=_Var(True), browser_headful_var=_Var(True), browser_current_var=_Var(False),
            write_log=self.written.append,
            app=SimpleNamespace(sites_glob=dict(glob or {}), site_tab=SimpleNamespace(sites=list(sites))))

    def argv(self, **state):
        return gui.GenerateTab._build_argv(self.tab(**state), "cfg.yaml", "acc.txt", "staged-sites.yaml")

    SITES = [{"host": "safe1.fixture.invalid", "probe": True}, {"host": "quiet.fixture.invalid", "probe": False}]

    def notices(self):
        return [line for line in self.written if "未执行" in line]

    def test_offline_with_selected_detection_says_it_was_not_run(self):
        for state in ({"sites": self.SITES}, {"glob": {"probe-all": True}},
                      {"glob": {"probe-all": True}, "no_sites": True}):
            with self.subTest(state=state):
                argv = self.argv(offline=True, **state)
                self.assertIn("--offline", argv)
                self.assertFalse([a for a in argv if a.startswith("--probe")])
                self.assertEqual(self.notices(), [])

    def test_no_notice_when_nothing_was_selected_or_when_online(self):
        self.argv(offline=True, sites=[{"host": "quiet.fixture.invalid", "probe": False}])
        self.assertEqual(self.notices(), [])
        argv = self.argv(sites=self.SITES)
        self.assertNotIn("--probe-site", argv)
        self.assertEqual(self.notices(), [])
        self.assertNotIn("--probe-all", self.argv(glob={"probe-all": True}))
        self.assertEqual(self.notices(), [])

    def test_confirmed_batch_probe_on_site_tab_adds_probe_all(self):
        tab = self.tab()
        tab.app.site_tab._batch_probe_confirmed = True
        argv = gui.GenerateTab._build_argv(tab, "cfg.yaml", "acc.txt", "staged-sites.yaml")
        self.assertIn("--probe-all", argv)

    def test_browser_generation_defaults_to_full_visible_refresh(self):
        argv = self.argv()
        self.assertIn("--browser-inventory", argv)
        self.assertIn("--browser-login", argv)
        self.assertIn("--browser-headful", argv)
        self.assertIn("--refresh-site-inventory", argv)

    def test_builder_works_without_a_log_widget(self):
        tab = self.tab(offline=True, glob={"probe-all": True})
        del tab.write_log
        argv = gui.GenerateTab._build_argv(tab, "cfg.yaml", "acc.txt", "staged-sites.yaml")
        self.assertNotIn("--probe-all", argv)

    def test_v8_output_is_opt_in_and_only_added_for_official_server_configuration(self):
        legacy = self.argv(official=True)
        self.assertNotIn("--output-format", legacy)
        native = self.argv(v8=True)
        self.assertNotIn("--output-format", native)
        official_v8 = self.argv(official=True, v8=True)
        self.assertEqual(official_v8[official_v8.index("--output-format") + 1], "v8")
        self.assertEqual(official_v8[official_v8.index("--target") + 1], "official")

    def test_normal_generation_ignores_saved_probe_switches(self):
        tab = self.tab(no_sites=True, glob={"probe-all": True, "probe-deny": [DENIED]})
        tab.refresh_inventory_var = _Var(False)
        tab.browser_inventory_var = _Var(False)
        argv = gui.GenerateTab._build_argv(tab, "cfg.yaml", "acc.txt", "staged-sites.yaml")
        self.assertIn("--no-sites", argv)
        self.assertNotIn("--probe-all", argv)
        self.assertNotIn("--sites", argv)
        # 没选检测时参数与过去一致：不带 --sites。
        quiet_tab = self.tab(no_sites=True)
        quiet_tab.refresh_inventory_var = _Var(False)
        quiet_tab.browser_inventory_var = _Var(False)
        quiet_tab.app.site_tab._batch_probe_confirmed = False
        quiet = gui.GenerateTab._build_argv(quiet_tab, "cfg.yaml", "acc.txt", "staged-sites.yaml")
        self.assertIn("--no-sites", quiet)
        self.assertNotIn("--sites", quiet)
        # 没勾「忽略站点声明」时 --sites 只出现一次。
        self.assertEqual(self.argv(glob={"probe-all": True}).count("--sites"), 1)


@unittest.skipIf(gui is None, "cpa_gui 无法导入")
class GuiToGeneratorDenyListTests(GeneratorHarness):
    def test_gui_arguments_with_declarations_ignored_do_not_reach_a_denied_site(self):
        self.sites.write_text(DECLARED, encoding="utf-8")
        tab = GuiProbeArgumentTests.tab(self, no_sites=True, glob={"probe-all": True, "probe-deny": [DENIED]})
        tab.refresh_inventory_var = _Var(False)
        tab.browser_inventory_var = _Var(False)
        tab.app.site_tab._batch_probe_confirmed = True
        tab.skip_vars["no_contracts"] = _Var(True)
        tab.skip_vars["no_vendor_sources"] = _Var(True)
        tab.official_var = _Var(True)
        tab.out_var = _Var(str(self.output))
        argv = gui.GenerateTab._build_argv(tab, str(self.config), str(self.accounts), str(self.sites))
        self.assertIn("--no-sites", argv)
        self.assertEqual(argv[argv.index("--sites") + 1], str(self.sites))
        self.assertIn("--probe-all", argv)
        del self.probed[:]
        classified_hosts = []
        def classify_fixture(origin, _recipe, **_kwargs):
            classified_hosts.append(urllib.parse.urlsplit(origin).hostname)
            return {"group": "fixture", "platform": "unknown", "status": "not_detected",
                    "reason": "offline-fixture", "origin": origin}
        with patch.object(site_inventory, "classify_site_platform", side_effect=classify_fixture):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(generate_fixture(core, argv), 0)
        self.assertEqual(self.hosts(), [ALLOWED])
        self.assertNotIn(DENIED, self.hosts())
        self.assertTrue(set(classified_hosts).issubset({ALLOWED}), classified_hosts)


@unittest.skipIf(gui is None, "cpa_gui 无法导入")
class DenyListDialogTests(unittest.TestCase):
    def save(self, text):
        closed = []
        dialog = SimpleNamespace(txt=SimpleNamespace(get=lambda *_a: text), result=None,
                                 destroy=lambda: closed.append(True))
        with patch.object(gui.messagebox, "showwarning") as warned:
            gui.DenyListDialog._ok(dialog)
        return dialog.result, bool(closed), warned

    def test_recognised_entries_are_saved(self):
        result, closed, warned = self.save(
            f"# 注释\n\nhttps://{DENIED}/v1\nBÜCHER.fixture.invalid\njianzhile.vip\n")
        self.assertEqual(result, [DENIED, "xn--bcher-kva.fixture.invalid"])
        self.assertIn("jianzhile.vip", pm.PROBE_DENY)
        self.assertTrue(closed)
        warned.assert_not_called()

    def test_unrecognised_entry_is_not_silently_dropped(self):
        result, closed, warned = self.save(f"{DENIED}\n*.wild.fixture.invalid\n")
        self.assertIsNone(result)
        self.assertFalse(closed)
        warned.assert_called_once()
        self.assertIn("*.wild.fixture.invalid", warned.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
