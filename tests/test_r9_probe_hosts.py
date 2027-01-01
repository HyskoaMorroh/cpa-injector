"""不允许检测的站绝不能被检测：主机写法、离线证据复用、配对验证轮数、429 退避。

覆盖的行为：
  1. 禁探名单里写 IP 时，同一个地址的各种写法（127.1、2130706433、0x7f000001、八进制、
     IPv4 映射的 IPv6、不带方括号或压缩方式不同的 IPv6）都被认作同一台主机；
     像数字地址却拼不出确定地址的写法一律不检测；域名和三个内置禁探站的判定不变；
  2. 自定义禁探名单读不出来时，不复用已签名的配对证据；被禁站的证据不复用；
  3. 客户端配对验证对一个站只发一轮：直连那一步没通过就不再发第二步；
  4. 站方回 429 却不给 Retry-After 时，同一进程里紧接着的下一轮检测不再碰这个站。
全部为合成数据。传输入口都打了桩，任何真实网络调用（含域名解析）都会让测试失败。
"""
from fixture_generation import generate_fixture
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import copy
import io
import hashlib
import hmac
import json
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
import client_compatibility as binding
import client_compatibility_evidence as evidence
import client_compatibility_transport as transport
import test_client_compatibility_binding as binding_fixture
import test_client_compatibility_evidence as evidence_fixture

SITE = "site.fixture.invalid"
MODEL_LIST = json.dumps({"data": [{"id": "claude-synthetic-1"}, {"id": "gpt-synthetic-1"}]}).encode()

# 同一个地址 127.0.0.1 的写法。操作系统对它们都不查 DNS，直接连 127.0.0.1。
LOOPBACK_SPELLINGS = (
    "127.0.0.1", "127.1", "127.0.1", "2130706433", "0x7f000001", "0X7F000001",
    "0x7f.0.0.1", "0177.0.0.1", "017700000001", "0x7f.1", "127.0.0.1.", "127.1.",
    "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[0:0:0:0:0:ffff:7f00:1]", "[::FFFF:7F00:1]",
    "::ffff:127.0.0.1", "::ffff:7f00:1",
    "https://127.1:8443/v1", "https://[::ffff:127.0.0.1]:8443/v1", "http://user:pw@0x7f000001/",
    "１２７.１", "%31%32%37.1",
)
# 同一个 IPv6 地址的写法。
V6_SPELLINGS = (
    "[2001:db8::2]", "2001:db8::2", "[2001:DB8:0:0:0:0:0:2]", "[2001:db8:0::2]",
    "2001:0db8:0000:0000:0000:0000:0000:0002", "[2001:db8::0:2]", "https://[2001:db8::2]:8443/v1",
)


def forbid_network(stack):
    """真实传输和解析入口一律抛错：归一只能靠字符串运算，不能去问操作系统或 DNS。"""
    for target, name in ((socket, "create_connection"), (socket.socket, "connect"),
                         (socket, "getaddrinfo"), (socket, "gethostbyname"),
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
    """用假时钟和假传输驱动 probe.py：记录每一个本该发出去的请求和它的时刻。"""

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
        """server(方法, 路径, 第几个请求) -> (状态码, 正文, 响应头)。"""
        case = self

        class Opener:
            def open(self, req, timeout=None):
                url = urllib.parse.urlsplit(req.full_url)
                case.sent.append((case.clock[0], req.get_method(), url.hostname, url.path))
                status, body, headers = server(req.get_method(), url.path, len(case.sent))
                if status >= 400:
                    raise urllib.error.HTTPError(req.full_url, status, "x", headers, io.BytesIO(body))
                return _Response(status, body, headers)

        self.stack.enter_context(patch.object(pm, "_opener", lambda proxy_url="": Opener()))

    @staticmethod
    def target(key="k1", identity=False, host=SITE, section="claude-api-key", origin=None):
        return {"host": host, "section": section, "origin": origin or "https://" + host,
                "api_key": "synthetic-key-" + key, "enabled": True, "headers": (), "proxy_url": "",
                "want_tls_hint": False, "want_identity": identity, "identity_model": "claude-synthetic-1"}


class IpSpellingTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        forbid_network(self.stack)
        self.stack.enter_context(patch.object(pm, "PROBE_DENY_EXTRA", set()))

    def test_every_ipv4_spelling_is_one_host(self):
        for spelling in LOOPBACK_SPELLINGS:
            with self.subTest(spelling=spelling):
                self.assertEqual(pm.normalize_host(spelling), "127.0.0.1")

    def test_every_ipv6_spelling_is_one_host(self):
        for spelling in V6_SPELLINGS:
            with self.subTest(spelling=spelling):
                self.assertEqual(pm.normalize_host(spelling), "2001:db8::2")
        self.assertEqual(pm.normalize_host("::1"), "::1")
        self.assertEqual(pm.normalize_host("[0:0:0:0:0:0:0:1]"), "::1")

    def test_listed_address_is_refused_in_any_spelling(self):
        for rule in LOOPBACK_SPELLINGS:
            for address in LOOPBACK_SPELLINGS:
                with self.subTest(rule=rule, address=address):
                    self.assertFalse(pm.probe_allowed(address, (rule,))[0])
        for rule in V6_SPELLINGS:
            for address in V6_SPELLINGS:
                with self.subTest(rule=rule, address=address):
                    self.assertFalse(pm.probe_allowed(address, (rule,))[0])

    def test_saved_list_refuses_other_spellings(self):
        # 生成器把名单交给 set_deny_hosts；之后任何写法的同一地址都不能过。
        pm.set_deny_hosts(["127.1", "2001:db8::2"])
        self.assertEqual(pm.deny_list()["extra"], ["127.0.0.1", "2001:db8::2"])
        for address in (*LOOPBACK_SPELLINGS, *V6_SPELLINGS):
            with self.subTest(address=address):
                self.assertEqual(pm.probe_allowed(address),
                                 (False, "该站在你的自定义黑名单里"))

    def test_other_addresses_stay_allowed(self):
        rules = ("127.0.0.1", "[2001:db8::2]")
        for address in ("127.0.0.2", "127.2", "2130706434", "0x7f000002", "10.0.0.1",
                        "[2001:db8::3]", "2001:db8::3", "[::ffff:127.0.0.2]", "[::1]",
                        "other.fixture.invalid"):
            with self.subTest(address=address):
                self.assertTrue(pm.probe_allowed(address, rules)[0])

    def test_mapped_ipv6_and_ipv4_are_the_same_host_both_ways(self):
        self.assertFalse(pm.probe_allowed("10.1.2.3", ("[::ffff:10.1.2.3]",))[0])
        self.assertFalse(pm.probe_allowed("[::ffff:a01:203]", ("10.1.2.3",))[0])
        self.assertFalse(pm.probe_allowed("::ffff:10.1.2.3", ("167838211",))[0])

    def test_numbers_that_name_no_definite_address_are_never_probed(self):
        # 每一段都是数字，却拼不成一个 IPv4：不同系统对它的处理不一致，不猜，直接不检测。
        for spelling in ("256.1.1.1", "1.2.3.4.5", "08.8.8.8", "4294967296", "1.2.3.256",
                         "1.65536.1", "0x100.1.1.1", "09", "0x1ffffffff"):
            with self.subTest(spelling=spelling):
                self.assertEqual(pm.normalize_host(spelling), "")
                self.assertFalse(pm.probe_allowed(spelling)[0])
                # 写进名单时同样认不出来：宁可所有站都不检测，也不当作这一行没写。
                self.assertFalse(pm.probe_allowed("other.fixture.invalid", (spelling,))[0])

    def test_broken_bare_ipv6_is_not_shortened_to_its_first_group(self):
        # 过去 2001:db8::2 会被存成「2001」，名单里看着有这一行，实际谁也拦不住。
        for spelling in ("2001:db8::zz", "2001:db8:::2", "fe80::1%eth0", "1:2:3"):
            with self.subTest(spelling=spelling):
                self.assertEqual(pm.normalize_host(spelling), "")
                self.assertFalse(pm.probe_allowed("other.fixture.invalid", (spelling,))[0])

    def test_domain_names_keep_their_existing_normal_form(self):
        for spelling, expected in (
                ("Example.COM", "example.com"), ("example.com.", "example.com"),
                ("example.com..", "example.com"), ("https://Example.com:8443/v1?q=1", "example.com"),
                ("user:pw@example.com:443", "example.com"), ("example.com/path", "example.com"),
                ("bücher.fixture.invalid", "xn--bcher-kva.fixture.invalid"),
                ("XN--BCHER-KVA.fixture.invalid.", "xn--bcher-kva.fixture.invalid"),
                ("ｅｘａｍｐｌｅ．ｃｏｍ", "example.com"), ("example%2Ecom", "example.com"),
                ("my_host-1.fixture.invalid", "my_host-1.fixture.invalid"),
                ("999.fixture.invalid", "999.fixture.invalid"), ("1.2.3.fixture", "1.2.3.fixture"),
                ("server.1", "server.1"), ("0xzz", "0xzz"), ("1e3", "1e3"), ("deadbeef", "deadbeef"),
                ("fixture.invalid:80:90", "fixture.invalid"),
                ("*.example.com", ""), ("", ""), ("exa mple.com", ""), ("a\\b", ""), ("a..b", "")):
            with self.subTest(spelling=spelling):
                self.assertEqual(pm.normalize_host(spelling), expected)

    def test_builtin_sites_are_refused_exactly_as_before(self):
        self.assertEqual(pm.PROBE_DENY, frozenset({"jianzhile.vip", "facai.cloudns.org", "motomoto.lol"}))
        for host in pm.PROBE_DENY:
            for value in (host, host.upper(), host + ".", host + "..", "sub." + host, host + ":8443",
                          "https://user:pass@" + host + ":443/path?q=1", "//" + host + "/v1",
                          "https://" + host.replace(".", "%2e") + "/", host.replace(".", "．")):
                with self.subTest(value=value):
                    self.assertEqual(pm.probe_allowed(value), (False, pm.PROBE_DENY_REASON))
        for value in ("notjianzhile.vip", "jianzhile.vip.fixture.invalid", "cloudns.org", "lol",
                      "127.0.0.1", "[::1]"):
            with self.subTest(value=value):
                self.assertEqual(pm.probe_allowed(value), (True, ""))

    def test_pacing_state_is_shared_between_spellings(self):
        # 节流和退避按主机记账：换个写法不能绕开同一个站的间隔。
        with patch.dict(pm._HOST_LOCKS, clear=True):
            self.assertIs(pm._host_lock("127.1"), pm._host_lock("[::ffff:127.0.0.1]"))
            self.assertIs(pm._host_lock("2001:db8::2"), pm._host_lock("[2001:DB8:0::2]"))

    def test_pair_verification_gates_use_the_same_normal_form(self):
        for rule, address in (("127.0.0.1", "127.1"), ("127.1", "127.0.0.1"), ("2130706433", "0x7f.1"),
                              ("[::ffff:127.0.0.1]", "127.0.0.1"), ("2001:db8::2", "[2001:db8:0::2]")):
            with self.subTest(rule=rule, address=address):
                self.assertTrue(binding._blocked(address, (rule,)))
                self.assertTrue(transport._blocked(address, (rule,)))
        self.assertFalse(binding._blocked("127.0.0.2", ("127.1",)))
        self.assertFalse(transport._blocked("127.0.0.2", ("127.1",)))
        with patch.object(transport, "_sha256_file", side_effect=AssertionError("no file reads")), \
                patch.object(transport, "_run_cli", side_effect=AssertionError("must not dispatch")):
            report = transport.verify_claude_pair(
                endpoint="https://127.1", key="synthetic-key", model="gpt-9.1-sol", candidate_document={},
                runtime_binary=Path("synthetic-runtime.exe"), runtime_sha256="0" * 64,
                client_binary=Path("synthetic-client.exe"), enabled=True, denied_hosts=("127.0.0.1",))
        self.assertEqual(report["reason"], "denied_host")
        self.assertEqual(report["attempts"], {"direct": 0, "cpa": 0})


class IpSpellingRequestTests(FakeSiteCase):
    def test_no_request_reaches_a_listed_address_in_another_spelling(self):
        self.serve(lambda *_a: (200, MODEL_LIST, {}))
        pm.set_deny_hosts(["127.0.0.1", "[2001:db8::2]"])
        targets = [self.target(host=h, origin=o) for h, o in (
            ("127.1", "https://127.1"), ("2130706433", "https://2130706433/v1"),
            ("0x7f000001", "http://0x7f000001:8080"), ("[::ffff:127.0.0.1]", "https://[::ffff:127.0.0.1]"),
            ("[2001:db8:0::2]", "https://[2001:DB8:0:0:0:0:0:2]:8443"))]
        for concurrency in (1, 4):
            with self.subTest(concurrency=concurrency):
                results = pm.probe_many(targets, concurrency=concurrency)
                self.assertEqual(self.sent, [])
                self.assertEqual([r.attempted for r in results], [False] * len(targets))
                self.assertEqual({r.skipped_reason for r in results}, {"该站在你的自定义黑名单里"})
        for url in ("https://127.1/v1/models", "https://017700000001/v1/models",
                    "https://[::ffff:7f00:1]/v1/models", "https://[2001:db8::0:2]/v1/models"):
            with self.subTest(url=url):
                self.assertIsNone(pm._request(url, {}, enabled=True)[0])
                self.assertEqual(pm.probe_models(url, "synthetic-key", enabled=True)[0], [])
                self.assertIsNone(pm.probe_client_identity(url, "synthetic-key", "claude-synthetic-1",
                                                           (), enabled=True)[0])
        refused = "该站在你的自定义黑名单里"
        for host in ("127.1", "2130706433", "[::ffff:127.0.0.1]"):
            with self.subTest(host=host):
                self.assertEqual(pm._handshake(host, 443, False, enabled=True), (False, refused))
                self.assertEqual(pm._handshake_once(host, 443, False, 1.0, enabled=True), (False, refused))
                self.assertEqual(pm.tls_fingerprint_hint(host, enabled=True), (None, refused))
        self.assertEqual(self.sent, [])
        # 代理地址写成另一种写法也一样过不去。
        for proxy in ("http://127.1:8080", "http://2130706433:8080", "http://[::ffff:127.0.0.1]:8080"):
            with self.subTest(proxy=proxy):
                status, _body, _headers, error, _ms = pm._request(
                    "https://" + SITE + "/v1/models", {}, proxy_url=proxy, enabled=True)
                self.assertEqual((status, error), (None, "代理 URL 无效或在禁探名单内"))
        self.assertEqual(self.sent, [])

    def test_a_block_on_one_spelling_stops_the_other_spellings_of_that_site(self):
        # 同一台主机在配置里出现两种写法时，403 之后另一种写法也不再请求。
        self.serve(lambda *_a: (403, b'{"error":"waf"}', {}))
        results = pm.probe_many([self.target("k1", host="10.1.2.3", origin="https://10.1.2.3"),
                                 self.target("k2", host="10.1.515", origin="https://10.1.515"),
                                 self.target("k3", host="[::ffff:10.1.2.3]", origin="https://[::ffff:a01:203]")],
                                concurrency=1)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual([r.attempted for r in results], [True, False, False])
        self.assertIn("已停止", results[1].errors[0])

    def test_credential_permission_403_does_not_stop_other_protocols_on_the_site(self):
        permission = b'{"error":{"type":"permission_error","message":"not authorized to access model"}}'
        self.serve(lambda _method, _path, count: (403, permission, {}) if count == 1
                   else (200, MODEL_LIST, {}))
        targets = [self.target("claude", section="claude-api-key"),
                   self.target("codex", section="codex-api-key"),
                   self.target("gemini", section="gemini-api-key")]

        results = pm.probe_many(targets, concurrency=1)

        self.assertEqual([result.http_status for result in results], [403, 200, 200])
        self.assertEqual([result.attempted for result in results], [True, True, True])
        self.assertEqual([len(result.models) for result in results], [0, 2, 2])


class GeneratorIpSpellingTests(unittest.TestCase):
    """经 core.main 全流程：声明文件里禁的是一种写法，配置里的上游是另一种写法。"""

    UPSTREAMS = ("allowed.fixture.invalid", "127.1", "2130706433", "0x7f000001",
                 "[::ffff:127.0.0.1]", "[2001:DB8:0:0:0:0:0:2]", "10.9.8.7")
    PLAN = {"claude": ["claude-opus-9-1"], "codex": ["gpt-9.1"],
            "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"]}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.config = self.base / "source.yaml"
        self.accounts = self.base / "accounts.txt"
        self.sites = self.base / "sites.yaml"
        self.output = self.base / "output" / "config.yaml"
        self.config.write_text("port: 8317\ncodex-api-key:\n" + "".join(
            f'  - api-key: "synthetic-key-{index}"\n    base-url: "https://{host}/v1"\n'
            '    models:\n      - name: "gpt-9.1"\n        alias: ""\n'
            for index, host in enumerate(self.UPSTREAMS)), encoding="utf-8")
        self.accounts.write_text("".join(
            f"https://{host},synthetic-key-{index},codex\n" for index, host in enumerate(self.UPSTREAMS)),
            encoding="utf-8")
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
        self.platform_calls = self.stack.enter_context(
            patch("site_inventory._inspect_donehub_status", return_value={
                "detected": False, "status": "not_detected", "http_status": 404}))
        self.catalog_calls = self.stack.enter_context(
            patch("site_inventory.inspect_donehub_catalog", return_value={"complete": False, "http_status": 404}))
        self.proxy_calls = self.stack.enter_context(
            patch("site_inventory._windows_system_proxy_json", return_value=None))
        self.settings_calls = self.stack.enter_context(patch("sub2api_detection._public_settings", return_value=False))
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=copy.deepcopy(self.PLAN)))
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

    def run_main(self, deny, *extra):
        del self.probed[:]
        del self.logged[:]
        self.platform_calls.reset_mock()
        self.catalog_calls.reset_mock()
        self.proxy_calls.reset_mock()
        self.settings_calls.reset_mock()
        self.sites.write_text("version: 1\nglobal:\n  probe-deny:\n" + "".join(
            f'    - "{entry}"\n' for entry in deny) + "sites: []\n", encoding="utf-8")
        args = ["--target", "official", "--config", str(self.config), "--accounts", str(self.accounts),
                "--out", str(self.output), "--no-contracts", "--no-vendor-sources",
                "--sites", str(self.sites), *extra]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            result = generate_fixture(core, args)
        for request in (self.platform_calls.call_args_list + self.proxy_calls.call_args_list
                        + self.catalog_calls.call_args_list + self.settings_calls.call_args_list):
            self.assertTrue(pm.probe_allowed(request.args[0], deny)[0], request.args[0])
        return result

    def origins(self):
        return sorted({target["origin"] for target in self.probed})

    def test_ip_deny_spellings_apply_to_selected_routes(self):
        for rule in ("127.0.0.1", "127.1", "2130706433", "0x7f000001", "0177.0.0.1", "[::ffff:127.0.0.1]"):
            with self.subTest(rule=rule):
                self.assertEqual(self.run_main([rule], "--probe-site", "127.0.0.1"), 0)
                self.assertEqual(self.origins(), [])
                self.assertEqual(self.run_main([rule], "--probe-site", "allowed.fixture.invalid"), 0)
                self.assertEqual(self.origins(), ["https://allowed.fixture.invalid/v1"])

    def test_naming_the_listed_address_explicitly_does_not_help(self):
        for site in ("127.1", "2130706433", "127.0.0.1", "[::ffff:7f00:1]"):
            with self.subTest(site=site):
                self.assertEqual(self.run_main(["0x7f000001"], "--probe-site", site), 0)
                self.assertEqual(self.probed, [])

    def test_entry_that_names_no_definite_address_refuses_detection(self):
        self.assertEqual(self.run_main(["256.1.1.1"], "--probe-site", "allowed.fixture.invalid"), 0)
        self.assertEqual(self.probed, [])
        self.assertEqual(len([line for line in self.logged if "未执行" in line and "认不出来" in line]), 1)

    def test_unrelated_deny_rule_does_not_suppress_an_explicit_batch(self):
        self.assertEqual(self.run_main(["other.fixture.invalid"], "--probe-all"), 0)
        expected_by_host = {}
        for host in self.UPSTREAMS:
            if pm.probe_allowed(host, ["other.fixture.invalid"])[0]:
                expected_by_host.setdefault(pm.normalize_host(host), f"https://{host}/v1")
        self.assertTrue(self.platform_calls.called)
        self.assertTrue(self.catalog_calls.called)
        self.assertEqual(self.origins(), sorted(expected_by_host.values()))
        self.assertTrue(self.output.exists())


class EvidenceReuseDenyPolicyTests(unittest.TestCase):
    """--client-evidence 不发请求，但被禁站的旧证据不能拿来改配置。"""

    def setUp(self):
        case_type = evidence_fixture.ClientCompatibilityEvidenceTests
        self.fx = case_type(next(name for name in dir(case_type) if name.startswith("test_")))
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        for name, value in (("PROBE_DENY_PROBLEM", ""), ("PROBE_DENY_EXTRA", set())):
            patcher = patch.object(core, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)

    def rebind(self, host):
        """把夹具里的账号和证据整体换到另一个上游地址，签名照常有效。"""
        fx = self.fx
        fx.lines = [line.replace("fixture.invalid", host) for line in fx.lines]
        fx.accounts = [core.Account(a.lineno, "https://" + host, a.api_key, a.types) for a in fx.accounts]
        fx.result = fx.make_result()
        endpoint = ("https://" + host).encode()
        fx.result["endpoint_sha256"] = hashlib.sha256(endpoint).hexdigest()
        fx.result["credential_hmac_sha256"] = hmac.new(
            fx.key.encode(), b"claude-api-key\0" + endpoint, hashlib.sha256).hexdigest()
        fx.write()

    def test_unreadable_deny_list_stops_reuse(self):
        self.assertTrue(self.fx.apply()[1]["applied"])          # 对照：名单可用时照常复用
        with patch.object(core, "PROBE_DENY_PROBLEM", "synthetic: C:/secret-dir/declaration unreadable"):
            result, summary = self.fx.apply()
        self.assertEqual(result, self.fx.lines)
        self.assertFalse(summary["applied"])
        self.assertFalse(summary["reused_basic_task_evidence"])
        self.assertEqual(summary["category"], "ignored")
        self.assertEqual(summary["reason"], "deny_policy_unavailable")
        self.assertEqual(summary["network_requests"], 0)
        for private in ("synthetic", "secret-dir", "unreadable", self.fx.key, "fixture.invalid"):
            self.assertNotIn(private, json.dumps(summary))

    def test_unreadable_deny_list_stops_reuse_before_any_file_is_read(self):
        with patch.object(core, "PROBE_DENY_PROBLEM", "synthetic: unreadable"), \
                patch.object(evidence, "_read_result", side_effect=AssertionError("no evidence read")), \
                patch.object(evidence.runtime, "_digest", side_effect=AssertionError("no binary read")):
            self.assertEqual(self.fx.apply()[1]["reason"], "deny_policy_unavailable")

    def test_evidence_of_a_listed_site_is_not_reused(self):
        for rule in ("fixture.invalid", "FIXTURE.invalid.", "https://fixture.invalid:443/v1", "invalid"):
            with self.subTest(rule=rule), patch.object(core, "PROBE_DENY_EXTRA", {rule}):
                result, summary = self.fx.apply()
                self.assertEqual(result, self.fx.lines)
                self.assertFalse(summary["applied"])
        with patch.object(core, "PROBE_DENY_EXTRA", {"other.fixture.invalid"}):
            self.assertTrue(self.fx.apply()[1]["applied"])

    def test_unrecognizable_list_entry_stops_reuse(self):
        with patch.object(core, "PROBE_DENY_EXTRA", {"*.example.com"}):
            self.assertFalse(self.fx.apply()[1]["applied"])

    def test_listed_address_in_another_spelling_is_not_reused(self):
        self.rebind("127.1")
        self.assertTrue(self.fx.apply()[1]["applied"])          # 对照：这份证据本身是合格的
        for rule in ("127.0.0.1", "2130706433", "[::ffff:127.0.0.1]"):
            with self.subTest(rule=rule), patch.object(core, "PROBE_DENY_EXTRA", {rule}):
                result, summary = self.fx.apply()
                self.assertEqual(result, self.fx.lines)
                self.assertFalse(summary["applied"])


class PairVerificationSingleRoundTests(unittest.TestCase):
    """配对验证不经过 probe.py 的节流，它自己的边界是：每一步一条隧道，直连不过就停。"""

    def setUp(self):
        case_type = binding_fixture.CompatibilityBindingTests
        self.fx = case_type(next(name for name in dir(case_type) if name.startswith("test_")))
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        forbid_network(self.stack)
        self.client = Path(self.fx.temp.name) / "pair-client.exe"
        self.runtime = Path(self.fx.temp.name) / "pair-runtime.exe"
        self.client.write_bytes(b"synthetic-client")
        self.runtime.write_bytes(b"synthetic-runtime")
        digest = hashlib.sha256(self.client.read_bytes()).hexdigest()
        self.stack.enter_context(patch.dict(transport.SUPPORTED_CLIENTS, {digest: "2.1.312"}, clear=True))
        self.stack.enter_context(patch.object(pm, "PROBE_DENY_EXTRA", set()))

    def pair(self, cli_results):
        """跑一次真实的 verify_claude_pair，只把隧道、CLI 进程和 CPA 进程换成记录用的假件。

        第二步开始前它会在本机 bind 一个端口取空闲端口号（不连接、不出本机），这一步保留。
        """
        key, model = "synthetic-upstream-secret", "gpt-9.1-sol"
        document = {"request-retry": 0, "proxy-url": "direct", "claude-api-key": [{
            "api-key": key, "base-url": "https://" + SITE, "request-retry": 0, "native-messages": True,
            "models": [{"name": model, "alias": ""}], "fingerprint-profile": "claude-code-cli"}]}
        tunnels, cpa_starts = [], []
        good = {"allowed_tunnels": 1, "upstream_connect_attempts": 1, "rejected_requests": 0,
                "active_handlers": 0, "client_to_upstream_bytes": 10, "upstream_to_client_bytes": 11,
                "byte_budget_exceeded": False, "tunnel_timeout": False}

        class Tunnel:
            url = "http://127.0.0.1:23456"

            def __init__(inner, **kwargs):
                tunnels.append(kwargs["host"])

            def __enter__(inner):
                return inner

            def __exit__(inner, *_exc):
                return False

            def snapshot(inner):
                return dict(good)

        @contextmanager
        def cpa(*_args, receipt, **_kwargs):
            cpa_starts.append(1)
            receipt.update(started=True, stopped=False)
            try:
                yield
            finally:
                receipt["stopped"] = True

        with patch.object(transport, "_StrictConnectProxy", Tunnel), \
                patch.object(transport, "_cpa_process", cpa), \
                patch.object(transport.time, "sleep", lambda _seconds: None), \
                patch.object(transport, "_run_cli", side_effect=list(cli_results)) as run:
            report = transport.verify_claude_pair(
                endpoint="https://" + SITE, key=key, model=model, candidate_document=document,
                runtime_binary=self.runtime, runtime_sha256=hashlib.sha256(self.runtime.read_bytes()).hexdigest(),
                client_binary=self.client, enabled=True)
        return report, run.call_count, tunnels, cpa_starts

    @staticmethod
    def cli_failure(status, kind, code):
        message = "API Error: %d %s" % (status, json.dumps({"error": {"type": kind, "code": code}}))
        raw = json.dumps({"type": "result", "subtype": "error_during_execution", "is_error": True,
                          "result": message, "num_turns": 1, "usage": {"output_tokens": 0}}).encode()
        return {**transport._summarize_cli_output(1, False, raw, b""), "process_stopped": True}

    def test_block_on_the_direct_step_ends_the_verification(self):
        for status, kind, code in ((429, "rate_limit_error", "rate_limit_exceeded"),
                                   (403, "permission_error", "forbidden"),
                                   (403, "permission_error", "unsupported_client")):
            with self.subTest(status=status, code=code):
                failure = self.cli_failure(status, kind, code)
                self.assertEqual(failure["failure_diagnostics"]["reported_http_codes"], [status])
                report, cli_runs, tunnels, cpa_starts = self.pair([failure])
                # 直连那一步被拦：只开过一条隧道、只起过一次 CLI，第二步（经 CPA）完全没有发生。
                self.assertEqual((cli_runs, tunnels, cpa_starts), (1, [SITE], []))
                self.assertEqual(report["attempts"], {"direct": 1, "cpa": 0})
                self.assertFalse(report["complete"])
                self.assertEqual(report["automatic_retries"], 0)
                self.assertEqual(report["max_tunnels_per_leg"], 1)

    def test_a_full_verification_opens_at_most_one_tunnel_per_step(self):
        success = {"semantic_success": True, "category": "cli_task_success", "process_stopped": True,
                   "num_turns": 1, "usage": {"output_tokens": 1}}
        blocked = self.cli_failure(429, "rate_limit_error", "rate_limit_exceeded")
        report, cli_runs, tunnels, cpa_starts = self.pair([success, blocked])
        # 两步各一条隧道、各一次 CLI；第二步被 429 之后没有第三次。
        self.assertEqual((cli_runs, tunnels, cpa_starts), (2, [SITE, SITE], [1]))
        self.assertEqual(report["attempts"], {"direct": 1, "cpa": 1})
        self.assertEqual(report["category"], "cpa_mismatch")
        self.assertFalse(report["complete"])

    def test_reference_client_is_told_not_to_retry(self):
        environment = transport._environment(Path(self.fx.temp.name))
        self.assertEqual(environment["CLAUDE_CODE_MAX_RETRIES"], "0")
        self.assertEqual(environment["CLAUDE_CODE_NONSTREAMING_TIMEOUT_RETRIES"], "0")

    def test_binding_calls_the_transport_once_and_never_again_after_a_block(self):
        for category in ("direct_capacity_failure", "direct_client_restriction",
                         "direct_transport_or_api_failure", "cpa_mismatch"):
            with self.subTest(category=category):
                calls = []

                def driver(**kwargs):
                    calls.append(kwargs["endpoint"])
                    return {"category": category, "complete": False,
                            "attempts": {"direct": 1, "cpa": 0}}
                result, report = self.fx.run_binding(driver=driver)
                self.assertEqual(len(calls), 1)
                self.assertEqual(result, self.fx.lines)
                self.assertFalse(report["applied"])


class RateLimitBackoffTests(FakeSiteCase):
    def run_round(self):
        """生成器一轮检测的样子：同站两把 Key、两个段，外加两个身份目标。返回 (结果, 实际发出的请求数)。"""
        before = len(self.sent)
        results = pm.probe_many([self.target("k1"), self.target("k2"),
                                 self.target("k1", section="codex-api-key"),
                                 self.target("k1", True), self.target("k2", True)], concurrency=1)
        return results, len(self.sent) - before

    def one(self):
        """只有一个目标的一轮（不耗假时钟）。返回实际发出的请求数。"""
        before = len(self.sent)
        pm.probe_many([self.target("k1")], concurrency=1)
        return len(self.sent) - before

    def test_429_without_retry_after_keeps_the_site_quiet_on_the_next_run(self):
        # 界面进程里再点一次「生成」就是同一进程的下一轮：上一轮刚被限流的站不该马上再挨一次。
        quiet = getattr(pm, "PACE_429_NO_HINT_WAIT", pm.PACE_MAX_429_WAIT)
        self.serve(lambda *_a: (429, b'{"error":"rate"}', {}))
        _results, first = self.run_round()
        self.assertEqual(first, 1)
        blocked_at = self.sent[0][0]
        for wait in (1.0, 10.0, 20.0):
            with self.subTest(wait=wait):
                self.clock[0] += wait
                self.assertLess(self.clock[0] - blocked_at, quiet)
                results, again = self.run_round()
                self.assertEqual(again, 0)
                self.assertEqual(results[0].http_status, 429)
                self.assertIn("退避", results[0].errors[0])
                self.assertFalse(results[1].attempted)
        # 退避有尽头：过了这段时间，下一轮照常可以再试一次。
        self.clock[0] = blocked_at + quiet + 1.0
        self.assertEqual(self.one(), 1)

    def test_tls_handshake_also_waits_out_the_backoff(self):
        self.serve(lambda *_a: (429, b"{}", {}))
        pm.probe_many([self.target("k1")], concurrency=1)
        self.clock[0] += 10.0
        ok, note = pm._handshake(SITE, 443, False, enabled=True)
        self.assertFalse(ok)
        self.assertIn("退避", note)

    def test_backoff_given_by_the_site_is_followed_as_is(self):
        # 站方明说了多久之后再来，就按它说的办：短的不拉长，长的不截短。
        for retry_after, quiet, sends_again in (("5", 4.0, 6.0), ("120", 110.0, 121.0), ("0", None, 2.5)):
            with self.subTest(retry_after=retry_after):
                del self.sent[:]
                pm._HOST_COOLDOWN_UNTIL.clear()
                pm._HOST_LAST_FINISHED.clear()
                self.serve(lambda *_a, _value=retry_after: (429, b"{}", {"Retry-After": _value}))
                start = self.clock[0]
                self.assertEqual(self.one(), 1)
                if quiet is not None:
                    self.clock[0] = start + quiet
                    self.assertEqual(self.one(), 0)
                self.clock[0] = start + sends_again
                self.assertEqual(self.one(), 1)

    def test_nothing_else_is_sent_to_the_site_within_the_same_run(self):
        self.serve(lambda method, _path, _count:
                   (200, MODEL_LIST, {}) if method == "GET" else (429, b"{}", {}))
        for concurrency in (1, 4):
            with self.subTest(concurrency=concurrency):
                del self.sent[:]
                pm._HOST_COOLDOWN_UNTIL.clear()
                pm._HOST_LAST_FINISHED.clear()
                pm.probe_many([self.target("k1", True), self.target("k2", True), self.target("k3", True)],
                              concurrency=concurrency)
                self.assertEqual([method for _t, method, _h, _p in self.sent], ["GET", "POST"])

    def test_other_sites_are_not_held_back_by_one_sites_backoff(self):
        self.serve(lambda *_a: (429, b"{}", {}))
        pm.probe_many([self.target("k1")], concurrency=1)
        self.serve(lambda *_a: (200, MODEL_LIST, {}))
        self.clock[0] += 5.0
        results = pm.probe_many([self.target("k1"), self.target("k1", host="other.fixture.invalid")],
                                concurrency=1)
        self.assertEqual([host for _t, _m, host, _p in self.sent], [SITE, "other.fixture.invalid"])
        self.assertEqual(len(results[1].models), 2)


if __name__ == "__main__":
    unittest.main()
