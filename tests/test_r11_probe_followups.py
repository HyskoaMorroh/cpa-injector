"""禁探名单里认不出来的条目不能悄悄失效；原因要说对。

  1. 名单项解析不出主机（"//host"、"https:///host"、"/host"、一项里夹着换行或制表符）——此前被静默丢掉，
     名单里要禁的站照常被检测，日志里一个字都没有；
  2. 名单里有检测模块认不出来的条目（如 *.example.com）时做配对验证或证据复用——此前每个站都被报成
     「该站被永久禁止」，看不出真正的原因是名单里有一行要改写。

（键名写成 probe_deny 的情形见 test_r11_main_followups.py。）
全部为合成数据；probe_many 是替身，不发任何网络请求。
"""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import test_r9_main_integration as integration

ALLOWED = "https://allowed.fixture.invalid"
DENIED = "https://denied.fixture.invalid"
NO_HOST_ENTRIES = ("//denied.fixture.invalid", "https:///denied.fixture.invalid", "/denied.fixture.invalid",
                   "other.fixture.invalid\ndenied.fixture.invalid", "other.fixture.invalid\tdenied.fixture.invalid")


class DenyEntryParsingTests(unittest.TestCase):
    def test_entries_that_name_no_host_are_rejected_with_their_position(self):
        for entry in NO_HOST_ENTRIES:
            with self.subTest(entry=repr(entry)):
                with self.assertRaises(core.InjectorError) as caught:
                    core._probe_deny_hosts(["good.fixture.invalid", entry])
                self.assertIn("第 2 项", str(caught.exception))
                self.assertNotIn("denied.fixture.invalid", str(caught.exception), "报错里不抄名单内容")

    def test_ordinary_entries_are_read_as_before(self):
        self.assertEqual(core._probe_deny_hosts(["Example.COM", "https://a.fixture.invalid/v1", "b.fixture.invalid:8443",
                                                 "  padded.fixture.invalid  ", " ", "2001:db8::2"]),
                         {"example.com", "a.fixture.invalid", "b.fixture.invalid:8443", "padded.fixture.invalid",
                          "[2001:db8::2]"})
        self.assertEqual(core._probe_deny_hosts(None), set())
        self.assertEqual(core._probe_deny_hosts([]), set())

    def test_an_entry_with_a_space_is_kept_so_that_detection_refuses_to_run(self):
        # 中间带空格的项原样留在名单里：检测模块认不出它，于是整次不检测（见 _run_probes）。
        import probe
        kept = core._probe_deny_hosts(["foo bar.fixture.invalid"])
        self.assertEqual(len(kept), 1)
        self.assertEqual(probe.normalize_host(next(iter(kept))), "")

    def test_an_unquoted_number_that_yaml_already_changed_is_rejected(self):
        # 没加引号的 10.10 被 YAML 读成浮点数 10.1：禁掉的是另一个地址。
        import yaml
        parsed = yaml.safe_load("probe-deny:\n  - 10.10\n  - 127.10\n")["probe-deny"]
        self.assertEqual([type(item) for item in parsed], [float, float])
        for item in (parsed[0], True, {"host": "a.fixture.invalid"}, ["a.fixture.invalid"]):
            with self.subTest(item=repr(item)):
                with self.assertRaises(core.InjectorError) as caught:
                    core._probe_deny_hosts(["good.fixture.invalid", item])
                self.assertIn("第 2 项", str(caught.exception))
                self.assertIn("引号", str(caught.exception))
        # 加了引号的同一串字符、十进制整数（IP 的一种合法写法）、空项照旧。
        self.assertEqual(core._probe_deny_hosts(["10.10", None]), {"10.10"})
        self.assertEqual(core._probe_deny_hosts([2130706433]), {"2130706433"})


class DenyKeySpellingTests(unittest.TestCase):
    def test_other_misspellings_and_a_top_level_key_are_recognised(self):
        for key in ("probe_deny", "PROBE_DENY", "Probe-Deny", "probeDeny", "probe deny"):
            with self.subTest(key=key):
                problem = core._probe_deny_key_problem({key: ["denied.fixture.invalid"]})
                self.assertIn(key, problem)
                self.assertIn("probe-deny", problem)
                self.assertNotIn("denied.fixture.invalid", problem)
        for key in ("probe-deny", "PROBE_DENY"):
            with self.subTest(top_level=key):
                problem = core._probe_deny_key_problem({}, {"version": 1, key: ["denied.fixture.invalid"], "global": {}})
                self.assertIn("global 下面", problem)
                self.assertNotIn("denied.fixture.invalid", problem)

    def test_the_right_key_and_unrelated_keys_are_not_a_problem(self):
        document = {"version": 1, "global": {"probe-deny": [], "probe-all": False, "my-remark": "x"}, "sites": [], "notes": "y"}
        self.assertEqual(core._probe_deny_key_problem(document["global"], document), "")


class DeniedSiteIsNeverProbedTests(integration.ProbeHarness):
    RUN = ("--no-contracts", "--no-vendor-sources", "--probe-site", ALLOWED)

    def probed_with(self, body, *arguments):
        self.claude_source(ALLOWED, DENIED)
        self.answers = {ALLOWED: ["claude-synthetic-1"], DENIED: ["claude-synthetic-1"]}
        self.sites.write_text(body, encoding="utf-8")
        del self.probed[:]
        try:
            self.run_main(*arguments, "--sites", str(self.sites), *self.RUN)
        except core.InjectorError:
            pass                  # 声明文件整份被拒也可以：重要的是没有检测
        return sorted({target["origin"] for target in self.probed})

    def test_an_entry_that_names_no_host_stops_detection_instead_of_being_dropped(self):
        for entry in ('"//denied.fixture.invalid"', '"https:///denied.fixture.invalid"', '"/denied.fixture.invalid"'):
            for arguments in ((), ("--no-sites",)):
                with self.subTest(entry=entry, arguments=arguments):
                    body = "version: 1\nglobal:\n  probe-deny:\n    - %s\nsites: []\n" % entry
                    self.assertEqual(self.probed_with(body, *arguments), [], "名单认不出来时一个站都不检测")

    def test_an_unquoted_two_part_address_does_not_let_the_listed_site_be_probed(self):
        # 名单和上游地址写的是同一串字符（10.10），名单那一项没加引号。
        self.claude_source(ALLOWED, "https://10.10")
        self.answers = {ALLOWED: ["claude-synthetic-1"], "https://10.10": ["claude-synthetic-1"]}
        self.sites.write_text("version: 1\nglobal:\n  probe-deny:\n    - 10.10\nsites: []\n", encoding="utf-8")
        for arguments in ((), ("--no-sites",)):
            with self.subTest(arguments=arguments):
                del self.probed[:]
                try:
                    self.run_main(*arguments, "--sites", str(self.sites), *self.RUN)
                except core.InjectorError as refused:
                    self.assertIn("引号", str(refused))
                self.assertEqual(self.probed, [])

    def test_keys_written_in_other_wrong_ways_stop_detection_and_say_so(self):
        for body in ("version: 1\nglobal:\n  PROBE_DENY:\n    - denied.fixture.invalid\nsites: []\n",
                     "version: 1\nglobal:\n  probeDeny: [denied.fixture.invalid]\nsites: []\n",
                     "version: 1\nprobe-deny:\n  - denied.fixture.invalid\nsites: []\n"):
            for arguments in ((), ("--no-sites",)):
                with self.subTest(body=body.split("\n")[1:3], arguments=arguments):
                    del self.warnings[:]
                    self.assertEqual(self.probed_with(body, *arguments), [])
                    said = [line for line in self.warnings if "probe-deny" in line]
                    self.assertTrue(said, self.warnings)
                    self.assertFalse([line for line in said if "denied.fixture.invalid" in line], "说明里不抄名单内容")

    def test_a_correct_list_still_lets_the_other_sites_be_probed(self):
        body = "version: 1\nglobal:\n  probe-deny:\n    - denied.fixture.invalid\nsites: []\n"
        for arguments in ((), ("--no-sites",)):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.probed_with(body, *arguments), [ALLOWED])


class UnrecognisedEntryIsNamedAsTheReasonTests(integration.RefreshProbeDenyTests):
    WILDCARD = "version: 1\nglobal:\n  probe-deny:\n    - '*.other.fixture.invalid'\nsites: []\n"

    def test_pairing_and_evidence_runs_learn_that_the_list_itself_is_the_problem(self):
        self.sites.write_text(self.WILDCARD, encoding="utf-8")
        for given in ({"verify_client": "claude-code"}, {"client_evidence": "evidence.json"}):
            with self.subTest(given=given):
                del self.warned[:]
                core._refresh_probe_deny(self.args(sites=str(self.sites), **given))
                self.assertIn("认不出", core.PROBE_DENY_PROBLEM)
                self.assertNotIn("other.fixture.invalid", core.PROBE_DENY_PROBLEM, "原因里不抄名单内容")
                self.assertEqual(len(self.warned), 1, self.warned)
                self.assertIn("认不出", self.warned[0])

    def test_detection_keeps_its_own_more_specific_message_for_this_case(self):
        # 线上检测那条路径在 _run_probes 里点名认不出来的条目并整次不检测，不走「名单读不出来」的说法。
        self.sites.write_text(self.WILDCARD, encoding="utf-8")
        core._refresh_probe_deny(self.args(sites=str(self.sites), probe_all=True))
        self.assertEqual(core.PROBE_DENY_PROBLEM, "")
        self.assertEqual(core.PROBE_DENY_EXTRA, {"*.other.fixture.invalid"})

    def test_a_list_whose_entries_are_all_understood_is_not_a_problem(self):
        core._refresh_probe_deny(self.args(sites=str(self.sites), verify_client="claude-code"))
        self.assertEqual(core.PROBE_DENY_PROBLEM, "")
        self.assertEqual(self.warned, [])


if __name__ == "__main__":
    unittest.main()
