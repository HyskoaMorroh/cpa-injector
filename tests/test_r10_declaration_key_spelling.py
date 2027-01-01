"""站点声明文件里把连字符写成下划线的键（key_props、probe_deny 等）不能被静默忽略。

YAML 不会报错，这类键只是没有生效：写的人以为按键属性或禁探名单已经在用。
这里只核对「这种明确的笔误会被点名」，以及「别的不认识的键、正确的写法不受影响」。
禁探名单的键写错时还要记成「名单读不出来」（之后的检测据此拒绝，经 main 的用例在
test_r11_main_followups.py）。
全部为合成数据，不联网。
"""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cpa_account_injector as core  # noqa: E402

GLOBALS = ("SITE_SECTIONS", "ACTIVE_ALIAS_SUFFIXES", "ACTIVE_STRIPPABLE_SUFFIXES", "DERIVE_FIELDS", "SITES_SOURCE",
           "PROBE_ENABLED_HOSTS", "PROBE_DENY_EXTRA", "PROBE_ALL", "UPDATE_ENABLED_HOSTS", "PROBE_DENY_PROBLEM",
           "THINKING_LEVELS_ALLOWED")


class DeclarationKeySpellingTests(unittest.TestCase):
    def setUp(self):
        saved = {name: getattr(core, name) for name in GLOBALS}
        self.addCleanup(lambda: [setattr(core, name, value) for name, value in saved.items()])
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "custom_models.yaml")

    def load(self, text):
        with open(self.path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        warned = []
        with patch.object(core, "warn", side_effect=warned.append), patch.object(core, "log"):
            core.load_sites(self.path, {})
        return os.linesep.join(warned)

    def test_underscore_spellings_are_named_with_the_right_spelling(self):
        output = self.load(
            "global:\n  probe_deny: [denied.fixture.invalid]\n"
            "sites:\n  - host: site.fixture.invalid\n    sections:\n      codex-api-key:\n        mode: append\n"
            "        base_path: /v1\n        key_props:\n          synthetic-key-0001: {priority: 5}\n")
        for wrong, right in (("probe_deny", "probe-deny"), ("base_path", "base-path"), ("key_props", "key-props")):
            lines = [line for line in output.splitlines() if wrong in line]
            self.assertEqual(len(lines), 1, output)
            self.assertIn(right, lines[0])
        self.assertIn("site.fixture.invalid/codex-api-key", output)
        self.assertNotIn("synthetic-key-0001", output, "提示里不带密钥")
        # 写错的键确实没有生效：这正是要提醒的原因。
        self.assertEqual(set(core.PROBE_DENY_EXTRA), set())
        # 禁探名单的键写错不只是提醒：记成「名单读不出来」，之后的检测据此整次拒绝。
        self.assertIn("probe_deny", core.PROBE_DENY_PROBLEM)
        self.assertNotIn("denied.fixture.invalid", core.PROBE_DENY_PROBLEM)
        spec = core.SITE_SECTIONS[("site.fixture.invalid", "codex-api-key")]
        self.assertEqual((spec.base_path, dict(spec.key_props)), (None, {}))

    def test_correct_spellings_and_other_unknown_keys_are_silent(self):
        output = self.load(
            "version: 1\nglobal:\n  probe-deny: [denied.fixture.invalid]\n  my-remark: kept by the window\n"
            "sites:\n  - host: site.fixture.invalid\n    owner: someone\n    sections:\n      codex-api-key:\n"
            "        mode: append\n        base-path: /v1\n        reviewed-by: someone\n")
        self.assertNotIn("没有生效", output)
        self.assertEqual(set(core.PROBE_DENY_EXTRA), {"denied.fixture.invalid"})
        self.assertEqual(core.PROBE_DENY_PROBLEM, "")
        self.assertEqual(core.SITE_SECTIONS[("site.fixture.invalid", "codex-api-key")].base_path, "/v1")


if __name__ == "__main__":
    unittest.main()
