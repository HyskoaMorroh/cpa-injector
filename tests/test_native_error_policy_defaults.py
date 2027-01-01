"""Native passthrough defaults must not manufacture credential cooling policy."""
import re
import unittest
from unittest.mock import patch

import test_native_four_provider_generation as four

core = four.core
common = four.common
RULES = [{"status": 403, "match": ["operator fixture quota"], "action": "stop-and-cooldown"}]


class NativeErrorPolicyDefaultsTests(unittest.TestCase):
    setUp = four.NativeFourProviderGenerationTests.setUp
    run_main = four.NativeFourProviderGenerationTests.run_main
    account = four.NativeFourProviderGenerationTests.account
    source = four.NativeFourProviderGenerationTests.source
    output_entries = four.NativeFourProviderGenerationTests.output_entries

    def declaration(self, section, props=None, key_props=None):
        self.sites.write_text(common.yaml.safe_dump({"sites": [{"host": "fixture.invalid", "sections": {
            section: {"mode": "append", "props": props or {}, "key-props": key_props or {}}
        }}]}), encoding="utf-8")

    def test_new_native_credentials_carry_bounded_cooling_rules(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.assertEqual(self.run_main(), 0)
                item = self.output_entries(section)[0]
                self.assertTrue(item[flag])
                # 用户要求「可以冷却但时间不能太长」：新凭证带上有界冷却规则，
                # 规则内容与 COOLDOWN_RULES 同源，时长由全局值收敛。
                self.assertEqual(item.get("request-scoped-errors"), core.cooldown_rules_value())

    def test_existing_native_entries_without_policy_remain_neutral(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.source(kind, section, **{flag: True})
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output_entries(section)[0].get("request-scoped-errors"), [])
                self.config.write_bytes(self.output.read_bytes())
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output_entries(section)[0].get("request-scoped-errors"), [])

    def test_existing_operator_rules_and_comments_are_preserved_exactly(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.source(kind, section, **{flag: True, "request-scoped-errors": RULES})
                text = self.config.read_text(encoding="utf-8").replace("    request-scoped-errors:",
                    "    # operator rule remains intentional\n    request-scoped-errors:")
                self.config.write_text(text, encoding="utf-8")
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.output_entries(section)[0]["request-scoped-errors"], RULES)
                self.assertIn("# operator rule remains intentional", self.output.read_text(encoding="utf-8"))

    def test_section_and_flat_key_declarations_keep_explicit_policy(self):
        for kind, section, _flag, _root in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.declaration(section, props={"request-scoped-errors": RULES})
                self.assertEqual(self.run_main(sites=True), 0)
                self.assertEqual(self.output_entries(section)[0]["request-scoped-errors"], RULES)
                if kind != "openai":
                    override = [{"status": 400, "match": ["key fixture route"], "action": "stop"}]
                    self.declaration(section, props={"request-scoped-errors": RULES},
                        key_props={"synthetic-provider-key": {"request-scoped-errors": override}})
                    self.assertEqual(self.run_main(sites=True), 0)
                    self.assertEqual(self.output_entries(section)[0]["request-scoped-errors"], override)

    def test_explicit_empty_rules_override_existing_cooling(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.source(kind, section, **{flag: True, "request-scoped-errors": RULES})
                self.declaration(section, props={"request-scoped-errors": []})
                self.assertEqual(self.run_main(sites=True), 0)
                self.assertEqual(self.output_entries(section)[0]["request-scoped-errors"], [])

    def test_legacy_optout_retains_legacy_cooling_defaults(self):
        for kind, section, flag, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.declaration(section, props={flag: False})
                self.assertEqual(self.run_main(sites=True), 0)
                self.assertFalse(self.output_entries(section)[0][flag])
                self.assertTrue(self.output_entries(section)[0].get("request-scoped-errors"))

    def test_final_selfcheck_rejects_unrequested_native_cooling(self):
        original = core.apply_plan
        def add_rules(*args, **kwargs):
            lines = original(*args, **kwargs)
            # 各段排版不同（有的走 yaml dump、有的走手写渲染，引号有无不一），
            # 这里用正则统一改写动作，确保真的篡改到规则。
            pattern = re.compile(r"action:\s*[\"']?continue-and-cooldown[\"']?")
            text = pattern.sub("action: stop-and-cooldown", "\n".join(lines))
            return text.splitlines()
        for kind, _section, _flag, _root in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                with patch.object(core, "apply_plan", side_effect=add_rules):
                    with self.assertRaises(core.InjectorError):
                        self.run_main()
                self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
