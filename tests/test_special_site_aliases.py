"""Codex special-site aliases: AnyRouter/AgentRouter/zzzcoding, new models included."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cpa_account_injector as core


class SpecialSiteAliasTests(unittest.TestCase):
    # 特殊站点每个模型成对注册：裸名在前（真实模型名可达），站点 alias 在后（加密域隔离）。
    def test_anyrouter_new_model_gets_site_alias(self):
        specs = core.model_specs_for(
            "anyrouter.top", core.SECTION_CODEX, ["gpt-9.9-brand-new"]
        )
        self.assertEqual([(s.name, s.alias, s.force_mapping) for s in specs],
                         [("gpt-9.9-brand-new", "", False),
                          ("gpt-9.9-brand-new", "gpt-9.9-brand-new-any", True)])

    def test_agentrouter_existing_models_get_site_aliases(self):
        specs = core.model_specs_for(
            "agentrouter.org", core.SECTION_CODEX,
            ["gpt-6-astra", "gpt-6.1-sol", "gpt-5.6-sol"],
        )
        self.assertEqual(
            [s.alias for s in specs],
            ["", "gpt-6-astra-agt", "", "gpt-6.1-sol-agt", "", "gpt-5.6-sol-agt"],
        )
        self.assertEqual([s.force_mapping for s in specs], [False, True] * 3)

    def test_zzzcoding_new_model_gets_site_alias(self):
        specs = core.model_specs_for(
            "api666.zzzcoding.org", core.SECTION_CODEX, ["gpt-9.9-kiro"]
        )
        self.assertEqual([(s.alias, s.force_mapping) for s in specs],
                         [("", False), ("gpt-9.9-kiro-zcod", True)])

    def test_merge_keeps_plain_and_alias_registrations_apart(self):
        # 既有配置里裸名与 alias 两条并存时，合并元数据不得把裸名那条也变成 alias。
        specs = core.model_specs_for("agentrouter.org", core.SECTION_CODEX, ["gpt-9.9-pair"])
        existing = [{"name": "gpt-9.9-pair", "alias": ""},
                    {"name": "gpt-9.9-pair", "alias": "gpt-9.9-pair-agt", "force-mapping": True}]
        merged = core.merge_existing_model_specs(core.SECTION_CODEX, "agentrouter.org", specs, existing)
        self.assertEqual([(s.alias, s.force_mapping) for s in merged],
                         [("", False), ("gpt-9.9-pair-agt", True)])
        # 既有配置只有 alias 一条（旧版产物）时同样要补回裸名。
        merged = core.merge_existing_model_specs(core.SECTION_CODEX, "agentrouter.org", specs, existing[1:])
        self.assertEqual([(s.alias, s.force_mapping) for s in merged],
                         [("", False), ("gpt-9.9-pair-agt", True)])

    def test_other_codex_site_keeps_canonical_model(self):
        specs = core.model_specs_for(
            "ordinary.example", core.SECTION_CODEX, ["gpt-6-astra"]
        )
        self.assertEqual(specs[0].alias, "")
        self.assertFalse(specs[0].force_mapping)

    def test_special_site_alias_not_applied_to_claude(self):
        specs = core.model_specs_for(
            "anyrouter.top", core.SECTION_CLAUDE, ["claude-opus-5-5"]
        )
        self.assertEqual(specs[0].alias, "")
        self.assertFalse(specs[0].force_mapping)


if __name__ == "__main__":
    unittest.main()
