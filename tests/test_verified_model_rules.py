"""Selection boundaries shared by live, saved and operator-provided directories."""
import unittest
from unittest.mock import patch

import cpa_account_injector as core
import site_inventory
from probe import ProbeResult
from tools.model_scope_audit import site_scope_comparison
from tools.independent_model_audit import audit_snapshot


class VerifiedModelRulesTests(unittest.TestCase):
    def setUp(self):
        self.host = "catalog.fixture.invalid"
        self.base = "https://" + self.host + "/v1"
        self.section = core.SECTION_GEMINI
        self.records = {}
        data = {self.host: {"site": {"credential_model_lists": self.records}}}
        state = patch.multiple(core, SITE_MODEL_INVENTORY=data, ACTIVE_CATALOG={}, SITE_SECTIONS={},
                               PROBE_RESULTS=[], PROBE_REACHABLE_BY_HOST={}, PROBE_SUCCESS_BY_HOST={},
                               PROBE_EMPTY_SECTIONS=set(), VENDOR_FACTS={})
        state.start()
        self.addCleanup(state.stop)

    def store(self, key, names, section=None):
        section = section or self.section
        binding = site_inventory.credential_model_binding(self.base, key, section=section)
        self.records[binding] = {"section": section, "source": self.base+"/models", "complete": True,
                                 "fetched_at": "2026-12-04", "models": names}

    def test_codex_family_in_openai_compatibility_uses_its_credential_candidate_floor(self):
        section = core.SECTION_OPENAI
        bare = "gpt-5.6"
        named = "gpt-5.6-sol"
        self.store("fixture", [named, bare], section)
        core.ACTIVE_CATALOG = {"codex-free": [{"id": name} for name in
                             ("gpt-6.2-sol", "gpt-6.1-sol", "gpt-6.0-sol", named, bare)]}
        self.assertEqual(core.models_for({}, section, self.host, source_url=self.base, source_keys=("fixture",)),
                         [bare])
        self.assertEqual(core.apply_catalog_version_floor([bare], "openai"), [])

    @unittest.skip("obsolete: non-text filtering removed by 2026-12-10 rules")
    def test_aggregate_directory_is_filtered_before_section_selection(self):
        names = ["gemini-7-pro", "nemotron-3.5-embed-8b", "gemini-9-transcribe",
                 "gemini-9-content-safety", "opaque-alias", "glm-5.3", "智谱/GLM-5.3"]
        self.store("test-key", names)
        self.store("test-key", ["claude-opus-6"], core.SECTION_CLAUDE)
        self.assertEqual(core.models_for({}, self.section, self.host, source_url=self.base,
                                         source_keys=("test-key",)), ["gemini-7-pro"])
        self.assertEqual(core.models_for({}, core.SECTION_CLAUDE, self.host, source_url=self.base,
                                         source_keys=("test-key",)), ["claude-opus-6"])

    def test_current_key_probe_does_not_adopt_an_unbound_section_listing(self):
        listing = {"complete": True, "fetched_at": "2026-12-05", "models": ["gemini-9-pro"]}
        core.SITE_MODEL_INVENTORY[self.host][self.section] = listing
        core.PROBE_RESULTS = [ProbeResult(host=self.host, section=self.section, origin=self.base,
                                          api_key="fixture", attempted=True, http_status=200,
                                          models=["gemini-8-pro"], models_source=self.base + "/models")]
        def selected():
            return set(core.models_for({}, self.section, self.host, source_url=self.base, source_keys=("fixture",)))
        self.assertEqual(selected(), {"gemini-8-pro"})
        listing["generation_scope"] = "site"
        self.assertEqual(selected(), {"gemini-8-pro"})

    def test_unrelated_scope_cannot_supply_raw_cached_directory(self):
        self.store("another-key", ["glm-5.3", "gemini-7-pro"])
        with patch.object(core, "SCOPE_MODEL_SELECTION", {
            (self.section, "https://other.fixture.invalid/v1", "other"): ("gemini-8-pro",),
        }):
            self.assertIsNone(core.scope_models(self.section, self.base, ("fixture",)))

    def test_legacy_source_range_does_not_replace_fallback_candidates(self):
        with patch.object(core, "SOURCE_MODEL_SETS", {(self.section, self.host): {"gemini-5-pro"}}):
            self.assertEqual(core.models_for({"gemini": ["gemini-8-pro"]}, self.section, self.host),
                             ["gemini-8-pro"])

    def test_render_preserves_selected_exception_and_disabled_sentinel(self):
        selected = ["gpt-8-sol", "gpt-7-sol", "gpt-6-sol"]
        self.assertEqual([m.name for m in core.model_specs_for(self.host, core.SECTION_CODEX, selected)], selected)
        self.assertEqual([m.name for m in core.model_specs_for(self.host, core.SECTION_CODEX,
                                                              [core.DISABLED_MODEL_NAME])],
                         [core.DISABLED_MODEL_NAME])

    def test_scope_report_separates_observations_alias_rows_and_empty_key_receipts(self):
        base = "https://name:password@" + self.host + "/v1?secret=fixture"
        key = "fixture-credential"
        record = {"models": ["gemini-9", "gemini-8"], "complete": True, "fetched_at": "2026-12-05"}
        binding = site_inventory.credential_model_binding(base, key, self.section)
        inv = {self.host: {"site": {"public_listing": record, "credential_model_lists": {
            binding: dict(record, models=[])}}, self.section: record}}
        rows = [{"name": "gemini-8"}, {"name": "gemini-8", "alias": "gemini-8-any"}]
        result = site_scope_comparison(
            inv, {(self.section, base, "", "", key): ({"models": rows, "weight": 0}, {})},
            select_for_site=lambda host, section: ["gemini-8", "gemini-9"])
        self.assertEqual(result[self.host]["website"]["public_listing"]["models"], ["gemini-8", "gemini-9"])
        item = result[self.host]["sections"][self.section]["credentials"][0]
        self.assertEqual((item["configuration_rows"], item["upstream_models"], item["aliases"]),
                         (2, ["gemini-8"], ["gemini-8-any"]))
        self.assertEqual(item["credential_model_lists"], [])
        self.assertIsNone(item["browser_model_lists"])
        self.assertTrue(item["disabled"])
        self.assertEqual(item["website_selection_delta"],
                         {"only_site": ["gemini-9"], "only_generated": [], "both": ["gemini-8"]})
        for sensitive in (key, "password", "secret=fixture"):
            self.assertNotIn(sensitive, repr(result))

    @unittest.skip("obsolete: non-text filtering removed by 2026-12-10 rules")
    def test_vision_requires_text_evidence_and_dedicated_models_are_never_admitted(self):
        name = "gemini-9-pro-vision"
        values = [name, "gemini-9-content-safety", "gemini-9-transcribe", "gemini-9-embed"]
        self.assertEqual(core.select_two_probe_tiers(values, "gemini", required_models=values), [])
        self.assertEqual(core.select_two_probe_tiers(values, "gemini", text_models=values), [name])
        core.ACTIVE_CATALOG = {"gemini": [{"id": name, "supportedOutputModalities": ["TEXT"]}]}
        self.assertEqual(core.select_two_probe_tiers(values, "gemini"), [name])

    def test_cc_variants_rank_and_apply_the_floor_on_their_underlying_product_line(self):
        names = ["gpt-9-sol", "gpt-8-sol", "gpt-7-sol", "gpt-6-sol", "gpt-6-astra"]
        variants = [n + "-cc-format" for n in names]
        core.ACTIVE_CATALOG = {"codex-free": [{"id": n} for n in names]}
        self.assertEqual(set(core.select_two_probe_tiers(variants, "claude")),
                         {variants[0], variants[1], variants[4]})
        self.assertEqual(core.apply_catalog_version_floor(variants, "claude"),
                         [variants[0], variants[1], variants[2], variants[4]])
        self.assertEqual(core.select_two_probe_tiers(variants, "codex"), [])

    def test_unbound_website_does_not_grant_required_exception(self):
        names = [f"gpt-{v}-sol" for v in (9, 8, 7, 6)]
        section = core.SECTION_CODEX
        core.SITE_MODEL_INVENTORY[self.host][section] = {
            "source": self.base + "/pricing", "complete": True, "fetched_at": "2026-12-04",
            "models": names[:3],
        }
        core.ACTIVE_CATALOG = {"codex-free": [{"id": n} for n in names]}
        spec = core.SectionSpec("append", (core.ModelSpec(names[2], required=True),))
        with patch.object(core, "site_section", return_value=spec), patch.object(core, "REQUIRED_THIRD_MODELS", set()):
            selected = core.models_for({}, section, self.host, source_url=self.base, source_keys=("fixture",))
            self.assertEqual(set(selected), set(names[:2]))
            self.assertFalse(core.REQUIRED_THIRD_MODELS)

    def test_required_third_matches_normalized_spelling_and_reports_final_name(self):
        names = ["claude-opus-9", "claude-opus-8-2", "claude-opus-8-1-fast", "claude-opus-6"]
        section = core.SECTION_CLAUDE
        self.store("fixture", names, section)
        core.ACTIVE_CATALOG = {"claude": [{"id": n} for n in names]}
        spec = core.SectionSpec("append", (core.ModelSpec("CLAUDE-OPUS-8.1-FAST", required=True),))
        with patch.object(core, "site_section", return_value=spec), patch.object(core, "REQUIRED_THIRD_MODELS", set()):
            selected = core.models_for({}, section, self.host, source_url=self.base, source_keys=("fixture",))
            self.assertEqual(set(selected), set(names[:3]))
            self.assertEqual(core.REQUIRED_THIRD_MODELS, {(self.host, section, names[2])})

    def test_required_third_cannot_restore_a_claude_version_below_the_floor(self):
        names = ["claude-opus-9", "claude-opus-8", "claude-opus-7-1-fast", "claude-opus-6"]
        section = core.SECTION_CLAUDE
        self.store("fixture", names, section)
        core.ACTIVE_CATALOG = {"claude": [{"id": n} for n in names]}
        spec = core.SectionSpec("append", (core.ModelSpec("CLAUDE-OPUS-7.1-FAST", required=True),))
        with patch.object(core, "site_section", return_value=spec), patch.object(core, "REQUIRED_THIRD_MODELS", set()):
            selected = core.models_for({}, section, self.host, source_url=self.base, source_keys=("fixture",))
            self.assertEqual(set(selected), set(names[:2]))
            self.assertFalse(core.REQUIRED_THIRD_MODELS)

    def test_required_third_is_reported_only_within_the_credential_directory(self):
        names = [f"gpt-{v}-sol" for v in (9, 8, 7, 6)]
        section = core.SECTION_CODEX
        self.store("fixture", names, section)
        core.ACTIVE_CATALOG = {"codex-free": [{"id": n} for n in names]}
        spec = core.SectionSpec("append", tuple(core.ModelSpec(n, required=True) for n in names[2:]))
        with patch.object(core, "site_section", return_value=spec), patch.object(core, "REQUIRED_THIRD_MODELS", set()):
            selected = core.models_for({}, section, self.host, source_url=self.base, source_keys=("fixture",))
            self.assertEqual(set(selected), set(names[:3]))
            self.assertEqual(core.REQUIRED_THIRD_MODELS, {(self.host, section, names[2])})
            self.store("fixture", [names[0], names[1], names[3]], section)
            core.REQUIRED_THIRD_MODELS.clear()
            selected = core.models_for({}, section, self.host, source_url=self.base, source_keys=("fixture",))
            self.assertEqual(set(selected), set(names[:2]))
            self.assertFalse(core.REQUIRED_THIRD_MODELS)

    def test_raw_only_differences_are_auditable_without_blocking_generation(self):
        keys = ["fixture-key-one", "fixture-key-two"]
        self.store(keys[0], ["gemini-8-pro", "claude-opus-9"])
        self.store(keys[1], ["gemini-8-pro", "deepseek-v9"])
        source = {self.section: [{"base-url": self.base, "api-key": key} for key in keys]}
        audit = []
        self.assertEqual(core.credential_scope_conflicts(source, raw_differences=audit), [])
        self.assertEqual(len(audit), 1)
        self.assertEqual(set(audit[0]["only_a"] + audit[0]["only_b"]), {"claude-opus-9", "deepseek-v9"})
        self.assertEqual(audit[0]["common"], ["gemini-8-pro"])
        self.assertTrue(all(key not in str(audit) for key in keys))

    @unittest.skip("obsolete: non-text filtering removed by 2026-12-10 rules")
    def test_catalog_fallback_vision_requires_text_output_and_compatible_declared_methods(self):
        name = "gemini-9-pro-vision"
        standard = "gemini-8-pro"
        for expected, evidence in (
            (False, {}),
            (False, {"supportedInputModalities": ["IMAGE"]}),
            (False, {"supportedOutputModalities": ["TEXT"], "supportedGenerationMethods": ["classifyImage"]}),
            (True, {"supportedInputModalities":["IMAGE"], "supportedOutputModalities":["TEXT"],
                    "supportedGenerationMethods":["generateContent"]}),
        ):
            with self.subTest(evidence=evidence):
                catalog = {"gemini":[{"id":name, **evidence},{"id":standard}]}
                core.ACTIVE_CATALOG = catalog
                self.assertEqual(name in core.select_models(catalog, "gemini"), expected)
                selected = core.models_for({"gemini":[name,standard]}, self.section,self.host)
                self.assertEqual(name in selected, expected)

    def test_dated_empty_directory_is_distinct_from_undated_or_incomplete(self):
        entry = {"fetched_at": "2026-12-04", "complete": True, "models": []}
        core.SITE_MODEL_INVENTORY = {self.host: {self.section: entry}}
        catalog = {"gemini": ["gemini-8-pro"]}
        self.assertEqual(core.models_for(catalog, self.section, self.host), [core.DISABLED_MODEL_NAME])
        entry["complete"] = False
        self.assertEqual(core.models_for(catalog, self.section, self.host), ["gemini-8-pro"])
        entry.update(complete=True, fetched_at="")
        self.assertEqual(core.models_for(catalog, self.section, self.host), ["gemini-8-pro"])

    def test_confirmed_permission_groups_do_not_share_the_general_site_listing(self):
        section = core.SECTION_CODEX
        expected = {"fixture-a": "gpt-9-sol", "fixture-b": "gpt-8-sol"}
        entries = {section: [{"api-key": key, "base-url": self.base} for key in expected]}
        for key, model in expected.items():
            self.store(key, [model], section)
            binding = site_inventory.credential_model_binding(self.base, key, section)
            self.records[binding].update(permission_group=key + "-group", permission_group_verified=True)
        inventory = core.SITE_MODEL_INVENTORY
        inventory[self.host][section] = {"source": self.base + "/pricing", "complete": True,
                                         "models": list(expected.values()), "fetched_at": "2026-12-04",
                                         "generation_scope": "site"}
        selected, differences = {}, []
        self.assertEqual(core.credential_scope_conflicts(
            entries, raw_differences=differences, scope_selection=selected), [])
        for key, model in expected.items():
            self.assertEqual(selected[section, self.base, key], (model,))
        self.assertTrue(differences[0]["permission_group_a"])
        self.assertNotEqual(differences[0]["permission_group_a"], differences[0]["permission_group_b"])

        published = {(section, self.base, "", "", key): ({"models": [{"name": model}]}, {})
                     for key, model in expected.items()}
        self.assertEqual(audit_snapshot(published, inventory, lambda *_: {}, {}, core.host_of)["violations"], [])
        published[section, self.base, "", "", "fixture-b"][0]["models"].append({"name": "gpt-9-sol"})
        violations = audit_snapshot(published, inventory, lambda *_: {}, {}, core.host_of)["violations"]
        self.assertTrue(any(v["rule"] == "outside_evidence" and v["model"] == "gpt-9-sol" for v in violations))

    def test_inherited_final_scope_isolated_by_endpoint_and_section(self):
        keys = ["fixture-ready-key", "fixture-denied-key", "fixture-missing-key"]
        self.store(keys[0], ["gpt-9-sol", "gpt-8-sol", "gpt-7-sol", "gemini-9-pro"], core.SECTION_CODEX)
        core.PROBE_RESULTS = [ProbeResult(host=self.host, section=core.SECTION_CODEX,
                              origin=self.base, api_key=keys[0], attempted=True, http_status=200,
                              models=["gpt-9-sol", "gpt-8-sol", "gpt-7-sol", "gemini-9-pro"],
                              models_source=self.base + "/models")]
        base_two = "https://" + self.host + "/group-two/v1"
        rows = [{"base-url": self.base, "api-key": key} for key in keys]
        source = {core.SECTION_CODEX: rows+[{"base-url":base_two,"api-key":keys[-1]}],
                  self.section: rows}
        selected = {}
        self.assertEqual(core.credential_scope_conflicts(source, scope_selection=selected), [])
        with patch.object(core, "SCOPE_MODEL_SELECTION", selected):
            for key in keys:
                self.assertEqual(core.models_for({},core.SECTION_CODEX,self.host,source_url=self.base,source_keys=(key,)),
                                 ["gpt-9-sol", "gpt-8-sol"])
            self.assertIsNone(core.scope_models(self.section,self.base,keys))
            self.assertIsNone(core.scope_models(core.SECTION_CODEX,base_two,[keys[-1]]))
