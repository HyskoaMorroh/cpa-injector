"""Model policy regressions. All catalogues and probe results are synthetic."""
import importlib.util
from pathlib import Path
import sys
import json
import base64
import hashlib
import tempfile
import time
import urllib.error
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


core = load_module("model_test_core", ROOT / "cpa_account_injector.py")
contracts = load_module("model_test_contracts", ROOT / "contracts.py")


def catalog(**groups):
    return {key.replace("_", "-"): [dict(id=x) if isinstance(x, str) else x for x in values]
            for key, values in groups.items()}


class ModelPolicyTests(unittest.TestCase):
    def test_site_snapshot_upstream_spelling_survives_selection_and_final_render(self):
        wire = "claude-opus-4.8"
        catalogue_name = "claude-opus-4-8"
        core.ACTIVE_CATALOG = catalog(claude=[catalogue_name])
        host = "operator.fixture.invalid"
        record = {"complete": True, "fetched_at": "2026-12-04", "models": [wire], "exact_upstream_names": True}
        core.SITE_MODEL_INVENTORY = {host: {core.SECTION_CLAUDE: record}}
        self.assertEqual(core.models_for({}, core.SECTION_CLAUDE, host), [wire])
        lines = ["claude-api-key:"]
        for address in (host, "ordinary.fixture.invalid"):
            lines.extend(['  - api-key: "synthetic"', f'    base-url: "https://{address}"',
                          "    models:", f'      - name: "{wire}"', '        alias: ""'])
        rendered, _, _ = core.canonicalize_model_names(lines)
        self.assertEqual([line.strip() for line in rendered if "- name:" in line],
                         [f'- name: "{wire}"', f'- name: "{catalogue_name}"'])

    def setUp(self):
        self.network_guard = patch("urllib.request.urlopen", side_effect=AssertionError("network forbidden"))
        self.network_guard.start()
        self.addCleanup(self.network_guard.stop)
        self.globals = patch.multiple(core, VENDOR_FACTS={}, ACTIVE_CATALOG={},
                                      PROBE_REACHABLE_BY_HOST={}, SITE_SECTIONS={},
                                      ACTIVE_ALIAS_SUFFIXES={})
        self.globals.start()
        self.addCleanup(self.globals.stop)

    def test_hyphenated_claude_id_is_not_rewritten_to_dotted_copilot_alias(self):
        core.ACTIVE_CATALOG = {
            "claude": [{"id": "claude-haiku-4-5-20251001"}],
            "copilot": [{"id": "claude-haiku-4.5"}],
        }
        self.assertEqual(core.canonical_model_name("claude-haiku-4-5"), "claude-haiku-4-5")

    def test_catalog_version_floor_drops_third_old_sol(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=[
            "gpt-6.2-sol", "gpt-6.1-sol", "gpt-6.0-sol", "gpt-5.6-sol"])
        result = core.apply_catalog_version_floor(
            ["gpt-6.2-sol", "gpt-6.1-sol", "gpt-5.6-sol"], "codex")
        self.assertEqual(result, ["gpt-6.2-sol", "gpt-6.1-sol"])

    def test_flash_keeps_only_highest_in_final_prune_and_source_history(self):
        names = ["gemini-3.5-flash", "gemini-3.0-flash", "gemini-3.5-pro"]
        pruned = core.select_family_generations(
            names, "gemini", endpoint_models=set(names))
        self.assertEqual([name for name in pruned if "flash" in name],
                         ["gemini-3.5-flash"])
        base = core.normalize_base_url("https://example.test", core.SECTION_GEMINI)
        with patch.multiple(
                core,
                SOURCE_KEY_MODELS={(core.SECTION_GEMINI, base, "synthetic-key"):
                                   ["gemini-3.5-flash", "gemini-3.0-flash"]},
                SITE_MODEL_INVENTORY={}):
            history = core._source_model_fallback(
                core.SECTION_GEMINI, "example.test", base, ("synthetic-key",))
        self.assertEqual(history, ["gemini-3.5-flash"])

    def test_404_ttl_is_key_model_scoped_expires_and_never_persists_plaintext(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "model-404-ttl.json"
            with patch.object(core, "MODEL_404_TTL_FILE", path):
                core.record_model_404(
                    "example.test", core.SECTION_CODEX,
                    "synthetic-secret-key", "gpt-9.1")
                raw = path.read_text(encoding="utf-8")
                self.assertNotIn("synthetic-secret-key", raw)
                self.assertEqual(core.filter_model_404(
                    "example.test", core.SECTION_CODEX, ("synthetic-secret-key",),
                    ["gpt-9.1", "gpt-9.2"]), ["gpt-9.2"])
                self.assertEqual(core.filter_model_404(
                    "example.test", core.SECTION_CODEX, ("other-key",),
                    ["gpt-9.1", "gpt-9.2"]), ["gpt-9.1", "gpt-9.2"])
                self.assertEqual(core.filter_model_404(
                    "example.test", core.SECTION_CLAUDE, ("synthetic-secret-key",),
                    ["gpt-9.1"]), ["gpt-9.1"])
                data = json.loads(raw)
                for row in data["records"]:
                    row["until"] = 0
                path.write_text(json.dumps(data), encoding="utf-8")
                self.assertEqual(core.filter_model_404(
                    "example.test", core.SECTION_CODEX, ("synthetic-secret-key",),
                    ["gpt-9.1"]), ["gpt-9.1"])

    def test_website_listing_with_only_out_of_matrix_families_stays_disabled(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-6.2-sol"])
        core.SITE_SECTIONS[("fixture.invalid", core.SECTION_OPENAI)] = core.SectionSpec(
            mode="defaults", declared=True, models=(core.ModelSpec("grok-4.7"),))
        names = ["grok-4.7", "kimi-k3.1-pro"]
        with patch.object(core, "_inventory_models", return_value=names):
            self.assertEqual(core.models_for({}, core.SECTION_OPENAI, "fixture.invalid"),
                             [core.DISABLED_MODEL_NAME])

    def test_site_scope_named_line_keeps_generic_at_the_site_ceiling(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=[
            "gpt-6.2-sol", "gpt-5.6-sol", "gpt-5.6"])
        with patch.object(core, "_inventory_models", return_value=["gpt-5.6-sol", "gpt-5.6"]):
            self.assertEqual(set(core.models_for({}, core.SECTION_CODEX, "fixture.invalid")),
                             {"gpt-5.6-sol", "gpt-5.6"})

    def test_only_old_generic_required_in_catalog_stays_disabled(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-6.2-sol", "gpt-5.4"])
        core.SITE_SECTIONS[("fixture.invalid", core.SECTION_CODEX)] = core.SectionSpec(
            mode="replace", declared=True, models=(core.ModelSpec("gpt-5.4", required=True),))
        self.assertEqual(core.models_for({"codex": ["gpt-6.2-sol"]}, core.SECTION_CODEX, "fixture.invalid"),
                         [core.DISABLED_MODEL_NAME])

    def test_named_protocol_variant_survives_generic_floor_in_claude_section(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-6.2-sol", "gpt-6-astra"])
        name = "gpt-6-astra-cc-format"
        core.SITE_SECTIONS[("fixture.invalid", core.SECTION_CLAUDE)] = core.SectionSpec(
            mode="replace", declared=True, models=(core.ModelSpec(name, required=True, verified=True),))
        with patch.object(core, "_inventory_models", return_value=[name]):
            self.assertEqual(core.models_for({"claude": []}, core.SECTION_CLAUDE, "fixture.invalid"), [name])

    def test_cc_format_only_written_to_claude_even_for_multi_endpoint_rows(self):
        from browser_inventory import filter_models
        name = "gpt-6-astra-cc-format"
        rows = [{"name": name, "endpoint_types": ["openai", "anthropic"], "available": True}]
        self.assertEqual(core.select_two_probe_tiers([name], "claude"), [name])
        for kind, section in (("codex", core.SECTION_CODEX), ("openai", core.SECTION_OPENAI)):
            self.assertEqual(core.select_two_probe_tiers([name], kind, endpoint_models=[name]), [])
            self.assertEqual(filter_models([name], section, rows), [])
            self.assertEqual(filter_models([name], section), [])
        self.assertEqual(filter_models([name], core.SECTION_CLAUDE, rows), [name])

    def test_catalog_metadata_requires_the_same_model(self):
        official = {"id": "gemini-3.1-pro", "display_name": "Pro", "inputTokenLimit": 64000,
                    "thinking": {"levels": ["high"]}}
        with patch.object(core, "ACTIVE_CATALOG", catalog(gemini=[official])), patch.object(core, "DERIVE_FIELDS", False):
            for name in ("gemini-3.1-pro", "gemini-3-1-pro"):
                with self.subTest(name=name):
                    spec = core.model_specs_for("fixture.invalid", core.SECTION_GEMINI, [name])[0]
                    self.assertEqual((spec.display_name, spec.max_context_length, spec.thinking),
                                     ("Pro", 64000, {"levels": ["high"]}))
            for name in ("gemini-3.1", "gemini-3.1-pro-site-small"):
                with self.subTest(name=name):
                    spec = core.model_specs_for("fixture.invalid", core.SECTION_GEMINI, [name])[0]
                    self.assertEqual((spec.display_name, spec.max_context_length, spec.thinking), (None, None, None))

    def test_context_length_rejects_boolean_catalog_values(self):
        self.assertIsNone(core.catalog_context_length({"context_length": True}))
        self.assertEqual(core.catalog_context_length({"context_length": True, "inputTokenLimit": 8192}), 8192)

    def test_unlisted_protocol_flag_obeys_the_derivation_switch(self):
        section = core.SECTION_CLAUDE
        with patch.object(core, "ACTIVE_CATALOG", {}):
            for enabled in (False, True):
                with self.subTest(enabled=enabled), patch.object(core, "DERIVE_FIELDS", enabled):
                    generated = core.model_specs_for("fixture.invalid", section, ["site-custom"])[0]
                    self.assertIs(generated.is_compat, True if enabled else None)
                    self.assertEqual(any("is-compat:" in line for line in core.render_models([generated])), enabled)
                    for declared in (False, True):
                        spec = core._parse_model_entry({"name": "site-custom", "is-compat": declared},
                                                       "fixture", section, {})
                        result = core._catalog_spec_fields(spec, section)
                        self.assertIs(result.is_compat, declared)
                        self.assertIn("is-compat: " + str(declared).lower(), "\n".join(core.render_models([result])))

    def test_reference_fills_supported_fields_and_keeps_explicit_overrides(self):
        official = {"id": "gemini-3-pro", "display_name": "Pro", "inputTokenLimit": 64000,
                    "thinking": {"levels": ["high"]}}
        spec = core.ModelSpec("site-model", ref="gemini-3-pro")
        with patch.object(core, "ACTIVE_CATALOG", catalog(gemini=[official])):
            with patch.object(core, "DERIVE_FIELDS", False):
                self.assertEqual(core._catalog_spec_fields(spec, core.SECTION_GEMINI).display_name, "Pro")
            with patch.object(core, "DERIVE_FIELDS", True):
                result = core._catalog_spec_fields(spec, core.SECTION_GEMINI)
                self.assertEqual((result.max_context_length, result.derived_ctx_from), (64000, spec.ref))
                self.assertEqual((result.display_name, result.thinking), ("Pro", {"levels": ["high"]}))
                declared = core.ModelSpec("site-model", ref=spec.ref, max_context_length=2048, display_name="Site")
                result = core._catalog_spec_fields(declared, core.SECTION_GEMINI)
                self.assertEqual((result.max_context_length, result.display_name), (2048, "Site"))
                self.assertEqual(result.thinking, {"levels": ["high"]})

    def test_generic_codex_line_uses_the_major_of_the_newest_named_series(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=[
            "gpt-6.1-sol", "gpt-6-astra", "gpt-5.6-sol", "gpt-5.3-codex-spark"])
        result = core.select_two_probe_tiers(
            ["gpt-6.1-sol", "gpt-6-astra", "gpt-5.6-sol", "gpt-5.3-codex-spark"], "codex")
        self.assertNotIn("gpt-5.3-codex-spark", result)
        self.assertIn("gpt-6.1-sol", result)
        self.assertIn("gpt-6-astra", result)

    def test_generic_codex_keeps_three_same_major_versions_and_variants(self):
        wanted = ["gpt-6.2-astra", "gpt-6.2", "gpt-6.1", "gpt-6.1-preview", "gpt-6.0"]
        names = wanted + ["gpt-5.6"]
        cat = core.ACTIVE_CATALOG = catalog(codex_pro=names)
        self.assertEqual(set(core.select_models(cat, "codex")), set(wanted))
        for kind in ("openai", "codex"):
            with self.subTest(kind=kind):
                self.assertEqual(set(core.select_two_probe_tiers(names, kind)), set(wanted))
                self.assertEqual(set(core.select_family_generations(names, kind, required_models=[names[-1]])),
                                 set(wanted))
                self.assertEqual(core.apply_catalog_version_floor(names, kind), wanted)
        self.assertEqual(set(core.select_models_with_reachability(cat, "codex", set(names))), set(wanted))
        self.assertEqual(set(core.select_openai_models(cat)), set(wanted))

    def test_generic_window_is_scoped_to_codex_and_does_not_limit_named_lines(self):
        names = ["gpt-6.3-astra", "gpt-5.6-sol", "gpt-6.3", "gpt-6.2", "gpt-6.1", "gpt-6", "gpt-5.6"]
        mixed = names + ["gemini-9-pro", "claude-opus-10"]
        core.ACTIVE_CATALOG = catalog(codex_pro=names, gemini=[mixed[-2]], claude=[mixed[-1]])
        for select in (core.select_family_generations, core.select_two_probe_tiers):
            self.assertEqual(set(select(mixed, "openai")), set(names[:5] + mixed[-2:]))
            self.assertEqual(set(select(["gpt-5.6-sol", "gpt-5.6"], "codex")),
                             {"gpt-5.6-sol", "gpt-5.6"})

    def test_all_protocol_families_use_independent_product_series_two_tiers(self):
        groups = {
            "codex": ["gpt-6.2-astra", "gpt-6.1-astra", "gpt-6.0-astra",
                      "gpt-6.2-sol", "gpt-5.6-sol", "gpt-5.5"],
            "claude": ["claude-opus-5-2", "claude-opus-5-1", "claude-opus-4-1",
                       "claude-haiku-3-5", "claude-fable-5-2", "claude-fable-5-1", "claude-fable-4-1"],
            "gemini": ["gemini-4-neon", "gemini-4-carbon", "gemini-3-neon",
                       "gemini-2.5-pro", "gemini-2-pro"],
        }
        expected = {
            "codex": {"gpt-6.2-astra", "gpt-6.1-astra", "gpt-6.2-sol", "gpt-5.6-sol"},
            "claude": {"claude-opus-5-2", "claude-opus-5-1",
                       "claude-fable-5-2", "claude-fable-5-1"},
            "gemini": {"gemini-4-neon", "gemini-3-neon", "gemini-4-carbon",
                       "gemini-2.5-pro", "gemini-2-pro"},
        }
        core.ACTIVE_CATALOG = catalog(codex_pro=groups["codex"],
                                      claude=groups["claude"],
                                      gemini=groups["gemini"])
        for kind, names in groups.items():
            with self.subTest(kind=kind):
                self.assertEqual(set(core.select_two_probe_tiers(names, kind)), expected[kind])
                self.assertEqual(set(core.select_family_generations(names, kind)), expected[kind])

    def test_latest_two_global_numeric_families_include_all_variants(self):
        # 用户口径 2026-11-04：只取最新与次最新两个版本段，同段全部变体入选。
        cat = catalog(codex_pro=["gpt-8-astra", "gpt-8-sol", "gpt-7-astra",
                                 "gpt-7-sol", "gpt-6-terra", "gpt-5-luna"])
        self.assertEqual(set(core.select_models(cat, "codex")),
                         {"gpt-8-astra", "gpt-7-astra", "gpt-8-sol", "gpt-7-sol", "gpt-6-terra", "gpt-5-luna"})

    def test_claude_latest_two_versions_are_per_subfamily(self):
        cat = catalog(claude=["claude-opus-7-2", "claude-sonnet-7-2", "claude-fable-7-1",
                              "claude-opus-7-1", "claude-sonnet-7", "claude-opus-6-9"])
        self.assertEqual(set(core.select_models(cat, "claude")),
                         {"claude-opus-7-2", "claude-sonnet-7-2", "claude-fable-7-1",
                          "claude-opus-7-1", "claude-sonnet-7"})

    def test_claude_uses_global_major_floor_then_two_versions_per_subfamily(self):
        cat = catalog(claude=[
            "claude-opus-5-5", "claude-opus-5", "claude-opus-4-5",
            "claude-haiku-5-5", "claude-haiku-4-0", "claude-haiku-3-5",
            "claude-sonnet-3-5",
        ])
        core.ACTIVE_CATALOG = cat
        expected = {
            "claude-opus-5-5", "claude-opus-5",
            "claude-haiku-5-5", "claude-haiku-4-0",
        }
        self.assertEqual(core._claude_global_major_floor(cat), 4)
        self.assertEqual(set(core.select_models(cat, "claude")), expected)
        names = core.catalog_kind_ids(cat, "claude")
        self.assertEqual(set(core.select_two_probe_tiers(names, "claude")), expected)
        self.assertEqual(set(core.select_family_generations(names, "claude")), expected)
        floor_only = core.apply_catalog_version_floor(names, "claude")
        self.assertIn("claude-haiku-4-0", floor_only)
        self.assertNotIn("claude-haiku-3-5", floor_only)
        self.assertNotIn("claude-sonnet-3-5", floor_only)

    def test_claude_matrix_example_dated_variants_and_compatibility(self):
        expected = ["claude-opus-5-5", "claude-opus-5", "claude-opus-5-high",
                    "claude-sonnet-5-5", "claude-sonnet-5", "claude-haiku-5-5",
                    "claude-haiku-4-5-20251001", "claude-mythos-5-2", "claude-fable-5-1"]
        stale = "claude-3-5-haiku-20241022"
        names = expected + ["claude-opus-4-5", stale]
        cat = core.ACTIVE_CATALOG = catalog(claude=names)
        self.assertEqual(core.product_line("claude", "claude-mythos-5-2"), "claude:mythos")
        self.assertEqual(set(core.select_models_with_reachability(cat, "claude", None)), set(expected))
        for kind in ("claude", "openai"):
            with self.subTest(kind=kind):
                self.assertEqual(set(core.select_two_probe_tiers(names, kind)), set(expected))
                self.assertEqual(set(core.select_family_generations(names, kind, required_models=[stale])),
                                 set(expected))
                self.assertNotIn(stale, core.apply_catalog_version_floor(names, kind))
        self.assertFalse(core.declared_model_is_current(core.ModelSpec(stale, required=True),
                                                         core.SECTION_CLAUDE, {}))

    def test_claude_floor_uses_only_claude_and_does_not_exclude_foreign_cc_models(self):
        wrapped = ["gemini-2.5-pro-cc-format", "gpt-3-sol-cc-format"]
        cat = core.ACTIVE_CATALOG = catalog(claude=["claude-opus-5", "gpt-9-astra-cc-format"])
        self.assertEqual(core._claude_global_major_floor(cat), 4)
        names = wrapped + ["claude-opus-3-5-cc-format"]
        self.assertEqual(core._apply_claude_global_generation_floor(names, cat), wrapped)
        self.assertEqual(core.apply_catalog_version_floor(names, "claude"), wrapped)
        self.assertEqual(set(core.select_family_generations(names, "claude", required_models=names)), set(wrapped))
        self.assertEqual(core.select_two_probe_tiers(names, "openai"), [])

    def test_claude_without_numeric_catalogue_does_not_guess_a_floor(self):
        for cat in ({}, catalog(claude=["claude-latest"])):
            core.ACTIVE_CATALOG = cat
            names = ["claude-opus-3-5", "claude-opus-3", "claude-opus-2"]
            self.assertIsNone(core._claude_global_major_floor(cat))
            self.assertEqual(core.select_family_generations(names, "claude"), names[:2])

    def test_gemini_catalog_keeps_official_modalities_with_pro_fallback(self):
        cat = catalog(gemini=["gemini-9-argon", "gemini-8-pro", "gemini-7-pro", "gemini-6-pro"])
        core.apply_vendor_sources({"gemini_catalog": {
            "gemini-9-argon": {"group": "Gemini"}, "gemini-9-pro-canvas": {"group": "Image"},
            "gemini-9-flash": {"group": "Gemini"}, "gemini-9-pro-audio": {"group": "Gemini"}}})
        self.assertEqual(set(core.select_models(cat, "gemini")),
                         {"gemini-9-argon", "gemini-9-pro-canvas", "gemini-9-flash",
                          "gemini-9-pro-audio", "gemini-8-pro"})
        self.assertTrue(core.gemini_is_text_model("gemini-8-unknown"))
        self.assertTrue(core.gemini_is_text_model("gemini-9-argon-preview"))
        self.assertTrue(core.gemini_is_text_model("gemini-9-pro-canvas"))

    def test_gemini_site_ranking_keeps_official_modalities_in_tiers(self):
        names = ["gemini-9-pro-canvas", "gemini-8-pro", "gemini-7-pro", "gemini-9-unknown"]
        core.apply_vendor_sources({"gemini_catalog": {"gemini-9-pro-canvas": {"group": "Image"}}})
        for kind in ("gemini", "openai"):
            with self.subTest(kind=kind):
                self.assertEqual(set(core.select_two_probe_tiers(names, kind)),
                                 {"gemini-9-pro-canvas", "gemini-8-pro", "gemini-9-unknown"})
        for required in (False, True):
            with self.subTest(required=required):
                core.SITE_SECTIONS[("sample.test", core.SECTION_GEMINI)] = core.SectionSpec(
                    mode="defaults", declared=True, models=(core.ModelSpec(names[0], required=required),))
                self.assertEqual(core.models_for({"gemini": []}, core.SECTION_GEMINI, "sample.test"),
                                 ["gemini-9-pro-canvas"])

    def test_official_new_codex_models_feed_default_selection(self):
        cat = catalog(codex_pro=["gpt-8-astra", "gpt-7-astra"])
        core.apply_vendor_sources({"codex_models": {"gpt-9-astra": {"visibility": "list", "supported_in_api": True}},
                                   "codex_listed": ["gpt-9-astra"]})
        self.assertEqual(set(core.select_models(cat, "codex")),
                         {"gpt-9-astra", "gpt-8-astra"})

    def test_official_new_claude_and_gemini_feed_default_selection(self):
        core.apply_vendor_sources({"claude_changelog": {"claude-opus-9-1": 1},
                                   "gemini_catalog": {"gemini-9-pro": {"group": "Gemini"}},
                                   "gemini_text_models": ["gemini-9-pro"]})
        self.assertIn("claude-opus-9-1", core.select_models(catalog(claude=["claude-opus-8"]), "claude"))
        self.assertIn("gemini-9-pro", core.select_models(catalog(gemini=["gemini-8-pro"]), "gemini"))

    def test_hidden_and_unsupported_official_models_are_excluded(self):
        cat = catalog(codex_pro=["gpt-9-hidden", "gpt-9-offline", "gpt-8-astra"])
        core.apply_vendor_sources({"codex_models": {"gpt-9-hidden": {"visibility": "hide"},
                                                     "gpt-9-offline": {"supported_in_api": False}}})
        self.assertEqual(core.select_models(cat, "codex"), ["gpt-8-astra"])

    def test_previous_probe_success_does_not_remove_latest_family(self):
        # 规则④：最新段测不通也整段保留；次新段实测可达，按规则③整段写入。
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-9-sol", "gpt-8-astra", "gpt-8-sol", "gpt-7-astra"])
        result = core.select_models_with_reachability(cat, "codex", {"gpt-8-astra"}, strict=False)
        self.assertEqual(set(result), {"gpt-9-astra", "gpt-9-sol", "gpt-8-astra", "gpt-8-sol"})

    def test_latest_probe_success_keeps_complete_latest_and_previous_series(self):
        # 两段式（用户口径 2026-11-08）：最新段可达时次新段也保留；次新段测不通时
        # 回退目录次新段（规则⑤），不会只剩一段。
        cases = (
            ("codex", "codex-pro", ["gpt-9-astra", "gpt-9-sol"], ["gpt-8-astra", "gpt-8-sol"]),
            ("claude", "claude", ["claude-opus-9", "claude-sonnet-9"], ["claude-opus-8", "claude-sonnet-8"]),
            ("gemini", "gemini", ["gemini-9-pro", "gemini-9-pro-preview"], ["gemini-8-pro", "gemini-8-pro-preview"]),
        )
        for kind, group, latest, previous in cases:
            cat = catalog(**{group: latest + previous})
            for reachable in ({latest[0]}, {latest[0], previous[0]}):
                with self.subTest(kind=kind, reachable=reachable):
                    self.assertEqual(set(core.select_models_with_reachability(cat, kind, reachable, strict=False)),
                                     set(latest + previous))

    def test_unreachable_previous_series_uses_highest_reachable_older_series(self):
        # 规则④“实测最高的次最新”：次新段整段测不通、更旧一段可达时，用可达的那段补位。
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra", "gpt-8-sol", "gpt-7-astra", "gpt-7-sol"])
        result = core.select_models_with_reachability(cat, "codex", {"gpt-9-astra", "gpt-7-sol"}, strict=False)
        self.assertEqual(set(result), {"gpt-9-astra", "gpt-8-astra", "gpt-8-sol", "gpt-7-sol"})

    def test_per_site_latest_probe_success_keeps_complete_latest_series(self):
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-9-sol", "gpt-8-astra", "gpt-8-sol", "gpt-99-mini"])
        core.ACTIVE_CATALOG = cat
        models = {"codex": core.select_models(cat, "codex")}
        for reachable in ({"gpt-9-astra"}, {"gpt-9-astra", "gpt-8-astra", "gpt-99-mini"}):
            with self.subTest(reachable=reachable):
                core.PROBE_REACHABLE_BY_HOST = {"example.test": {"codex": reachable}}
                self.assertEqual(set(core.models_for(models, core.SECTION_CODEX, "example.test", strict_probe=False)),
                                 {"gpt-9-astra", "gpt-9-sol", "gpt-8-astra", "gpt-8-sol"})

    def test_openai_probe_selection_applies_two_tiers_per_family(self):
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-9-sol", "gpt-8-astra"],
                      claude=["claude-opus-9", "claude-sonnet-9", "claude-opus-8", "claude-sonnet-8"],
                      gemini=["gemini-9-pro", "gemini-8-pro"])
        reachable = {"codex": {"gpt-9-astra", "gpt-8-astra"}, "claude": {"claude-opus-8"}}
        expected = {"gpt-9-astra", "gpt-9-sol", "gpt-8-astra", "claude-opus-9", "claude-sonnet-9",
                    "claude-opus-8", "claude-sonnet-8", "gemini-9-pro", "gemini-8-pro"}
        core.ACTIVE_CATALOG = cat
        core.PROBE_REACHABLE_BY_HOST = {"example.test": reachable}
        with self.subTest(selector="helper"):
            self.assertEqual(set(core.select_openai_models(cat, reachable, strict=False)), expected)
        with self.subTest(selector="per-site"):
            models = {"openai": core.select_openai_models(cat)}
            self.assertEqual(set(core.models_for(models, core.SECTION_OPENAI, "example.test", strict_probe=False)), expected)

    def test_latest_probe_success_preserves_explicit_custom_models_and_aliases(self):
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-9-sol", "gpt-8-astra"])
        core.ACTIVE_CATALOG = cat
        core.PROBE_REACHABLE_BY_HOST = {"example.test": {"codex": {"gpt-9-astra", "gpt-8-astra"}}}
        core.SITE_SECTIONS[("example.test", core.SECTION_CODEX)] = core.SectionSpec(
            mode="append", declared=True,
            models=(core.ModelSpec("brand-premium", ref="gpt-9-astra"),
                    core.ModelSpec("brand-mini", ref="gpt-9-astra")))
        core.ACTIVE_ALIAS_SUFFIXES = {"gpt-9-astra": ("thinking",)}
        result = core.models_for({"codex": core.select_models(cat, "codex")},
                                 core.SECTION_CODEX, "example.test", strict_probe=False)
        self.assertEqual(set(result), {"gpt-9-astra", "gpt-9-sol", "gpt-8-astra",
                                       "gpt-9-astra-thinking", "brand-premium"})

    def test_empty_declaration_uses_actual_probe_models_for_future_expansion(self):
        core.ACTIVE_CATALOG = catalog(claude=["claude-opus-9"])
        core.PROBE_REACHABLE_BY_HOST = {"empty.test": {"claude": {"claude-opus-9"}}}
        core.PROBE_SUCCESS_BY_HOST = {"empty.test": {"claude": True}}
        core.SITE_SECTIONS[("empty.test", core.SECTION_CLAUDE)] = core.SectionSpec(
            mode="replace", declared=True, props={"excluded-models": ["*"]}, models=())
        result = core.models_for({"claude": ["claude-opus-9"]},
                                 core.SECTION_CLAUDE, "empty.test", strict_probe=False)
        self.assertEqual(result, ["claude-opus-9"])
        core.PROBE_SUCCESS_BY_HOST = {}

    def test_excluded_all_declaration_is_kept_inert(self):
        # AgentRouter has no Claude models, but its Claude keys are intentionally
        # kept disabled with excluded-models: ["*"].  A successful probe returning
        # no Claude model must not reject that declaration during generation.
        core.ACTIVE_CATALOG = catalog(claude=["claude-opus-9"])
        core.PROBE_REACHABLE_BY_HOST = {"empty.test": {"claude": set()}}
        core.PROBE_SUCCESS_BY_HOST = {"empty.test": {"claude": True}}
        core.SITE_SECTIONS[("empty.test", core.SECTION_CLAUDE)] = core.SectionSpec(
            mode="replace", declared=True, props={"excluded-models": ["*"]},
            models=(core.ModelSpec("claude-opus-9"),))
        result = core.models_for({"claude": ["claude-opus-9"]},
                                 core.SECTION_CLAUDE, "empty.test", strict_probe=False)
        self.assertEqual(result, [core.DISABLED_MODEL_NAME])
        core.PROBE_SUCCESS_BY_HOST = {}

    def test_probe_and_website_inventory_are_unioned(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra", "gpt-7-astra"])
        core.PROBE_REACHABLE_BY_HOST = {"both.test": {"codex": {"gpt-9-astra", "gpt-7-astra"}}}
        core.PROBE_SUCCESS_BY_HOST = {"both.test": {"codex": True}}
        with patch.object(core, "_inventory_models", return_value=["gpt-9-astra", "gpt-8-astra"]):
            result = core.models_for({"codex": core.select_models(core.ACTIVE_CATALOG, "codex")},
                                     core.SECTION_CODEX, "both.test", strict_probe=False)
        self.assertEqual(result, ["gpt-9-astra", "gpt-8-astra"])
        check = core.SITE_MODEL_CROSSCHECK[("both.test", core.SECTION_CODEX)]
        self.assertEqual(check["probe_only"], ["gpt-7-astra"])
        self.assertEqual(check["web_only"], ["gpt-8-astra"])
        core.PROBE_SUCCESS_BY_HOST = {}
        core.SITE_MODEL_CROSSCHECK = {}

    def test_website_inventory_survives_failed_or_empty_probe_of_same_key(self):
        for label, success in (("failed", False), ("empty", True)):
            with self.subTest(label=label), patch.multiple(
                    core,
                    ACTIVE_CATALOG=catalog(codex_pro=["gpt-9-astra"]),
                    PROBE_REACHABLE_BY_HOST={"both.test": {"codex": set()}},
                    PROBE_SUCCESS_BY_HOST={"both.test": {"codex": success}},
                    PROBE_EMPTY_SECTIONS=set(), PROBE_RESULTS=[]), \
                    patch.object(core, "_inventory_models",
                                 return_value=["gpt-9-astra"]):
                result = core.models_for(
                    {"codex": core.select_models(core.ACTIVE_CATALOG, "codex")},
                    core.SECTION_CODEX, "both.test", strict_probe=False)
                self.assertEqual(result, ["gpt-9-astra"])

    def test_website_inventory_alone_uses_two_tier_inside_inventory(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra", "gpt-7-astra"])
        with patch.object(core, "_inventory_models", return_value=["gpt-9-astra", "gpt-8-astra", "gpt-7-astra"]):
            result = core.models_for({"codex": core.select_models(core.ACTIVE_CATALOG, "codex")},
                                     core.SECTION_CODEX, "web.test", strict_probe=False)
        self.assertEqual(result, ["gpt-9-astra", "gpt-8-astra"])

    def test_complete_empty_website_inventory_uses_placeholder_without_catalog_fallback(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra", "gpt-7-astra"])
        core.PROBE_REACHABLE_BY_HOST = {}
        core.PROBE_SUCCESS_BY_HOST = {}
        with patch.object(core, "_inventory_models", return_value=[]):
            result = core.models_for({"codex": core.select_models(core.ACTIVE_CATALOG, "codex")},
                                     core.SECTION_CODEX, "empty-web.test", strict_probe=False)
        self.assertEqual(result, [core.DISABLED_MODEL_NAME])

    def test_successful_empty_probe_uses_disabled_placeholder_instead_of_empty_models(self):
        core.PROBE_EMPTY_SECTIONS = {("empty.test", core.SECTION_CLAUDE)}
        result = core.models_for({"claude": []}, core.SECTION_CLAUDE, "empty.test")
        self.assertEqual(result, [core.DISABLED_MODEL_NAME])
        core.PROBE_EMPTY_SECTIONS = set()

    def test_probe_with_only_other_family_models_uses_placeholder(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-6.1-sol"], deepseek=["deepseek-v4-pro"])
        core.PROBE_REACHABLE_BY_HOST = {"wrongfamily.test": {"codex": {"deepseek-v4-pro"}}}
        core.PROBE_SUCCESS_BY_HOST = {"wrongfamily.test": {"codex": True}}
        result = core.models_for({"codex": ["gpt-6.1-sol"]},
                                 core.SECTION_CODEX, "wrongfamily.test", strict_probe=False)
        self.assertEqual(result, [core.DISABLED_MODEL_NAME])
        core.PROBE_SUCCESS_BY_HOST = {}
        core.SITE_MODEL_CROSSCHECK = {}

    def test_successful_probe_applies_two_tier_within_detected_models_only(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra", "gpt-7-astra"])
        core.PROBE_REACHABLE_BY_HOST = {"probe.test": {"codex": {"gpt-9-astra", "gpt-8-astra", "gpt-7-astra"}}}
        core.PROBE_SUCCESS_BY_HOST = {"probe.test": {"codex": True}}
        result = core.models_for({"codex": core.select_models(core.ACTIVE_CATALOG, "codex")},
                                 core.SECTION_CODEX, "probe.test", strict_probe=False)
        self.assertEqual(set(result), {"gpt-9-astra", "gpt-8-astra"})
        core.PROBE_SUCCESS_BY_HOST = {}

    def test_disabled_placeholder_keeps_key_when_probe_is_empty(self):
        core.ACTIVE_CATALOG = catalog(claude=["claude-opus-9"])
        core.PROBE_REACHABLE_BY_HOST = {"empty.test": {"claude": set()}}
        core.PROBE_SUCCESS_BY_HOST = {"empty.test": {"claude": True}}
        core.SITE_SECTIONS[("empty.test", core.SECTION_CLAUDE)] = core.SectionSpec(
            mode="replace", declared=True, props={"excluded-models": ["*"]},
            models=(core.ModelSpec(core.DISABLED_MODEL_NAME),))
        result = core.models_for({"claude": ["claude-opus-9"]},
                                 core.SECTION_CLAUDE, "empty.test", strict_probe=False)
        self.assertEqual(result, [core.DISABLED_MODEL_NAME])
        core.PROBE_SUCCESS_BY_HOST = {}

    def test_disabled_placeholder_is_replaced_when_upstream_publishes_models(self):
        core.ACTIVE_CATALOG = catalog(claude=["claude-opus-9"])
        core.PROBE_REACHABLE_BY_HOST = {"empty.test": {"claude": {"claude-opus-9"}}}
        core.PROBE_SUCCESS_BY_HOST = {"empty.test": {"claude": True}}
        core.SITE_SECTIONS[("empty.test", core.SECTION_CLAUDE)] = core.SectionSpec(
            mode="replace", declared=True, props={"excluded-models": ["*"]},
            models=(core.ModelSpec(core.DISABLED_MODEL_NAME),))
        result = core.models_for({"claude": ["claude-opus-9"]},
                                 core.SECTION_CLAUDE, "empty.test", strict_probe=False)
        self.assertEqual(result, ["claude-opus-9"])
        core.PROBE_SUCCESS_BY_HOST = {}

    def test_per_site_probe_keeps_latest_on_latest_probe_failure(self):
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra"])
        core.ACTIVE_CATALOG = cat
        core.PROBE_REACHABLE_BY_HOST = {"example.test": {"codex": {"gpt-8-astra"}}}
        result = core.models_for({"codex": core.select_models(cat, "codex")}, core.SECTION_CODEX, "example.test", strict_probe=False)
        self.assertEqual(set(result), {"gpt-9-astra", "gpt-8-astra"})

    def test_failed_or_missing_probe_uses_nonempty_default(self):
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra", "gpt-7-astra"])
        expected = {"gpt-9-astra", "gpt-8-astra"}
        for reachable in (None, set(), {"unrelated-model"}):
            with self.subTest(reachable=reachable):
                self.assertEqual(set(core.select_models_with_reachability(cat, "codex", reachable, strict=False)), expected)

    def test_openai_absent_unrelated_families_does_not_abort(self):
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra"])
        self.assertEqual(set(core.select_openai_models(cat)), {"gpt-9-astra", "gpt-8-astra"})

    def test_openai_compatibility_ignores_unlisted_provider_families(self):
        cat = catalog(codex_pro=["gpt-9-astra"], deepseek=["deepseek-v4.2", "deepseek-v4.1", "deepseek-v3.2"])
        result = core.select_openai_models(cat)
        self.assertEqual(set(result), {"gpt-9-astra"})

    def test_numeric_minor_versions_are_not_decimal_fractions(self):
        cat = catalog(codex_pro=["gpt-8.10-sol", "gpt-8.9-sol", "gpt-8.8-sol"])
        self.assertEqual(set(core.select_models(cat, "codex")),
                         {"gpt-8.10-sol", "gpt-8.9-sol"})

    def test_bare_alias_can_use_explicit_source_version_metadata(self):
        cat = catalog(codex_pro=[{"id": "gpt-latest", "version": "gpt-9.1"}, "gpt-9-astra", "gpt-8-astra"])
        self.assertEqual(set(core.select_models(cat, "codex")),
                         {"gpt-latest", "gpt-9-astra", "gpt-8-astra"})

    def test_date_snapshot_is_variant_not_a_new_numeric_family(self):
        for date in ("20261001", "2026-10-01"):
            with self.subTest(date=date):
                snapshot = f"gpt-9-{date}"
                cat = catalog(codex_pro=[snapshot, "gpt-9", "gpt-8", "gpt-7"])
                self.assertEqual(core.product_line("codex", snapshot), core.GENERIC_LINE)
                self.assertEqual(core.product_line("codex", f"gpt-9-sol-{date}"), "codex:sol")
                self.assertEqual(set(core.select_models(cat, "codex")),
                                 {snapshot, "gpt-9", "gpt-8"})

    def test_low_tier_names_are_excluded_before_family_ranking(self):
        cat = catalog(codex_pro=["gpt-99-mini", "gpt-98-fast", "gpt-99-sol-mini[free]", "gpt-9-astra", "gpt-8-astra"],
                      gemini=["gemini-99-flash", "gemini-9-pro", "gemini-8-pro"])
        self.assertEqual(set(core.select_models(cat, "codex")), {"gpt-9-astra", "gpt-8-astra"})
        self.assertEqual(set(core.select_models(cat, "gemini")),
                         {"gemini-99-flash", "gemini-9-pro", "gemini-8-pro"})
        for name in ("DeepSeek-V4-Flash[free]", "DeepSeek-V4.1-Flash[free]"):
            self.assertRegex(name, core.FLASH_RE)
        for name in ("vendor/gpt_6_nano:free",):
            self.assertRegex(name, core.LOW_TIER_RE)
        for name in ("deepseek-flashback", "gpt-fastener", "vendor/miniature"):
            self.assertNotRegex(name, core.LOW_TIER_RE)

    def test_existing_entry_removes_historical_and_low_tier_models(self):
        blocks = [("api-key", ['  - api-key: "synthetic-test-key"']),
                  ("base-url", ['    base-url: "https://example.test/v1"']),
                  ("models", core.render_models(["gpt-7-astra", "gpt-99-mini"]))]
        result = core.compute_entry_update(core.SECTION_CODEX, "example.test", blocks,
                                           1, ["gpt-9-astra", "gpt-8-astra"])
        self.assertIsNotNone(result)
        text = "\n".join(result[0])
        self.assertNotIn("gpt-7-astra", text)
        self.assertNotIn("gpt-99-mini", text)
        self.assertIn("gpt-9-astra", text)

    def test_custom_name_uses_ref_and_rejects_low_tier_reference(self):
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra", "gpt-7-astra", "gpt-9-mini"])
        core.ACTIVE_CATALOG = cat
        core.SITE_SECTIONS[("example.test", core.SECTION_CODEX)] = core.SectionSpec(
            mode="append", declared=True,
            models=(core.ModelSpec("brand-premium", ref="gpt-9-astra"),
                    core.ModelSpec("brand-cheap", ref="gpt-9-mini"),
                    core.ModelSpec("brand-old", ref="gpt-7-astra")))
        result = core.models_for({"codex": ["gpt-9-astra", "gpt-8-astra"]},
                                  core.SECTION_CODEX, "example.test")
        self.assertIn("brand-premium", result)
        self.assertNotIn("brand-cheap", result)
        self.assertNotIn("brand-old", result)

    def test_explicit_replace_declaration_precedes_public_catalog_without_site_evidence(self):
        core.ACTIVE_CATALOG = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra", "gpt-7-astra"])
        core.SITE_SECTIONS[("example.test", core.SECTION_CODEX)] = core.SectionSpec(
            mode="replace", declared=True, models=(core.ModelSpec("gpt-7-astra"),))
        with patch.object(core, "warn"):
            result = core.models_for({"codex": ["gpt-9-astra", "gpt-8-astra"]},
                                      core.SECTION_CODEX, "example.test")
        self.assertEqual(result, ["gpt-7-astra"])

    def test_explicit_alias_suffixes_cannot_reintroduce_low_tier(self):
        core.ACTIVE_ALIAS_SUFFIXES = {"gpt-9-astra": ("thinking", "mini", "fast")}
        self.assertEqual(core.apply_alias_suffixes(["gpt-9-astra"]),
                         ["gpt-9-astra", "gpt-9-astra-thinking"])

    def test_offline_catalog_uses_bundled_snapshot_without_adjacent_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundled = Path(tmp) / "models-cache.json"
            bundled.write_text(json.dumps(catalog(codex_pro=["gpt-9-astra"])), encoding="utf-8")
            with patch.object(sys, "_MEIPASS", tmp, create=True):
                result = core.fetch_catalog(str(Path(tmp) / "missing.json"), True)
            self.assertEqual(core.catalog_kind_ids(result, "codex"), ["gpt-9-astra"])

    def test_vendor_expired_cache_survives_all_refresh_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "vendor-cache.json"
            old = {"codex_models": json.dumps({"models": [{"slug": "gpt-9-astra", "visibility": "list"}]})}
            cache.write_text(json.dumps({"fetched_at": 1, "files": old}), encoding="utf-8")
            with patch.object(contracts, "_get", return_value=None):
                files, notes = contracts.fetch_vendor_sources(str(cache), ttl=0)
            self.assertEqual(files, old)
            self.assertIn("codex_models", notes)

    def test_partial_vendor_refresh_preserves_other_sources_and_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "vendor-cache.json"
            old = {"claude_changelog": "Use claude-opus-8.",
                   "codex_models": json.dumps({"models": [{"slug": "gpt-8-astra", "visibility": "list"}]})}
            cache.write_text(json.dumps({"fetched_at": 1, "files": old}), encoding="utf-8")
            new = json.dumps({"models": [{"slug": "gpt-9-astra", "visibility": "list"}]})
            with patch.object(contracts, "_get", side_effect=lambda url: new if "openai/codex" in url else None):
                files, notes = contracts.fetch_vendor_sources(str(cache), ttl=0)
            self.assertEqual(files["claude_changelog"], old["claude_changelog"])
            self.assertEqual(files["codex_models"], new)
            stored = json.loads(cache.read_text(encoding="utf-8"))
            self.assertIn("sources", stored)
            self.assertIn("sha256", stored["sources"]["codex_models"])

    def test_gemini_cli_typescript_model_constants_are_parsed(self):
        files = {"gemini_cli_models": "export const PREVIEW_GEMINI_MODEL = 'gemini-9-pro-preview';\n"
                                        "export const DEFAULT_GEMINI_FLASH_MODEL = 'gemini-9-flash';"}
        parsed = contracts.parse_vendor_sources(files)
        self.assertIn("gemini-9-pro-preview", parsed.get("gemini_text_models", []))

    def test_additional_family_uses_complete_source_release_chronology(self):
        cat = catalog(xai=[{"id": "grok-4.20", "created": 100},
                           {"id": "grok-4.6", "created": 200},
                           {"id": "grok-4.7", "created": 300}])
        self.assertEqual(core.select_models(cat, "grok"), ["grok-4.7", "grok-4.6"])

    def test_partial_release_metadata_uses_numeric_order_without_guessing(self):
        cat = catalog(xai=[{"id": "grok-4.20", "created": 100}, "grok-4.7", "grok-4.6"])
        self.assertEqual(core.select_models(cat, "grok"), ["grok-4.20", "grok-4.7"])

    def test_core_numeric_ranking_ignores_inconsistent_release_timestamps(self):
        cat = catalog(codex_pro=[{"id": "gpt-9-astra", "created": 100},
                                 {"id": "gpt-8-astra", "created": 300},
                                 {"id": "gpt-7-astra", "created": 200}])
        self.assertEqual(core.select_models(cat, "codex"), ["gpt-9-astra", "gpt-8-astra"])

    def test_openai_does_not_resurrect_old_core_models_from_another_group(self):
        cat = catalog(codex_pro=["gpt-9-astra", "gpt-8-astra"],
                      gemini=["gemini-9-pro", "gemini-8-pro"],
                      legacy_group=["gemini-7-pro", "gemini-99-flash"])
        result = core.select_openai_models(cat)
        self.assertNotIn("gemini-7-pro", result)
        self.assertNotIn("gemini-99-flash", result)

    def test_preview_uses_exact_current_models_for_existing_entries(self):
        for section, kind in [(core.SECTION_CODEX, "codex"), (core.SECTION_OPENAI, "openai")]:
            with self.subTest(section=section):
                result = core.preview_write(section, "example.test", {kind: ["gpt-9-astra", "gpt-8-astra"]},
                                            ["gpt-7-astra"], openai_site_exists=True)
                self.assertEqual(set(result.models), {"gpt-9-astra", "gpt-8-astra"})
                self.assertTrue(result.applies)

    def test_catalog_can_decode_official_github_contents_response(self):
        payload = json.dumps(catalog(codex_pro=["gpt-9-astra"])).encode()
        api = "https://api.github.com/repos/router-for-me/models/contents/models.json?ref=main"
        sha = hashlib.sha1(b"blob " + str(len(payload)).encode() + b"\x00" + payload).hexdigest()
        envelope = json.dumps({"sha": sha, "encoding": "base64",
                               "content": base64.encodebytes(payload).decode()}).encode()
        with patch.object(core, "CATALOG_URLS", (api,)), patch("urllib.request.build_opener") as request:
            response = request.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = envelope
            result = core.fetch_catalog(None, False)
        self.assertEqual(core.catalog_kind_ids(result, "codex"), ["gpt-9-astra"])
        self.assertEqual(result["__catalog_provenance__"]["codex-pro"]["git_sha"], sha)

    def test_catalog_checks_git_identity_before_caching_contents_or_blob(self):
        api = "https://api.github.com/repos/router-for-me/models/contents/models.json?ref=main"
        prefix = "https://api.github.com/repos/router-for-me/models/git/blobs/"
        payload = json.dumps(catalog(codex_pro=["gpt-9-astra"])).encode()
        oid = hashlib.sha1(b"blob " + str(len(payload)).encode() + b"\x00" + payload).hexdigest()
        other = "0" * 40
        contents = {"type": "file", "sha": oid, "encoding": "base64", "content": base64.encodebytes(payload).decode()}
        link = {"type": "file", "sha": oid, "encoding": "none", "content": "", "git_url": prefix + oid}
        cases = (
            ("valid-blob", link, contents, True, 2),
            ("wrong-bytes", dict(contents, sha=other), None, False, 1),
            ("missing-sha", dict(contents, sha=None), None, False, 1),
            ("wrong-object", dict(contents, type="symlink"), None, False, 1),
            ("wrong-url", dict(link, git_url=prefix + other), contents, False, 1),
            ("wrong-blob-identity", link, dict(contents, sha=other), False, 2),
            ("invalid-blob-json", link, {"message": "Not Found"}, False, 2),
        )
        for case, first, second, valid, calls in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(core, "CATALOG_URLS", (api,)), patch("urllib.request.build_opener") as opener:
                cache = Path(tmp) / "models.json"
                original = json.dumps(catalog(codex_pro=["old-model"])).encode()
                cache.write_bytes(original)
                response = opener.return_value.open.return_value.__enter__.return_value
                response.status = 200
                response.read.side_effect = [json.dumps(obj).encode() for obj in (first, second)]
                if valid:
                    result = core.fetch_catalog(str(cache), False, required_families={"codex"})
                    self.assertEqual(result["__catalog_provenance__"]["codex-pro"]["git_sha"], oid)
                else:
                    with self.assertRaises(core.InjectorError):
                        core.fetch_catalog(str(cache), False, required_families={"codex"})
                    self.assertEqual(cache.read_bytes(), original)
                self.assertEqual(opener.return_value.open.call_count, calls)

    def test_explicit_false_and_empty_model_overrides_are_not_lost(self):
        desired = core._parse_model_entry({"name": "claude-opus-9", "is-compat": False,
                                           "alias": "", "thinking": {}},
                                          "fixture", core.SECTION_CLAUDE, {})
        result = core.merge_existing_model_specs(core.SECTION_CLAUDE, "example.test", [desired],
            [{"name": "claude-opus-9", "is-compat": True, "alias": "old-alias",
              "thinking": {"levels": ["high"]}}])[0]
        self.assertIs(result.is_compat, False)
        self.assertEqual(result.alias, "")
        self.assertIsNone(result.thinking)

    def test_official_large_source_uses_matching_git_blob(self):
        url = "https://raw.githubusercontent.com/anthropics/claude-code/main/CHANGELOG.md"
        sha = "a" * 40
        contents = json.dumps({"sha": sha, "encoding": "none", "content": "",
            "git_url": "https://api.github.com/repos/anthropics/claude-code/git/blobs/" + sha}).encode()
        blob = json.dumps({"sha": sha, "encoding": "base64",
            "content": base64.b64encode(b"Use claude-opus-9").decode()}).encode()
        with patch.object(contracts, "_UNAVAILABLE_SOURCE_HOSTS", set()), \
             patch.object(contracts, "_get_bytes", side_effect=[None, contents, blob]):
            self.assertEqual(contracts._get(url), "Use claude-opus-9")

    def test_public_api_cache_deduplicates_same_metadata_fetch(self):
        api = "https://api.github.com/repos/openai/codex/contents/models.json?ref=main"
        with patch.object(contracts, "_SOURCE_API_CACHE", {}, create=True), \
             patch.object(contracts, "_SOURCE_API_BLOCKED_UNTIL", 0, create=True), \
             patch("urllib.request.build_opener") as make_opener:
            response = make_opener.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b"fixture"
            self.assertEqual(contracts._get_bytes(api, 1), b"fixture")
            self.assertEqual(contracts._get_bytes(api, 1), b"fixture")
            self.assertEqual(make_opener.return_value.open.call_count, 1)

    def test_public_api_rate_limit_prevents_duplicate_network_retries(self):
        api = "https://api.github.com/repos/openai/codex/contents/models.json?ref=main"
        reset = str(int(time.time()) + 60)
        error = urllib.error.HTTPError(api, 403, "rate limit", {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset}, None)
        with patch.object(contracts, "_SOURCE_API_CACHE", {}, create=True), \
             patch.object(contracts, "_SOURCE_API_BLOCKED_UNTIL", 0, create=True), \
             patch("urllib.request.build_opener") as make_opener:
            make_opener.return_value.open.side_effect = error
            self.assertIsNone(contracts._get_bytes(api, 1))
            self.assertIsNone(contracts._get_bytes(api.replace("models.json", "other.json"), 1))
            self.assertEqual(make_opener.return_value.open.call_count, 1)

    def test_catalog_redirect_cannot_reach_a_user_upstream(self):
        handler = core._CatalogSourceRedirectHandler()
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(None, None, 302, "moved", {}, "https://fixture.invalid/v1/models")


class OpenAIFamilyFilterTests(unittest.TestCase):
    def test_compat_catalog_and_website_apply_the_three_matrix_families(self):
        from browser_inventory import filter_models
        accepted = ["gpt-9-sol", "claude-opus-9", "gemini-9-pro"]
        excluded_families = ["grok-9", "deepseek-v9", "kimi-k9"]
        rejected = excluded_families + ["glm-9", "qwen-9", "mistral-9", "o3", "provider/qwen-8"]
        names = accepted + rejected + ["provider/gpt-9-sol"]
        rows = [{"name": name, "endpoint_types": ["openai"]} for name in names]
        for endpoint_rows in (rows, None):
            self.assertEqual(filter_models(names, core.SECTION_OPENAI, endpoint_rows), accepted + ["provider/gpt-9-sol"])
        cat = catalog(codex_pro=[accepted[0]], claude=[accepted[1]], gemini=[accepted[2]], xai=[excluded_families[0]],
                      deepseek=[excluded_families[1], *rejected], kimi=[excluded_families[2]])
        self.assertEqual(set(core.select_openai_models(cat)), set(accepted))
        self.assertEqual(core.catalog_kind_ids(cat, "deepseek"), [excluded_families[1]])

    def test_openai_compatibility_accepts_only_three_matrix_families(self):
        for name in ("gpt-5.6-sol", "claude-opus-5-5", "gemini-3.1-pro",
                     "ba/gpt-6-luna"):
            with self.subTest(name=name):
                self.assertTrue(core.is_allowed_openai_model(name))
        for name in ("kimi-k3", "grok-4.7", "deepseek-v4-pro", "step-5-preview", "codestral-2508", "qwen3-coder"):
            with self.subTest(name=name):
                self.assertFalse(core.is_allowed_openai_model(name))

    def test_gemini_internal_aliases_are_rejected(self):
        for name in ("gemini-3.1-pro-request", "gemini-3.1-pro-request-antigravity",
                     "gemini-3.1-pro-antigravity"):
            with self.subTest(name=name):
                self.assertIsNotNone(core.GEMINI_INTERNAL_ALIAS_RE.search(name))
        self.assertIsNone(core.GEMINI_INTERNAL_ALIAS_RE.search("gemini-3.1-pro-preview-customtools"))


if __name__ == "__main__":
    unittest.main()
