import sys
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import probe as pm


class ProbeSuccessGatingTests(unittest.TestCase):
    def setUp(self):
        self.old_reach = core.PROBE_REACHABLE_BY_HOST
        self.old_success = core.PROBE_SUCCESS_BY_HOST
        self.old_empty = core.PROBE_EMPTY_SECTIONS
        self.old_sections = dict(core.SITE_SECTIONS)
        self.old_catalog = core.ACTIVE_CATALOG
        core.PROBE_REACHABLE_BY_HOST = {}
        core.PROBE_SUCCESS_BY_HOST = {}
        core.PROBE_EMPTY_SECTIONS = set()
        core.SITE_SECTIONS.clear()

    def tearDown(self):
        core.PROBE_REACHABLE_BY_HOST = self.old_reach
        core.PROBE_SUCCESS_BY_HOST = self.old_success
        core.PROBE_EMPTY_SECTIONS = self.old_empty
        core.SITE_SECTIONS.clear()
        core.SITE_SECTIONS.update(self.old_sections)
        core.ACTIVE_CATALOG = self.old_catalog

    def test_successful_probe_removes_unlisted_latest(self):
        host = "runanytime.hxi.me"
        core.PROBE_REACHABLE_BY_HOST = {host: {"codex": {"gpt-5.6-sol"}}}
        core.PROBE_SUCCESS_BY_HOST = {host: {"codex": True}}
        plan = {"codex": ["gpt-6.1-sol", "gpt-6-astra", "gpt-5.6-sol"]}
        actual = core.models_for(plan, core.SECTION_CODEX, host)
        self.assertEqual(actual, ["gpt-5.6-sol"])

    def test_required_declaration_absent_from_successful_probe_is_dropped(self):
        host = "anyrouter.top"
        core.PROBE_REACHABLE_BY_HOST = {host: {"claude": {"claude-fable-5-1-reversed"}}}
        core.PROBE_SUCCESS_BY_HOST = {host: {"claude": True}}
        core.SITE_SECTIONS[(host, core.SECTION_CLAUDE)] = core.SectionSpec(
            mode="replace", declared=True,
            models=(core.ModelSpec("claude-opus-5-5", required=True),
                    core.ModelSpec("claude-fable-5-1-reversed", required=True)))
        actual = core.models_for({"claude": []}, core.SECTION_CLAUDE, host)
        self.assertEqual(actual, ["claude-fable-5-1-reversed"])

    def test_verified_custom_declaration_cannot_expand_a_successful_probe(self):
        host = "custom.example"
        core.PROBE_REACHABLE_BY_HOST = {host: {"claude": {"claude-fable-5-1-reversed"}}}
        core.PROBE_SUCCESS_BY_HOST = {host: {"claude": True}}
        core.SITE_SECTIONS[(host, core.SECTION_CLAUDE)] = core.SectionSpec(
            mode="replace", declared=True,
            models=(core.ModelSpec("claude-custom-shadow", required=True, verified=True),))
        actual = core.models_for({"claude": []}, core.SECTION_CLAUDE, host)
        self.assertEqual(actual, ["claude-fable-5-1-reversed"])

    def test_reachable_by_host_intersects_multiple_keys(self):
        results = [
            pm.ProbeResult(host="h", section="codex-api-key", attempted=True,
                           models=["gpt-6-astra", "gpt-5.6-sol"]),
            pm.ProbeResult(host="h", section="codex-api-key", attempted=True,
                           models=["gpt-5.6-sol"]),
        ]
        out = pm.reachable_by_host(results)
        self.assertEqual(out["h"]["codex"], {"gpt-5.6-sol"})

    def test_prune_empty_section_removes_all_host_entries(self):
        lines = [
            "claude-api-key:",
            "  - api-key: \"k1\"",
            "    base-url: \"https://ccll.xyz\"",
            "    models:",
            "      - name: \"claude-opus-5-5\"",
            "  - api-key: \"k2\"",
            "    base-url: \"https://other.example\"",
            "    models:",
            "      - name: \"claude-opus-5-5\"",
        ]
        out, removed = core.prune_empty_sections(
            lines, {("ccll.xyz", core.SECTION_CLAUDE)})
        self.assertEqual(removed, 1)
        text = "\n".join(out)
        self.assertNotIn("k1", text)
        self.assertIn("k2", text)

    def test_prune_empty_openai_site_removes_whole_site(self):
        lines = [
            "openai-compatibility:",
            "  - name: \"ccll\"",
            "    base-url: \"https://ccll.xyz/v1\"",
            "    models:",
            "      - name: \"gpt-5.5\"",
            "    api-key-entries:",
            "      - api-key: \"k1\"",
            "  - name: \"other\"",
            "    base-url: \"https://other.example/v1\"",
            "    models:",
            "      - name: \"gpt-5.5\"",
            "    api-key-entries:",
            "      - api-key: \"k2\"",
        ]
        out, removed = core.prune_empty_sections(
            lines, {("ccll.xyz", core.SECTION_OPENAI)})
        self.assertEqual(removed, 1)
        text = "\n".join(out)
        self.assertNotIn("ccll", text)
        self.assertIn("other", text)

    def test_empty_section_guard_keeps_the_disabled_slot(self):
        host = "ccll.xyz"
        core.PROBE_EMPTY_SECTIONS = {(host, core.SECTION_CLAUDE)}
        self.assertEqual(core.models_for({"claude": ["claude-opus-5-5"]},
                                         core.SECTION_CLAUDE, host), [core.DISABLED_MODEL_NAME])

    def test_native_xai_is_outside_missing_type_recovery(self):
        lines = ["port: 8317"]
        result = pm.ProbeResult(
            host="api.x.ai", section="xai-api-key", attempted=True,
            models=["grok-4.7"], origin="https://api.x.ai/v1", api_key="xai-key")
        found = core.discover_accounts_from_probe([result], lines)
        self.assertEqual(found, [])
        self.assertEqual(core.TYPE_TO_SECTION["xai"], core.SECTION_XAI)

    def test_kimi_is_excluded_from_openai_type_discovery_by_matrix(self):
        result = pm.ProbeResult(
            host="kimi.example", section="openai-compatibility", attempted=True,
            http_status=200, models=["kimi-k3.1-pro"], models_source="https://kimi.example/v1/models",
            origin="https://kimi.example/v1", api_key="kimi-key")
        found = core.discover_accounts_from_probe([result], ["port: 8317"])
        self.assertEqual(found, [])

    def test_low_tier_only_detection_does_not_add_empty_type(self):
        lines = ["port: 8317"]
        result = pm.ProbeResult(
            host="ai.venlacy.com", section="codex-api-key", attempted=True,
            models=["deepseek-v4.1-flash-1017"], origin="https://ai.venlacy.com/v1",
            api_key="venlacy-key")
        self.assertEqual(core.discover_accounts_from_probe([result], lines), [])

    def test_only_current_success_with_a_type_valid_selected_model_reopens_a_disabled_scope(self):
        host = "disabled.fixture.invalid"
        valid_url = "https://disabled.fixture.invalid/v1"
        failed_url = "https://disabled.fixture.invalid/failed"
        wrong_type_url = "https://disabled.fixture.invalid/wrong-type"
        document = {core.SECTION_CODEX: [
            {"base-url": valid_url, "api-key": "key-valid", "weight": 0, "excluded-models": ["*"]},
            {"base-url": failed_url, "api-key": "key-failed", "weight": 0, "excluded-models": ["*"]},
            {"base-url": wrong_type_url, "api-key": "key-wrong-type", "weight": 0, "excluded-models": ["*"]},
        ]}
        results = [
            pm.ProbeResult(host, core.SECTION_CODEX, attempted=True, http_status=200,
                           models=["gpt-9.1"], models_source=valid_url + "/models",
                           origin=valid_url, api_key="key-valid", probed_at="2026-12-10T12:00:00+08:00"),
            pm.ProbeResult(host, core.SECTION_CODEX, attempted=True, http_status=401,
                           origin=failed_url, api_key="key-failed", probed_at="2026-12-10T12:00:01+08:00"),
            pm.ProbeResult(host, core.SECTION_CODEX, attempted=True, http_status=200,
                           models=["deepseek-v4.1"], models_source=wrong_type_url + "/models",
                           origin=wrong_type_url, api_key="key-wrong-type", probed_at="2026-12-10T12:00:02+08:00"),
        ]
        def selected(_plan, _section, _host, *, source_url, source_keys):
            if source_url.endswith("/failed/v1"):
                return [core.DISABLED_MODEL_NAME]
            if source_url.endswith("/wrong-type/v1"):
                return [core.DISABLED_MODEL_NAME]
            return ["gpt-9.1"]
        with patch.object(core, "PROBE_RESULTS", results), patch.object(core, "models_for", side_effect=selected):
            scopes = core.probe_supported_disabled_scopes(document, {"codex": ["gpt-9.1"]})
        self.assertEqual(scopes, {(core.SECTION_CODEX, core.normalize_base_url(valid_url, core.SECTION_CODEX),
                                  "key-valid")})

    def test_recovery_cannot_borrow_a_peer_a_stale_selection_or_a_partial_page(self):
        host, address, section = "disabled.fixture.invalid", "https://disabled.fixture.invalid/v1", core.SECTION_CODEX
        document = {section: [{"base-url": address, "api-key": "own", "excluded-models": ["*"]}]}
        for key, origin, names, complete in (("other", address, ["gpt-9.1"], True),
                ("own", address + "/team", ["gpt-9.1"], True), ("own", address, ["gpt-9.0"], True),
                ("own", address, ["deepseek-v4"], True), ("own", address, ["gpt-9.1"], False)):
            row = pm.ProbeResult(host, section, attempted=True, http_status=200, models_source=origin + "/models",
                                 origin=origin, api_key=key, models=names)
            row.complete = complete
            with self.subTest(names=names, complete=complete), patch.object(core, "PROBE_RESULTS", [row]), \
                    patch.object(core, "models_for", return_value=["gpt-9.1"]):
                self.assertFalse(core.probe_supported_disabled_scopes(document, {}))

    def test_grok_on_third_party_openai_is_not_moved_to_xai(self):
        lines = ["port: 8317"]
        result = pm.ProbeResult(
            host="ccll.xyz", section="openai-compatibility", attempted=True,
            http_status=200, models=["grok-4.7"], models_source="https://ccll.xyz/v1/models",
            origin="https://ccll.xyz/v1", api_key="ccll-key")
        found = core.discover_accounts_from_probe([result], lines)
        self.assertEqual(found, [])

    def test_discovers_type_absent_from_config(self):
        lines = [
            "codex-api-key:",
            "  - api-key: \"k1\"",
            "    base-url: \"https://new.example/v1\"",
            "    models:",
            "      - name: \"gpt-6-astra\"",
        ]
        result = pm.ProbeResult(
            host="new.example", section="claude-api-key", attempted=True,
            http_status=200, models=["claude-opus-5"], models_source="https://new.example/v1/models",
            origin="https://new.example", api_key="k1")
        found = core.discover_accounts_from_probe([result], lines)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].types, ("claude",))
        self.assertEqual(found[0].api_key, "k1")

    def test_catalog_response_can_only_discover_its_own_protocol(self):
        result = pm.ProbeResult(
            "mixed.fixture.invalid", core.SECTION_CODEX, attempted=True, http_status=200,
            origin="https://mixed.fixture.invalid/v1", api_key="fixture-key",
            models_source="https://mixed.fixture.invalid/v1/models",
            models=["gpt-9.2-sol", "claude-opus-5", "gemini-4.1-pro"])
        with patch.object(core, "RECOVERY_PROBE_MODELS", {}):
            self.assertEqual([a.types for a in core.discover_accounts_from_probe([result], [])], [("codex",)])
            result.models_source = "https://mixed.fixture.invalid/v1beta/models"
            self.assertEqual(core.discover_accounts_from_probe([result], []), [])

    def test_does_not_discover_type_that_already_exists(self):
        lines = [
            "claude-api-key:",
            "  - api-key: \"k1\"",
            "    base-url: \"https://new.example\"",
            "    models:",
            "      - name: \"claude-opus-5\"",
        ]
        result = pm.ProbeResult(
            host="new.example", section="claude-api-key", attempted=True,
            http_status=200, models=["claude-opus-5"], models_source="https://new.example/v1/models",
            origin="https://new.example", api_key="k1")
        self.assertEqual(core.discover_accounts_from_probe([result], lines), [])

    def test_502_503_are_no_cooldown_rules(self):
        rules = {(st, action) for st, _matches, action in core.COOLDOWN_RULES}
        self.assertIn((502, "continue"), rules)
        self.assertIn((503, "continue"), rules)


if __name__ == "__main__":
    unittest.main()
