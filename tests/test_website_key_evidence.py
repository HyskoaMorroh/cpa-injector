import json
from contextlib import ExitStack
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import ttk
from unittest.mock import patch

import cpa_account_injector as core
import cpa_gui as gui
import site_inventory
from probe import ProbeResult


HOST = "catalog.invalid"
URL = "https://catalog.invalid/v1"
NAMES = ["gpt-6.2-sol", "deepseek-v4.1-flash", "gemini-4-carbon", "gemini-4-neon"]
PROTOCOLS = [["openai"], ["openai", "anthropic"], ["gemini", "openai"], ["gemini", "openai"]]
ROWS = [{"name": name, "endpoint_types": labels, "available": True if i < 2 else None}
        for i, (name, labels) in enumerate(zip(NAMES, PROTOCOLS))]
BINDING = site_inventory.credential_model_binding(URL, "test-key")


def records():
    site = {"source": "https://catalog.invalid/pricing", "fetched_at": "2026-12-03", "models": NAMES,
            "source_kind": "operator_screenshot", "endpoint_rows": ROWS}
    api = {"source": URL + "/models", "fetched_at": "2026-12-03", "complete": True, "models": NAMES[1::-1]}
    return {HOST: {"site": {"operator_listing": site, "credential_model_lists": {BINDING: api}}}}


class WebsiteKeyEvidence(unittest.TestCase):
    def test_new_type_requires_observed_website_endpoint_labels(self):
        stamp = "2026-12-10T12:00:00+08:00"
        site = {"source": "https://catalog.invalid/pricing", "fetched_at": stamp, "complete": True,
                "models": ["gpt-9.2-sol", "claude-opus-9-2", "gemini-4.1-pro"]}
        key = core.Account(1, URL, "synthetic-known-binding", ("codex",))
        inventory = {HOST: {"site": {"public_listing": site}}}
        with patch.object(core, "SITE_MODEL_INVENTORY", inventory), patch.object(core, "SITE_SCOPE_BASES", {}):
            self.assertEqual(core.discover_accounts_from_web_inventory([key], []), [])
            site.update(endpoint_rows_fetched_at=stamp, endpoint_rows=[
                {"name": "gpt-9.2-sol", "endpoint_types": ["openai"], "available": True},
                {"name": "claude-opus-9-2", "endpoint_types": ["anthropic"], "available": False},
                {"name": "gemini-4.1-pro", "endpoint_types": ["gemini"], "available": True},
            ])
            self.assertEqual([x.types for x in core.discover_accounts_from_web_inventory([key], [])], [("gemini",)])
            site["endpoint_rows_inherited"] = True
            self.assertEqual(core.discover_accounts_from_web_inventory([key], []), [])

    def test_site_names_do_not_supply_or_override_current_evidence(self):
        for host, section, model in (
            ("freegg.app", core.SECTION_CODEX, "gpt-9.2-sol"),
            ("keyruo.com", core.SECTION_CLAUDE, "claude-opus-9-2"),
            ("api666.zzzcoding.org", core.SECTION_CODEX, None),
        ):
            with self.subTest(host=host), ExitStack() as stack:
                origin = "https://" + host + "/v1"
                key = "synthetic-evidence-key"
                results = []
                if model:
                    results.append(ProbeResult(host, section, attempted=True, http_status=200,
                                               models=[model], models_source=origin + "/models",
                                               origin=origin, api_key=key))
                for name, value in {
                    "PROBE_RESULTS": results, "SITE_MODEL_INVENTORY": {},
                    "SITE_MODEL_CROSSCHECK": {}, "ACTIVE_CATALOG": {},
                    "MODEL_GENERATION_STARTED_AT": 1,
                    "SCOPE_MODEL_SELECTION": {}, "PROBE_SUCCESS_BY_HOST": {},
                    "PROBE_REACHABLE_BY_HOST": {}, "PROBE_EMPTY_SECTIONS": set(),
                }.items():
                    stack.enter_context(patch.object(core, name, value))
                stack.enter_context(patch.object(core, "load_model_evidence", return_value={}))
                actual = core.models_for({}, section, host, source_url=origin, source_keys=(key,))
                self.assertEqual(actual, [model or core.DISABLED_MODEL_NAME])

    def test_sibling_history_requires_the_same_recorded_type_and_endpoint(self):
        root = "https://catalog.invalid/group-one"
        for section, base, endpoint in (
            (core.SECTION_CODEX, root + "/v1", root + "/v1/models"),
            (core.SECTION_CLAUDE, root, root + "/v1/models"),
            (core.SECTION_GEMINI, root, root + "/v1beta/models"),
        ):
            with self.subTest(section=section):
                checked = {"complete": True, "fetched_at": "2026-12-10T12:00:00+08:00"}
                receipts = {
                    "good": {**checked, "section": section, "source": endpoint, "models": ["fixture-model"]},
                    "wrong-scheme": {**checked, "section": section, "source": endpoint.replace("https:", "http:"),
                                     "models": ["wrong-scheme-model"]},
                    "other-route": {**checked, "section": section, "source": endpoint.replace("group-one", "group-two"),
                                    "models": ["other-route-model"]},
                    "untyped": {**checked, "source": endpoint, "models": ["untyped-model"]},
                    "undated": {"complete": True, "source": endpoint, "section": section, "models": ["undated-model"]},
                }
                inv = {HOST: {"site": {"credential_model_lists": receipts}}}
                with patch.object(core, "PROBE_RESULTS", []), patch.object(core, "SITE_MODEL_INVENTORY", inv):
                    self.assertEqual(core.site_probe_models(HOST, section, base), ["fixture-model"])

    def test_saved_panel_shows_four_web_rows_and_two_key_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "site_model_inventory.json"
            path.write_text(json.dumps(records()), encoding="utf8")
            root = tk.Tk()
            root.withdraw()
            self.addCleanup(root.destroy)
            tab = gui.GenerateTab.__new__(gui.GenerateTab)
            ttk.Frame.__init__(tab, root)
            tab.inventory_dir = path.parent
            tab.inventory_host = tk.StringVar(root, value=HOST)
            tab.inventory_account = tk.StringVar(root, value="test")
            tab.inventory_status = tk.StringVar(root)
            tab.inventory_bindings = {HOST: {BINDING: "test"}}
            tab._open_saved_inventory()
            def descendants(widget):
                for child in widget.winfo_children():
                    yield child
                    yield from descendants(child)
            table = next(w for w in descendants(tab) if isinstance(w, ttk.Treeview))
            self.assertEqual([table.item(row, "values") for row in table.get_children()],
                             [(name, "、".join(types), "可用" if i < 2 else "未标明")
                              for i, (name, types) in enumerate(zip(NAMES, PROTOCOLS))])
            self.assertIn("用户截图", tab.inventory_status.get())
            tab._open_saved_inventory(api=True)
            key_list = next(w for w in descendants(tab) if isinstance(w, tk.Listbox))
            self.assertEqual(key_list.get(0, "end"), tuple(NAMES[1::-1]))
            self.assertIn("所选密钥 API", tab.inventory_status.get())

    def test_fresh_probe_wins_over_stale_key_receipt_and_joins_only_bound_website(self):
        data = records()
        data[HOST]["site"]["browser_model_lists"] = {BINDING: {
            "source": "https://catalog.invalid/models", "fetched_at": "2026-12-10T12:00:00+08:00",
            "source_kind": "browser_session", "complete": True, "models": ["gpt-7-sol"]}}
        probe = ProbeResult(HOST, core.SECTION_CODEX, attempted=True, http_status=200,
                            models=["gpt-8-sol"], models_source="/models", origin=URL, api_key="test-key",
                            probed_at="2026-12-10T12:01:00+08:00")
        with patch.object(core, "SITE_MODEL_INVENTORY", data), \
                patch.object(core, "PROBE_RESULTS", [probe]), \
                patch.object(core, "MODEL_GENERATION_STARTED_AT",
                             core._iso_timestamp("2026-12-10T11:59:00+08:00")):
            selected = core.models_for({}, core.SECTION_CODEX, HOST, source_url=URL, source_keys=("test-key",))
            self.assertEqual(set(selected), {"gpt-7-sol", "gpt-8-sol"})
            check = core.SITE_MODEL_CROSSCHECK[(HOST, core.SECTION_CODEX)]
            self.assertEqual(check["probe_only"], ["gpt-8-sol"])
            self.assertEqual(check["web_only"], ["gpt-7-sol"])
            probe.api_key = "sibling-key"
            self.assertEqual(set(core.models_for({}, core.SECTION_CODEX, HOST, source_url=URL, source_keys=("test-key",))),
                             {"gpt-7-sol", "gpt-8-sol"})

    def test_bound_credential_directories_use_serviceable_union(self):
        keys = ("key-one", "key-two")
        data = {HOST: {"site": {"credential_model_lists": {
            site_inventory.credential_model_binding(URL, keys[0], core.SECTION_CODEX): {
                "source": URL + "/models", "fetched_at": "2026-12-09", "complete": True,
                "models": ["gpt-9-astra"]},
            site_inventory.credential_model_binding(URL, keys[1], core.SECTION_CODEX): {
                "source": URL + "/models", "fetched_at": "2026-12-09", "complete": True,
                "models": ["gpt-8-astra"]},
        }}}}
        names = site_inventory.credential_models(data, HOST, URL, keys, section_name=core.SECTION_CODEX)
        self.assertEqual(names, ["gpt-9-astra", "gpt-8-astra"])

    def test_multi_key_scope_selection_keeps_each_directory_and_reports_difference(self):
        keys = ("key-one", "key-two")
        records_by_binding = {}
        for key, names in ((keys[0], ["gpt-9-astra"]), (keys[1], ["gpt-8-astra"])):
            binding = site_inventory.credential_model_binding(URL, key, core.SECTION_CODEX)
            records_by_binding[binding] = {"section": core.SECTION_CODEX,
                                           "source": URL + "/models", "fetched_at": "2026-12-09",
                                           "complete": True, "models": names}
        inventory = {HOST: {"site": {"credential_model_lists": records_by_binding}}}
        document = {core.SECTION_CODEX: [
            {"base-url": URL, "api-key": keys[0]}, {"base-url": URL, "api-key": keys[1]}]}
        address = core.normalize_base_url(URL, core.SECTION_CODEX)
        skipped = [ProbeResult(HOST, core.SECTION_CODEX, origin=URL, api_key=key,
                               attempted=False, skipped_reason="cooldown") for key in keys]
        for observations in ([], skipped):
            selection, raw_differences = {}, []
            with self.subTest(cooldown=bool(observations)), ExitStack() as stack:
                stack.enter_context(patch.object(core, "SITE_MODEL_INVENTORY", inventory))
                stack.enter_context(patch.object(core, "PROBE_RESULTS", observations))
                stack.enter_context(patch.object(core, "SITE_MODEL_CROSSCHECK", {}))
                stack.enter_context(patch.object(core, "SCOPE_MODEL_SELECTION", selection))
                conflicts = core.credential_scope_conflicts(document, raw_differences=raw_differences,
                                                            scope_selection=selection)
                self.assertEqual(selection[(core.SECTION_CODEX, address, keys[0])], ("gpt-9-astra",))
                self.assertEqual(selection[(core.SECTION_CODEX, address, keys[1])], ("gpt-8-astra",))
                self.assertEqual(len(conflicts), 1)
                self.assertEqual(len(raw_differences), 1)
                difference = raw_differences[0]
                self.assertEqual(set(difference["only_a"] + difference["only_b"]), {"gpt-8-astra", "gpt-9-astra"})

    def test_successful_probe_results_use_serviceable_model_union(self):
        probes = [
            ProbeResult(HOST, core.SECTION_CODEX, attempted=True, http_status=200,
                       models=["gpt-9-astra"], models_source="/v1/models", origin=URL, api_key="key-one"),
            ProbeResult(HOST, core.SECTION_CODEX, attempted=True, http_status=200,
                       models=["gpt-8-astra"], models_source="/v1/models", origin=URL, api_key="key-two"),
        ]
        catalog = {"codex-pro": [{"id": "gpt-9-astra"}, {"id": "gpt-8-astra"}, {"id": "gpt-7-astra"}]}
        with patch.object(core, "ACTIVE_CATALOG", catalog),                 patch.object(core, "SITE_MODEL_INVENTORY", {}),                 patch.object(core, "PROBE_RESULTS", probes),                 patch.object(core, "PROBE_SUCCESS_BY_HOST", {HOST: {"codex": True}}),                 patch.object(core, "PROBE_REACHABLE_BY_HOST", {}),                 patch.object(core, "PROBE_EMPTY_SECTIONS", set()),                 patch.object(core, "SITE_MODEL_CROSSCHECK", {}):
            selected = core.models_for({}, core.SECTION_CODEX, HOST, source_url=URL,
                                       source_keys=("key-one", "key-two"))
        self.assertEqual(selected, ["gpt-9-astra", "gpt-8-astra"])

    def test_raw_crosscheck_keeps_models_removed_by_tier_rules(self):
        catalog = {"codex-pro": [{"id": "gpt-9.1"}, {"id": "gpt-9.1-mini"}]}
        probe = ProbeResult(HOST, core.SECTION_CODEX, attempted=True, http_status=200,
                            models=["gpt-9.1", "gpt-9.1-mini"], models_source="/v1/models",
                            origin=URL, api_key="test-key", probed_at="2026-12-10T00:00:00+08:00")
        with patch.object(core, "ACTIVE_CATALOG", catalog), \
                patch.object(core, "SITE_MODEL_INVENTORY", {}), \
                patch.object(core, "PROBE_RESULTS", [probe]), \
                patch.object(core, "PROBE_SUCCESS_BY_HOST", {HOST: {"codex": True}}), \
                patch.object(core, "PROBE_REACHABLE_BY_HOST", {}), \
                patch.object(core, "PROBE_EMPTY_SECTIONS", set()), \
                patch.object(core, "SITE_MODEL_CROSSCHECK", {}):
            selected = core.models_for({"codex": ["gpt-9.1"]}, core.SECTION_CODEX, HOST,
                                       source_url=URL, source_keys=("test-key",))
            check = core.SITE_MODEL_CROSSCHECK[(HOST, core.SECTION_CODEX)]
        self.assertEqual(selected, ["gpt-9.1"])
        self.assertEqual(check["probe_only"], ["gpt-9.1", "gpt-9.1-mini"])

    def test_stale_website_and_credential_lists_do_not_join_a_newer_probe(self):
        stale_models = ["gpt-10-sol"]
        data = {HOST: {"site": {
            "authenticated_listing": {
                "source": "https://catalog.invalid/models",
                "fetched_at": "2026-12-03T12:00:00+08:00",
                "source_kind": "website_session", "complete": True,
                "login_verified": True, "account_fingerprint": "a" * 12,
                "site_user_fingerprint": "b" * 12, "page_count": 1,
                "models": stale_models,
            },
            "credential_model_lists": {BINDING: {
                "section": core.SECTION_CODEX, "source": URL + "/models",
                "fetched_at": "2026-12-03T12:00:00+08:00", "complete": True,
                "models": stale_models,
            }},
        }}}
        probe = ProbeResult(HOST, core.SECTION_CODEX, attempted=True, http_status=200,
                            models=["gpt-9-sol"], models_source="/v1/models", origin=URL,
                            api_key="test-key", probed_at="2026-12-10T12:00:00+08:00")
        catalog = {"codex-pro": [{"id": "gpt-10-sol"}, {"id": "gpt-9-sol"},
                                   {"id": "gpt-8-sol"}]}
        with patch.object(core, "ACTIVE_CATALOG", catalog), \
                patch.object(core, "SITE_MODEL_INVENTORY", data), \
                patch.object(core, "SITE_MODEL_SOURCE_RECIPES", {}), \
                patch.object(core, "PROBE_RESULTS", [probe]), \
                patch.object(core, "PROBE_SUCCESS_BY_HOST", {HOST: {"codex": True}}), \
                patch.object(core, "PROBE_REACHABLE_BY_HOST", {}), \
                patch.object(core, "PROBE_EMPTY_SECTIONS", set()), \
                patch.object(core, "SITE_MODEL_CROSSCHECK", {}):
            selected = core.models_for({"codex": ["gpt-10-sol", "gpt-9-sol"]},
                                       core.SECTION_CODEX, HOST, source_url=URL,
                                       source_keys=("test-key",))
        self.assertEqual(selected, ["gpt-9-sol"])

    def test_probe_for_an_unrelated_host_does_not_mark_this_scope_failed(self):
        other = ProbeResult("other.invalid", core.SECTION_CODEX, attempted=True, http_status=401,
                            origin="https://other.invalid/v1", api_key="other-key",
                            probed_at="2026-12-10T12:00:00+08:00")
        with patch.object(core, "SITE_MODEL_INVENTORY", {}), \
                patch.object(core, "PROBE_RESULTS", [other]), \
                patch.object(core, "PROBE_SUCCESS_BY_HOST", {}), \
                patch.object(core, "PROBE_REACHABLE_BY_HOST", {}), \
                patch.object(core, "PROBE_EMPTY_SECTIONS", set()), \
                patch.object(core, "SITE_MODEL_CROSSCHECK", {}):
            selected = core.models_for({"codex": ["gpt-9-sol", "gpt-8-sol"]},
                                       core.SECTION_CODEX, HOST, source_url=URL,
                                       source_keys=("test-key",))
        self.assertEqual(set(selected), {"gpt-9-sol", "gpt-8-sol"})

    def test_current_probe_failure_does_not_fall_back_to_stale_credential_receipt(self):
        data = records()
        failed = ProbeResult(HOST, core.SECTION_CODEX, attempted=True, http_status=401,
                             origin=URL, api_key="test-key",
                             probed_at="2026-12-10T12:00:00+08:00")
        with patch.object(core, "SITE_MODEL_INVENTORY", data), \
                patch.object(core, "PROBE_RESULTS", [failed]), \
                patch.object(core, "PROBE_SUCCESS_BY_HOST", {}), \
                patch.object(core, "PROBE_REACHABLE_BY_HOST", {}), \
                patch.object(core, "PROBE_EMPTY_SECTIONS", set()), \
                patch.object(core, "SITE_MODEL_CROSSCHECK", {}):
            selected = core.models_for({"codex": ["gpt-9-sol", "gpt-8-sol"]},
                                       core.SECTION_CODEX, HOST, source_url=URL,
                                       source_keys=("test-key",))
        self.assertEqual(selected, [])

    def test_verified_authenticated_listing_joins_successful_probe_without_scope_tag(self):
        listing = {"source": "https://catalog.invalid/pricing", "fetched_at": "2026-12-10T12:00:00+08:00",
                   "source_kind": "website_session", "complete": True, "login_verified": True,
                   "endpoint_rows_fetched_at": "2026-12-10T12:00:00+08:00",
                   "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12,
                   "page_count": 2, "models": ["gpt-9-astra"],
                   "endpoint_rows": [{"name": "gpt-9-astra", "endpoint_types": ["openai"], "available": True}]}
        probe = ProbeResult(HOST, core.SECTION_CODEX, attempted=True, http_status=200,
                            models=["gpt-8-astra"], models_source="/v1/models", origin=URL, api_key="test-key",
                            probed_at="2026-12-10T12:01:00+08:00")
        inventory = {HOST: {"site": {"authenticated_listing": listing}}}
        catalog = {"codex-pro": [{"id": "gpt-9-astra"}, {"id": "gpt-8-astra"}, {"id": "gpt-7-astra"}]}
        with patch.object(core, "ACTIVE_CATALOG", catalog), \
                patch.object(core, "SITE_MODEL_INVENTORY", inventory), \
                patch.object(core, "SITE_MODEL_SOURCE_RECIPES", {}), \
                patch.object(core, "PROBE_RESULTS", [probe]), \
                patch.object(core, "MODEL_GENERATION_STARTED_AT",
                             core._iso_timestamp("2026-12-10T11:59:00+08:00")):
            selected = core.models_for({}, core.SECTION_CODEX, HOST, source_url=URL,
                                       source_keys=("test-key",))
            self.assertEqual(selected, ["gpt-9-astra", "gpt-8-astra"])
            listing.update(endpoint_rows_fetched_at="2026-12-09T12:00:00+08:00", endpoint_rows_inherited=True)
            selected = core.models_for({}, core.SECTION_CODEX, HOST, source_url=URL,
                                       source_keys=("test-key",))
            self.assertEqual(selected, ["gpt-8-astra"])

    def test_linuxdo_screenshot_fallback_is_unioned_with_probe_after_login_failure(self):
        listing = {"source": "https://catalog.invalid/pricing", "source_kind": "operator_screenshot",
                   "temporary_exception": "linuxdo screenshot", "fetched_at": "2026-12-09",
                   "generation_scope": "site", "complete": True, "authoritative": True,
                   "models": ["gpt-9-astra"], "sections": {core.SECTION_CODEX: ["gpt-9-astra"]}}
        probe = ProbeResult(HOST, core.SECTION_CODEX, attempted=True, http_status=200,
                            models=["gpt-8-astra"], models_source="/v1/models", origin=URL, api_key="test-key")
        inventory = {HOST: {"site": {"operator_listing": listing}}}
        recipes = {HOST: {"model_source": "operator_listing", "login_method": "linuxdo"}}
        catalog = {"codex-pro": [{"id": "gpt-9-astra"}, {"id": "gpt-8-astra"}, {"id": "gpt-7-astra"}]}
        with patch.object(core, "ACTIVE_CATALOG", catalog), \
             patch.object(core, "SITE_MODEL_INVENTORY", inventory), \
             patch.object(core, "SITE_MODEL_SOURCE_RECIPES", recipes), \
             patch.object(core, "PROBE_RESULTS", [probe]), \
             patch.object(core, "PROBE_SUCCESS_BY_HOST", {HOST: {"codex": True}}), \
             patch.object(core, "PROBE_REACHABLE_BY_HOST", {}), \
             patch.object(core, "PROBE_EMPTY_SECTIONS", set()), \
             patch.object(core, "SITE_MODEL_CROSSCHECK", {}), \
             patch.object(core, "SCOPE_MODEL_SELECTION", {}), \
             patch.object(core, "BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS", {HOST}):
            selected = core.models_for({}, core.SECTION_CODEX, HOST, source_url=URL,
                                       source_keys=("test-key",))
        self.assertEqual(set(selected), {"gpt-9-astra", "gpt-8-astra"})

    def test_linuxdo_public_screenshot_record_is_used_by_the_operator_path(self):
        host = "runanytime.hxi.me"
        page_url = "https://runanytime.hxi.me/pricing"
        screenshot = {
            "source": "https://runanytime.hxi.me/human-visible-20261204",
            "fetched_at": "2026-12-09T03:15:00+08:00",
            "complete": True,
            "models": ["gpt-6-astra", "claude-sonnet-4-6"],
            "temporary_exception": "runanytime linuxdo screenshot union authorized by operator",
        }
        inventory = {host: {"site": {"public_listing": screenshot}}}
        recipes = {host: {"model_source": "operator_listing", "login_method": "linuxdo"}}
        with patch.object(core, "SITE_MODEL_INVENTORY", inventory), \
             patch.object(core, "BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS", {host}), \
                patch.object(core, "SITE_MODEL_SOURCE_RECIPES", recipes):
            self.assertEqual(core.operator_models_for(host, core.SECTION_CODEX), ["gpt-6-astra"])
            selected = site_inventory.generation_website_listing(
                inventory, host, allow_operator=True,
                accepts=lambda row: core._generation_listing_allowed(host, row)
                and bool(row.get("temporary_exception")))
            self.assertEqual(selected["models"], screenshot["models"])

        from browser_inventory import _read_operator_models
        with tempfile.TemporaryDirectory() as directory:
            inventory_path = Path(directory) / "site_model_inventory.json"
            inventory_path.write_text(json.dumps(inventory), encoding="utf-8")
            self.assertEqual(_read_operator_models(
                inventory_path, host, page_url, allow_linuxdo_legacy=True), screenshot["models"])

    def test_operator_screenshot_source_is_allowed_only_for_declared_linuxdo_site(self):
        screenshot = {"source": "operator screenshot", "source_kind": "operator_screenshot",
                      "fetched_at": "2026-12-09", "complete": True, "models": ["gpt-9-astra"]}
        inventory = {HOST: {core.SECTION_CODEX: screenshot}}
        with patch.object(core, "SITE_MODEL_INVENTORY", inventory),                 patch.object(core, "SITE_MODEL_SOURCE_RECIPES", {}):
            self.assertIsNone(core._inventory_models(HOST, core.SECTION_CODEX, track=False))
        recipes = {HOST: {"model_source": "operator_listing", "login_method": "linuxdo"}}
        with patch.object(core, "SITE_MODEL_INVENTORY", inventory), \
             patch.object(core, "SITE_MODEL_SOURCE_RECIPES", recipes), \
             patch.object(core, "BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS", {HOST}):
            self.assertEqual(core._inventory_models(HOST, core.SECTION_CODEX, track=False), ["gpt-9-astra"])

    def test_explicit_public_endpoint_labels_survive_family_tiering(self):
        record = {"source": "https://catalog.invalid/pricing", "fetched_at": "2026-12-03",
                  "complete": True, "models": ["deepseek-v4.1", "claude-opus-5"], "endpoint_rows": [
                      {"name": "deepseek-v4.1", "endpoint_types": ["anthropic"], "available": None},
                      {"name": "claude-opus-5", "endpoint_types": ["openai"], "available": True}]}
        with patch.object(core, "SITE_MODEL_INVENTORY", {HOST: {"site": {"public_listing": record}}}):
            self.assertEqual(core.models_for({}, core.SECTION_CLAUDE, HOST), ["deepseek-v4.1"])
