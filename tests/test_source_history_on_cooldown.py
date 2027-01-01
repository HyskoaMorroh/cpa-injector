import unittest
from unittest.mock import patch
from types import SimpleNamespace
import cpa_account_injector as core
import site_inventory


class HistoryOnCooldown(unittest.TestCase):
    def choice(self, *, disabled=False, denied=False, unbound=False):
        section = core.SECTION_CODEX
        base = "https://history.invalid/v1"
        addr = core.normalize_base_url(base, section)
        keys = ["first", "second", "unknown"]
        records = {site_inventory.credential_model_binding(base, k, section):
                   {"models": [n], "section": section, "source": base + "/models", "complete": True,
                    "fetched_at": "2026-12-01T01:00:00Z"}
                   for k,n in zip(keys, ["gpt-6.2-sol", "gpt-6.3-astra"])}
        site = {"credential_model_lists": records}
        if denied:
            site["credential_failures"] = {site_inventory.credential_model_binding(base, keys[-1], section):
                {"section":section, "operator_confirmed":True,"http_status":403,"reason":"permission",
                 "fetched_at":"2026-12-03T01:00:00Z"}}
        doc = {section: [{"base-url":base, "api-key":k, "weight":int(not disabled),
                          "models":[{"name":"gpt-6.1-sol"}]} for k in keys]}
        with patch.multiple(core, MODEL_GENERATION_STARTED_AT=100000, SOURCE_KEY_MODELS={}, SOURCE_MODEL_SETS={},
                            SCOPE_MODEL_SELECTION={}, PROBE_RESULTS=[], SITE_MODEL_INVENTORY={"history.invalid":{"site":site}},
                            SITE_SECTIONS={}, ACTIVE_CATALOG={}):
            if not unbound:
                core._remember_source_models(doc)
            selection={}
            core.credential_scope_conflicts(doc, scope_selection=selection)
            # Historical peers do not create a shared entry. Check the final
            # per-key result, including the original active range fallback.
            with patch.object(core, 'SCOPE_MODEL_SELECTION', selection):
                return tuple(core.models_for({}, section, 'history.invalid', source_url=addr,
                                             source_keys=(keys[-1],)))

    def test_keeps_only_own_active_source(self):
        self.assertEqual(self.choice(), ("gpt-6.1-sol",))

    def test_disabled_and_new_stay_inert(self):
        self.assertEqual(self.choice(disabled=True), (core.DISABLED_MODEL_NAME,))
        self.assertEqual(self.choice(unbound=True), (core.DISABLED_MODEL_NAME,))

    def test_denied_not_reactivated(self):
        self.assertEqual(self.choice(denied=True), (core.DISABLED_MODEL_NAME,))
