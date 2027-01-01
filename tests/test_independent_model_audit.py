import unittest
from tools import independent_model_audit as audit


class IndependentRuleMutations(unittest.TestCase):
    def check(self, kind, published, basis=None, catalog=None, **kw):
        options = dict(required=set(), typed=set(), text_evidence=set())
        options.update(kw)
        return audit.check_selection(kind, published, basis, catalog=audit.catalog_facts(catalog or {}), **options)

    def test_wrong_family(self):
        self.assertEqual(self.check("gemini", ["gemini-8-pro", "glm-5"]), [("family", "glm-5")])

    def test_protocol_variant_requires_claude(self):
        self.assertEqual(self.check("codex", ["gpt-8-astra-cc-format"]), [("family", "gpt-8-astra-cc-format")])

    def test_missing_distinct_product_line(self):
        basis = {"gpt-9-sol", "gpt-8-sol", "gpt-6-astra"}
        self.assertEqual(self.check("codex", basis - {"gpt-6-astra"}, basis), [("missing_scoped_tier", "gpt-6-astra")])
        self.assertEqual(audit.identity("gpt-5.4-unknown-sol")[1], ("codex", "generic"))

    def test_extra_third_and_required_exception(self):
        rows = ["gemini-9-pro", "gemini-8-pro", "gemini-7-pro"]
        self.assertEqual(self.check("gemini", rows), [("outside_two_tiers", rows[-1])])
        self.assertEqual(self.check("gemini", rows, required={rows[-1]}), [])

    def test_fourth_rejected_even_when_required(self):
        rows = ["gpt-9-sol", "gpt-8-sol", "gpt-7-sol", "gpt-6-sol"]
        self.assertEqual(self.check("codex", [rows[-1]], catalog={"codex-pro": rows}, required={rows[-1]}),
                         [("catalog_floor", rows[-1])])

    def test_vision_needs_text_and_chat(self):
        name = "gemini-9-pro-vl"
        evidence = {"id": name, "supportedOutputModalities": ["TEXT"], "supportedGenerationMethods": ["generateContent"]}
        self.assertEqual(self.check("gemini", [name], catalog={"gemini": [evidence]}), [])
        self.assertEqual(self.check("gemini", [name]), [("text_or_vision", name)])
        evidence["supportedGenerationMethods"] = ["embedContent"]
        self.assertEqual(self.check("gemini", [name], catalog={"gemini": [evidence]}), [("text_or_vision", name)])

    def test_dedicated_non_text(self):
        self.assertEqual(self.check("gemini", ["gemini-9-embedding"]), [("text_or_vision", "gemini-9-embedding")])

    def test_extra_outside_key_receipt(self):
        self.assertEqual(self.check("codex", ["gpt-9-sol", "gpt-8-sol"], ["gpt-9-sol"]),
                         [("outside_evidence", "gpt-8-sol")])

    def test_sibling_scope_diverges_only_without_verified_group_separation(self):
        group = ("fixture.invalid", "codex-api-key", "origin", None)
        a, b = ("fingerprint-a", ["gpt-8-sol"]), ("fingerprint-b", ["gpt-9-sol"])
        self.assertEqual(len(audit.inconsistent_groups({group: [a, b]})), 1)
        self.assertEqual(audit.inconsistent_groups({group[:-1] + ("A",): [a], group[:-1] + ("B",): [b]}), [])
        self.assertEqual(len(audit.inconsistent_groups({group: [a], group[:-1] + ("B",): [b]})), 1)

    def test_snapshot_dates_are_not_model_versions(self):
        self.assertIsNone(audit.identity("deepseek-ai/DeepSeek-R1-0528-Qwen3-8B")[2])
        self.assertEqual(audit.identity("deepseek-ai/DeepSeek-V3.2")[2], (3, 2))
