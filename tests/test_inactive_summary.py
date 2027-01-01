import unittest

import cpa_account_injector as injector


class InactiveSummaryTests(unittest.TestCase):
    def test_reports_weight_zero_and_disabled_without_keys(self):
        document = {
            "routing": {"strategy": "weighted-round-robin"},
            "codex-api-key": [
                {"api-key": "sk-private-a", "base-url": "https://a.example/v1",
                 "weight": 0, "models": [{"name": "gpt-a"}]},
                {"api-key": "sk-private-b", "base-url": "https://b.example/v1",
                 "models": [{"name": "gpt-b"}]},
            ],
            "openai-compatibility": [
                {"name": "off", "base-url": "https://c.example/v1",
                 "disabled": True, "models": [{"name": "gpt-c"}]},
            ],
        }
        result = injector._inactive_upstreams(document)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_section"]["codex-api-key"], 1)
        self.assertEqual(result["by_section"]["openai-compatibility"], 1)
        self.assertIn("weight<=0", result["reasons"])
        self.assertIn("disabled", result["reasons"])
        self.assertNotIn("sk-private", str(result))

    def test_omitted_weight_is_active(self):
        document = {
            "routing": {"strategy": "weighted-round-robin"},
            "claude-api-key": [
                {"api-key": "sk-private", "base-url": "https://a.example",
                 "models": [{"name": "claude-a"}]},
            ],
        }
        self.assertEqual(injector._inactive_upstreams(document)["total"], 0)


if __name__ == "__main__":
    unittest.main()
