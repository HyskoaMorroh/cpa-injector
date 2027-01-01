import unittest
from unittest.mock import patch

from cpa_account_injector import (
    Account,
    SITE_MODEL_INVENTORY,
    SECTION_CODEX,
    discover_accounts_from_web_inventory,
)


SOURCE = """codex-api-key:
  - api-key: k1
    base-url: https://fixture.invalid/v1
"""


class WebTypeRecoveryTests(unittest.TestCase):
    def test_missing_gemini_section_is_restored_from_complete_site_listing(self):
        account = Account(0, "https://fixture.invalid/v1", "k1", ("codex",))
        inventory = {
            "fixture.invalid": {
                "site": {
                    "public_listing": {
                        "source": "https://fixture.invalid/pricing",
                        "complete": True,
                        "fetched_at": "2026-12-07T12:00:00+08:00", "endpoint_rows_fetched_at": "2026-12-07T12:00:00+08:00",
                        "models": ["gemini-4-carbon", "gpt-6.2-sol"],
                        "endpoint_rows": [
                            {"name": "gemini-4-carbon", "endpoint_types": ["gemini", "openai-chat-completions"], "available": True},
                            {"name": "gpt-6.2-sol", "endpoint_types": ["openai-chat-completions"], "available": True},
                        ],
                    }
                }
            }
        }
        with patch("cpa_account_injector.SITE_MODEL_INVENTORY", inventory):
            found = discover_accounts_from_web_inventory([account], SOURCE.splitlines(True))
        self.assertEqual([(a.host, a.types, a.api_key) for a in found],
                         [("fixture.invalid", ("gemini",), "k1"), ("fixture.invalid", ("openai",), "k1")])

    def test_missing_openai_section_is_not_recovered_from_out_of_matrix_families(self):
        account = Account(0, "https://fixture.invalid/v1", "k1", ("codex",))
        inventory = {
            "fixture.invalid": {
                "site": {
                    "public_listing": {
                        "source": "https://fixture.invalid/pricing",
                        "complete": True,
                        "fetched_at": "2026-12-07T12:00:00+08:00", "endpoint_rows_fetched_at": "2026-12-07T12:00:00+08:00",
                        "models": ["deepseek-v4-pro", "qwen3-coder"],
                        "endpoint_rows": [
                            {"name": "deepseek-v4-pro", "endpoint_types": ["openai-chat-completions"], "available": True},
                            {"name": "qwen3-coder", "endpoint_types": ["openai-chat-completions"], "available": True},
                        ],
                    }
                }
            }
        }
        with patch("cpa_account_injector.SITE_MODEL_INVENTORY", inventory):
            found = discover_accounts_from_web_inventory([account], SOURCE.splitlines(True))
        self.assertEqual(found, [])

    def test_existing_section_is_not_duplicated(self):
        account = Account(0, "https://fixture.invalid/v1", "k1", ("codex",))
        inventory = {
            "fixture.invalid": {
                "site": {
                    "public_listing": {
                        "source": "https://fixture.invalid/pricing",
                        "complete": True,
                        "fetched_at": "2026-12-07T12:00:00+08:00", "endpoint_rows_fetched_at": "2026-12-07T12:00:00+08:00",
                        "models": ["gpt-6.2-sol"],
                        "endpoint_rows": [{"name": "gpt-6.2-sol", "endpoint_types": ["openai-chat-completions"], "available": True}],
                    }
                }
            }
        }
        with patch("cpa_account_injector.SITE_MODEL_INVENTORY", inventory):
            found = discover_accounts_from_web_inventory([account], SOURCE.splitlines(True))
        self.assertEqual([a.types for a in found], [("openai",)])

    def test_same_host_distinct_paths_require_scoped_evidence(self):
        from cpa_account_injector import SITE_SCOPE_BASES
        listing = {"source": "https://fixture.invalid/pricing", "complete": True,
                   "fetched_at": "2026-12-07T12:00:00+08:00", "endpoint_rows_fetched_at": "2026-12-07T12:00:00+08:00", "models": ["gemini-4-carbon"],
                   "endpoint_rows": [{"name": "gemini-4-carbon", "endpoint_types": ["gemini"]}]}
        inventory = {"fixture.invalid": {"site": {"public_listing": listing}}}
        accounts = [Account(0, "https://fixture.invalid/" + path, path, ("codex",))
                    for path in ("tenant-a", "tenant-b")]
        with patch.dict(SITE_SCOPE_BASES, clear=True), patch("cpa_account_injector.SITE_MODEL_INVENTORY", inventory):
            self.assertEqual(discover_accounts_from_web_inventory(accounts, []), [])
            listing["base-url"] = accounts[0].raw_base_url
            restored = discover_accounts_from_web_inventory(accounts, [])
            self.assertEqual([(a.api_key, a.types) for a in restored], [("tenant-a", ("gemini",))])

    def test_disabled_config_key_in_accounts_does_not_seed_recovery(self):
        listing = {"source": "https://fixture.invalid/pricing", "complete": True,
                   "fetched_at": "2026-12-07T12:00:00+08:00", "endpoint_rows_fetched_at": "2026-12-07T12:00:00+08:00", "models": ["gemini-4-carbon"],
                   "endpoint_rows": [{"name": "gemini-4-carbon", "endpoint_types": ["gemini"]}]}
        inventory = {"fixture.invalid": {"site": {"public_listing": listing}}}
        account = Account(0, "https://fixture.invalid/v1", "k1", ("codex",))
        with patch("cpa_account_injector.SITE_MODEL_INVENTORY", inventory):
            self.assertEqual(discover_accounts_from_web_inventory(
                [account], (SOURCE + "    weight: 0\n").splitlines()), [])


if __name__ == "__main__":
    unittest.main()
