#!/usr/bin/env python3
"""Probe results must not re-add retired GPT-4/OSS models to codex pools."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

import cpa_account_injector as core


class ProbeNoiseFilterTests(unittest.TestCase):
    def setUp(self):
        self.old = core.PROBE_REACHABLE_BY_HOST
        core.PROBE_REACHABLE_BY_HOST = {}
        self.old_catalog = core.ACTIVE_CATALOG
        core.ACTIVE_CATALOG = {}

    def tearDown(self):
        core.PROBE_REACHABLE_BY_HOST = self.old
        core.ACTIVE_CATALOG = self.old_catalog

    def test_legacy_and_oss_are_not_appended_by_probe(self):
        host = "runanytime.hxi.me"
        core.PROBE_REACHABLE_BY_HOST = {host: {"codex": {
            "gpt-6.1-sol", "gpt-6-astra", "gpt-4", "gpt-4-32k", "gpt-4o",
            "gpt-oss-120b", "gpt-oss-20b", "gpt-5-5-chat", "gpt-5-6-chat", "gpt-6-new",
        }}}
        plan_models = {"codex": ["gpt-6.1-sol", "gpt-6-astra"]}
        actual = core.models_for(plan_models, core.SECTION_CODEX, host)
        self.assertIn("gpt-6.1-sol", actual)
        for bad in ("gpt-4", "gpt-4-32k", "gpt-4o", "gpt-oss-120b", "gpt-oss-20b", "gpt-5-5-chat", "gpt-5-6-chat"):
            self.assertNotIn(bad, actual)
        # A detected model in the latest tier is kept; it is not auto-added
        # from an unrelated catalog entry.
        self.assertIn("gpt-6-new", actual)

    def test_probe_tiers_are_per_family(self):
        mixed = {
            "gpt-6-astra", "gpt-6.1-sol", "gpt-5.6-sol",
            "claude-opus-5", "claude-opus-4-8", "claude-opus-4",
            "gemini-3.1-pro", "gemini-3-pro", "gemini-2.5-pro",
            "kimi-k3.1-pro", "kimi-k2.8", "grok-4.7", "deepseek-v4.2",
        }
        self.assertEqual(core.select_two_probe_tiers(mixed, "codex"),
                         ["gpt-6-astra", "gpt-6.1-sol", "gpt-5.6-sol"])
        self.assertEqual(core.select_two_probe_tiers(mixed, "claude"),
                         ["claude-opus-5", "claude-opus-4-8"])
        openai = core.select_two_probe_tiers(mixed, "openai")
        self.assertIn("gpt-6.1-sol", openai)
        self.assertIn("claude-opus-5", openai)
        self.assertIn("gemini-3.1-pro", openai)
        for excluded in ("kimi-k3.1-pro", "kimi-k2.8", "grok-4.7", "deepseek-v4.2"):
            self.assertNotIn(excluded, openai)

    def test_latest_tier_is_kept_when_probe_lacks_it_rule4(self):
        # 规则④：探活清单里没有 gpt-6.1 也照目录保留最新段；次新段取实测可达的 gpt-6。
        # gpt-5.6-sol 低于本站保留的最低版本段（动态下限），gpt-4/OSS 属探活噪声，都不追加。
        host = "runanytime.hxi.me"
        core.PROBE_REACHABLE_BY_HOST = {host: {"codex": {
            "gpt-6-astra", "gpt-5.6-sol", "gpt-4", "openai/gpt-oss-120b",
        }}}
        plan_models = {"codex": ["gpt-6.1-sol", "gpt-6-astra"]}
        actual = core.models_for(plan_models, core.SECTION_CODEX, host)
        self.assertEqual(set(actual), {"gpt-6.1-sol", "gpt-6-astra"})

    def test_site_extras_follow_dynamic_floor_and_skip_unversioned(self):
        # 站方自造型号（同代、带版本号）照旧追加；无版本号、带供应商前缀的 OSS、
        # 低于本站最低保留段的旧代一律不追加。不靠写死型号名。
        host = "newapi.example"
        core.PROBE_REACHABLE_BY_HOST = {host: {"codex": {
            "gpt-6.1-sol", "gpt-6-astra", "gpt-6-astra-cc-format", "gpt-6.2-sol",
            "gpt-oss:120b", "openai/gpt-oss-20b", "gpt-5.5", "gpt-pro-latest",
        }}}
        plan_models = {"codex": ["gpt-6.1-sol", "gpt-6-astra"]}
        actual = set(core.models_for(plan_models, core.SECTION_CODEX, host))
        self.assertIn("gpt-6.2-sol", actual)
        self.assertNotIn("gpt-6-astra-cc-format", actual)
        # gpt-5.5 is the generic GPT product line's own numeric version; the
        # pure product-series policy no longer deletes it via a cross-series
        # astra/sol floor.  Unversioned names still have no two-generation
        # product-series capability and must not be added from probe-only names.
        self.assertIn("gpt-5.5", actual)
        for bad in ("gpt-oss:120b", "openai/gpt-oss-20b", "gpt-pro-latest"):
            self.assertNotIn(bad, actual)

    def test_strict_probe_mode_is_explicit_opt_in_only(self):
        # 严格探活（丢掉测不通的最新段）与规则④冲突，只在显式传参时生效。
        host = "runanytime.hxi.me"
        core.PROBE_REACHABLE_BY_HOST = {host: {"codex": {"gpt-6-astra", "gpt-5.6-sol"}}}
        plan_models = {"codex": ["gpt-6.1-sol", "gpt-6-astra"]}
        strict = core.models_for(plan_models, core.SECTION_CODEX, host, strict_probe=True)
        self.assertEqual(set(strict), {"gpt-6-astra", "gpt-5.6-sol"})
        self.assertIn("gpt-6.1-sol", core.models_for(plan_models, core.SECTION_CODEX, host))

    def test_non_codex_sections_are_not_filtered(self):
        self.assertFalse(core.is_probe_noise("claude", "gpt-4"))
        self.assertTrue(core.is_probe_noise("codex", "gpt-4.1"))
        self.assertTrue(core.is_probe_noise("codex", "gpt-oss-20b"))


if __name__ == "__main__":
    unittest.main()
