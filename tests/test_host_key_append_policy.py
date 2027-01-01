"""Regression checks for the shared append guard and native Gemini evidence."""
from unittest import TestCase, mock

import cpa_account_injector as core
import probe
import test_integrity as fixtures


class AppendGuardTests(TestCase):
    def setUp(self):
        for prop, value in (("SITE_SECTIONS", {}), ("ACTIVE_CATALOG", {}),
                            ("ACTIVE_ALIAS_SUFFIXES", {}), ("PROBE_REACHABLE_BY_HOST", {})):
            self.enterContext(mock.patch.object(core, prop, value))
        for prop in ("warn", "log"):
            self.enterContext(mock.patch.object(core, prop))
        self.enterContext(mock.patch.object(core, "build_plan_models", return_value=fixtures.MODELS.copy()))

    def plan(self, kind, targets, bases, allow=False, add=True):
        section = core.TYPE_TO_SECTION[kind]
        source = fixtures.config_lines({section: [fixtures.entry(kind, u) for u in bases]})
        accounts = [core.Account(i, u, "fixture-key", (kind,)) for i, u in enumerate(targets, 1)]
        return core.build_plan(source, accounts, {}, {}, False,
                               allow_same_key_multi_host=allow, do_update_existing=False, add_only=add)

    def test_existing_gemini_update_checks_rendered_native_name_only(self):
        url, section = "https://one.invalid", core.SECTION_GEMINI
        account = core.Account(1, url, "fixture-key", ("gemini",))
        source = fixtures.config_lines({section: [fixtures.entry("gemini", url)]})
        names = ["models/gemini-9.1-pro"]
        with mock.patch.object(core, "models_for", return_value=names):
            plan = core.build_plan(source, [account], {}, {}, True)
            self.assertEqual(len(plan.updates), 1)
            result = core.apply_plan(source, plan, {account.api_key: account}, "fixture-stamp")
            self.assertEqual(core.verify(source, result, plan), [])
            self.assertEqual(names, ["models/gemini-9.1-pro"])
            for invalid in ("gemini-9.2-pro", names[0], "vendor/gemini-9.1-pro"):
                with self.subTest(invalid=invalid):
                    broken = [line.replace("gemini-9.1-pro", invalid) for line in result]
                    self.assertNotEqual(result, broken)
                    self.assertTrue(any("与当前模型策略不一致" in issue
                                        for issue in core.verify(source, broken, plan)))

    def test_cross_host_is_guarded_in_each_section_and_mode(self):
        old = "https://old.invalid/private-path"
        new = "https://new.invalid/b"
        for kind in ("codex", "gemini", "claude", "openai"):
            for add in (True, False):
                with self.subTest(kind=kind, add=add):
                    same = self.plan(kind, [old, new], [old], add=add)
                    self.assertFalse(same.added)
                    reasons = " ".join(x[2] for x in same.skipped)
                    self.assertIn("old.invalid", reasons)
                    self.assertIn("new.invalid", reasons)
                    self.assertIn("--allow-same-key-multi-host", reasons)
                    self.assertNotIn("fixture-key", reasons)
                    self.assertNotIn("private-path", reasons)
                    allowed = self.plan(kind, [old, new, new], [old], allow=True, add=add)
                    self.assertEqual([a.raw_base_url for _, a in allowed.added], [new])

    def test_same_authority_distinct_tenants_remain_independent(self):
        for kind in ("codex", "gemini", "claude", "openai"):
            with self.subTest(kind=kind):
                a, b = "https://one.invalid/a", "https://one.invalid/b"
                p = self.plan(kind, [a, b], [a])
                self.assertEqual([x.raw_base_url for _, x in p.added], [b])

    def test_batch_collision_and_preexisting_sites(self):
        a, b = "https://one.invalid/a", "https://two.invalid/b"
        for k in ("codex", "gemini", "claude", "openai"):
            with self.subTest(kind=k):
                self.assertEqual([x.raw_base_url for _, x in self.plan(k, [a, b], []).added], [a])
                same = self.plan(k, [a, b], [a, b])
                self.assertFalse(same.added)
                self.assertFalse(same.duplicate_entries)
                self.assertEqual(len(same.skipped), 2)

    def test_other_section_is_not_a_conflict(self):
        source = fixtures.config_lines({core.SECTION_CODEX: [fixtures.entry("codex", "https://old.invalid")]})
        one = core.Account(1, "https://new.invalid", "fixture-key", ("codex", "claude", "gemini", "openai"))
        plan = core.build_plan(source, [one], {}, {}, False, do_update_existing=False, add_only=True)
        self.assertEqual({s for s, _ in plan.added}, {core.SECTION_CLAUDE, core.SECTION_GEMINI, core.SECTION_OPENAI})

    def test_empty_add_only_candidate_is_kept_as_placeholder_and_reserves_the_key(self):
        a, b = "https://empty.invalid", "https://full.invalid"
        original = core.model_specs_for
        def controlled(host, section, names, *args, **kwargs):
            return [] if host == "empty.invalid" else original(host, section, names, *args, **kwargs)
        with mock.patch.object(core, "model_specs_for", side_effect=controlled):
            p = self.plan("codex", [a, b], [])
            self.assertEqual([x.raw_base_url for _, x in p.added], [a])


class RawResourceTests(TestCase):
    def test_native_resource_name_is_not_rewritten_in_evidence(self):
        names = ["models/gemini-9.1-pro"]
        hit = probe.ProbeResult(host="one.invalid", origin="https://one.invalid", section=core.SECTION_GEMINI,
                                api_key="synthetic", attempted=True, http_status=200, models=names,
                                models_source="fixture://models")
        self.assertIn((core.SECTION_GEMINI, "one.invalid"), core._probe_usable_scopes([hit]))
        self.assertIn((core.SECTION_GEMINI, "https://one.invalid", "synthetic"), core._probe_usable_credentials([hit]))
        self.assertEqual(probe.reachable_by_kind([hit]), {"gemini": {"models/gemini-9.1-pro"}})
        self.assertEqual(probe.reachable_by_host([hit])["one.invalid"]["gemini"], {"models/gemini-9.1-pro"})
        self.assertEqual(hit.models, ["models/gemini-9.1-pro"])

    def test_only_recognize_a_single_gemini_resource_component(self):
        for name in ("models/gpt-9", "models/claude-9", "models/gemini-9/other", "models/models/gemini-9",
                     "vendor/gemini-9", "models/", "models/gemini-"):
            with self.subTest(name=name):
                self.assertIsNone(core.model_family(name))
                self.assertEqual(probe.classify_model(name), "openai")
