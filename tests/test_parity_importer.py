"""Offline parity regressions using only synthetic configuration and accounts."""
from fixture_generation import generate_fixture
import copy
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import asdict
import io
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import config_integrity as integrity


MODELS = {"claude": ["claude-opus-9-1"], "codex": ["gpt-9.1"],
          "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"]}
FAMILIES = ("claude", "codex", "gemini", "openai-compatibility")


class ImporterParityTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name in ("SITE_SECTIONS", "ACTIVE_CATALOG", "ACTIVE_ALIAS_SUFFIXES",
                     "MODEL_ENTRY_FIELDS_BY_SECTION", "MODEL_ENTRY_FIELD_TYPES_BY_SECTION"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        core.SITE_SECTIONS = {}
        core.ACTIVE_CATALOG = {}
        core.ACTIVE_ALIAS_SUFFIXES = {}
        self.stack.enter_context(patch.object(core, "DERIVE_FIELDS", False))
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)))
        self.stack.enter_context(patch.object(core, "fetch_catalog", return_value={}))
        self.stack.enter_context(patch.object(core, "log"))
        self.stack.enter_context(patch.object(core, "warn"))
        self.stack.enter_context(patch.object(socket, "create_connection", side_effect=AssertionError("network forbidden")))
        self.stack.enter_context(patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")))
        self.stack.enter_context(patch.object(core.urllib.request, "urlopen", side_effect=AssertionError("network forbidden")))

    def test_derivations_preserve_explicit_metadata_and_only_fill_missing_context(self):
        section = core.SECTION_OPENAI
        core.MODEL_ENTRY_FIELDS_BY_SECTION[section] |= {"future-enabled", "future-labels"}
        core.MODEL_ENTRY_FIELD_TYPES_BY_SECTION[section] = {
            "future-enabled": "bool", "future-labels": "map[string][]string"}
        index = {"gpt-fixture": {"id": "gpt-fixture", "context_length": 128000}}
        for thinking in ({}, None):
            for context in (None, 64000):
                with self.subTest(thinking=thinking, context=context):
                    raw = {"name": "gpt-fixture", "ref": "gpt-fixture", "alias": "fixture-alias",
                           "display-name": "Fixture Model", "thinking": thinking,
                           "force-mapping": False, "is-compat": False, "image": False,
                           "input-modalities": [], "output-modalities": [],
                           "use-max-completion-tokens": False, "future-enabled": False,
                           "future-labels": {"empty": [], "labels": ["fixture"]}}
                    if context is not None:
                        raw["max-context-length"] = context
                    with patch.object(core, "DERIVE_FIELDS", False):
                        original = core._parse_model_entry(raw, "fixture", section, index)
                    with patch.object(core, "DERIVE_FIELDS", True):
                        derived = core._parse_model_entry(raw, "fixture", section, index)
                    expected = asdict(original)
                    if context is None:
                        expected.update(max_context_length=128000, derived_ctx_from="gpt-fixture")
                    self.assertEqual(asdict(derived), expected)
                    rendered = yaml.safe_load("\n".join(core.render_models([derived])))["models"][0]
                    self.assertEqual(rendered["thinking"], thinking)
                    self.assertIs(rendered["future-enabled"], False)
                    self.assertEqual(rendered["future-labels"], raw["future-labels"])
                    self.assertEqual(rendered["max-context-length"], context or 128000)

    def test_derivations_preserve_prior_trace_and_auto_compat_when_nothing_is_missing(self):
        original = core.ModelSpec("gpt-fixture", max_context_length=64000, is_compat=True,
                                  ref="gpt-fixture", derived_ctx_from="gpt-fixture", auto_is_compat=True,
                                  specified_fields=frozenset({"thinking"}), specified_values={"thinking": {}},
                                  extras={"future-enabled": False})
        with patch.object(core, "DERIVE_FIELDS", True):
            derived = core._apply_derivations(original, core.SECTION_CLAUDE, {}, "fixture")
        self.assertEqual(asdict(derived), asdict(original))

    def test_derivations_still_fill_claude_compat_without_losing_declarations(self):
        with patch.object(core, "DERIVE_FIELDS", True):
            derived = core._parse_model_entry({"name": "gpt-fixture", "thinking": {}},
                                              "fixture", core.SECTION_CLAUDE, {})
        self.assertIs(derived.is_compat, True)
        self.assertTrue(derived.auto_is_compat)
        self.assertEqual(derived.specified_values["thinking"], {})

    def build_output(self, data):
        source = integrity.prepare_sections(yaml.safe_dump(data, sort_keys=False).splitlines(),
                                            tuple(core.TYPE_TO_SECTION.values()))
        account = core.Account(1, "https://fixture.invalid/team", "synthetic-parity-key", ("codex",))
        plan = core.build_plan(source, [account], {}, {}, True)
        return source, core.apply_plan(source, plan, {}, "fixture-stamp"), plan

    def test_common_output_verification_rejects_v8_provider_shadowing(self):
        for family in FAMILIES:
            for value in ([], {}, None, False, 0):
                with self.subTest(family=family, value=value):
                    source, output, plan = self.build_output({"port": 8317, "config-version": 8,
                                                             "api-keys": {family: value}})
                    errors = core.verify(source, output, plan)
                    self.assertTrue(errors, "v8 provider layout must not pass legacy output verification")
                    self.assertTrue(any("v8" in error.lower() for error in errors))
                    self.assertNotIn("synthetic-parity-key", "\n".join(errors))

    def test_common_output_verification_rejects_v8_runtime_provider_settings(self):
        for root in ("oauth", "upstream"):
            for family in ("claude", "codex"):
                with self.subTest(root=root, family=family):
                    settings = {family: {"header-defaults": {"user-agent": "synthetic-sensitive-value"}}}
                    if root == "oauth":
                        settings = {"providers": settings}
                    source, output, plan = self.build_output({"port": 8317, root: settings})
                    errors = core.verify(source, output, plan)
                    self.assertTrue(errors, "unsupported provider layout must fail shared output verification")
                    self.assertNotIn("synthetic-sensitive-value", "\n".join(errors))
        source, output, plan = self.build_output({"providers": {"codex": {"optimize-multi-agent-v2": False}}})
        self.assertTrue(core.verify(source, output, plan))

    def test_legacy_client_key_arrays_and_unrelated_oauth_remain_supported(self):
        for client_keys in ([], ["synthetic-client-access-key"]):
            with self.subTest(client_keys=client_keys):
                data = {"port": 8317, "api-keys": client_keys,
                        "oauth": {"auth-dir": "fixture-auth", "providers": {"antigravity": {}}},
                        "providers": {"codex": {"unrelated-setting": False}, "gemini": {}},
                        "upstream": {"xai": {"inject-x-search": False}}}
                source, output, plan = self.build_output(data)
                self.assertEqual(core.verify(source, output, plan), [])
                doc = integrity.load_document(output)
                self.assertEqual(doc["api-keys"], client_keys)
                self.assertEqual(doc["oauth"], data["oauth"])
                self.assertEqual(doc["providers"], data["providers"])
                self.assertEqual(doc["upstream"], data["upstream"])
                self.assertEqual(len(doc[core.SECTION_CODEX]), 1)

    def test_main_rejects_v8_before_probe_or_output_and_does_not_expose_values(self):
        cases = [
            {"config-version": 8, "api-keys": {"codex": []}},
            {"providers": {"codex": {"optimize-multi-agent-v2": False}}},
            {"oauth": {"providers": {"claude": None}}},
            {"upstream": {"codex": {"header-defaults": {"user-agent": "synthetic-sensitive-value"}}}},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            config, accounts, output = base / "source.yaml", base / "accounts.txt", base / "out.yaml"
            accounts.write_text("https://fixture.invalid/team,synthetic-parity-key,codex\n", encoding="utf-8")
            for case in cases:
                for in_place in (False, True):
                    with self.subTest(layout=tuple(case), in_place=in_place):
                        config.write_text(yaml.safe_dump({"port": 8317, **case}), encoding="utf-8")
                        output.write_text("existing-output-sentinel\n", encoding="utf-8")
                        before, output_before = config.read_bytes(), output.read_bytes()
                        args = ["--config", str(config), "--accounts", str(accounts),
                                "--offline", "--no-sites", "--no-contracts", "--no-vendor-sources"]
                        args.extend(["--in-place"] if in_place else ["--out", str(output)])
                        with patch.object(core, "_run_probes", side_effect=AssertionError("probe must not run")) as probes, \
                                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                            with self.assertRaises(core.InjectorError) as error:
                                generate_fixture(core, args)
                        probes.assert_not_called()
                        self.assertIn("v8", str(error.exception).lower())
                        self.assertNotIn("synthetic-sensitive-value", str(error.exception))
                        self.assertNotIn("fixture-sensitive-field", str(error.exception))
                        self.assertEqual(config.read_bytes(), before)
                        self.assertEqual(output.read_bytes(), output_before)
                        self.assertFalse(list(base.glob("source.yaml.bak-*")))


if __name__ == "__main__":
    unittest.main()
