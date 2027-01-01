"""Provider parameter acceptance: synthetic inputs, networking forbidden."""
import copy
import json
from contextlib import ExitStack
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
          "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"], "xai": ["grok-9.1"], "grok": ["grok-9.1"]}


class FixtureDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


class ProviderParameterTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        for name in ("SITE_SECTIONS", "ACTIVE_CATALOG", "PROBE_REACHABLE_BY_HOST",
                     "SECTION_FIELDS", "SECTION_FIELD_TYPES", "CONFIG_STRUCTS",
                     "MODEL_ENTRY_FIELDS_BY_SECTION", "MODEL_ENTRY_FIELD_TYPES_BY_SECTION", "SECTION_HEADERS",
                     "MODEL_ENTRY_FIELDS", "CODEX_HEADERS", "CLAUDE_HEADERS"):
            self.stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        core.SITE_SECTIONS = {}
        core.ACTIVE_CATALOG = {}
        core.PROBE_REACHABLE_BY_HOST = {}
        self.stack.enter_context(patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)))
        self.stack.enter_context(patch.object(core, "ACTIVE_ALIAS_SUFFIXES", {}))
        self.stack.enter_context(patch.object(core, "log"))
        self.stack.enter_context(patch.object(core, "warn"))
        self.stack.enter_context(patch.object(socket, "create_connection", side_effect=AssertionError("network forbidden")))
        self.stack.enter_context(patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")))
        self.stack.enter_context(patch.object(core.urllib.request, "urlopen", side_effect=AssertionError("network forbidden")))
        self.addCleanup(self.stack.close)

    def source(self, kind, **fields):
        section = core.TYPE_TO_SECTION[kind]
        item = {"base-url": core.normalize_base_url("https://fixture.invalid/team", section), "priority": 2,
                "models": [{"name": MODELS[kind][0], "alias": ""}]}
        if kind == "openai":
            item.update({"name": "fixture-site", "api-key-entries": [{"api-key": "fixture-key"}]})
        else:
            item["api-key"] = "fixture-key"
        item.update(fields)
        data = {"port": 8317, **{s: None for s in core.TYPE_TO_SECTION.values()}, section: [item]}
        return yaml.dump(data, Dumper=FixtureDumper, sort_keys=False).splitlines()

    def merge(self, source, accounts=()):
        source = integrity.prepare_sections(source, tuple(core.TYPE_TO_SECTION.values()))
        plan = core.build_plan(source, list(accounts), {}, {}, True)
        out = core.apply_plan(source, plan, {}, "fixture-stamp")
        self.assertEqual(core.verify(source, out, plan), [])
        return integrity.load_document(out), out

    def load_declaration(self, kind, props=None, key_props=None, model=None):
        section = core.TYPE_TO_SECTION[kind]
        body = {"mode": "replace", "models": [model or MODELS[kind][0]]}
        if props is not None:
            body["props"] = props
        if key_props is not None:
            body["key-props"] = key_props
        declaration = {"sites": [{"host": "fixture.invalid", "sections": {section: body}}]}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "declaration.yaml"
            path.write_text(yaml.safe_dump(declaration), encoding="utf-8")
            core.load_sites(str(path), {})

    def test_openai_existing_site_refreshes_headers_and_cooldown(self):
        data, _ = self.merge(self.source("openai", headers={"x-fixture": "keep"}))
        site = data[core.SECTION_OPENAI][0]
        self.assertEqual(site["headers"].get("user-agent"), dict(core.OPENAI_HEADERS)["user-agent"])
        self.assertEqual(site["headers"]["x-fixture"], "keep")
        self.assertTrue(site.get("request-scoped-errors"))

    def test_openai_site_properties_apply_to_new_and_existing(self):
        self.load_declaration("openai", props={"prefix": "fixture", "request-retry": 3,
                                               "support-prompt-cache-key": True})
        for existing in (False, True):
            with self.subTest(existing=existing):
                source = self.source("openai") if existing else ["port: 8317"]
                accounts = [] if existing else [core.Account(1, "https://fixture.invalid/team", "fixture-key", ("openai",))]
                data, _ = self.merge(source, accounts)
                site = data[core.SECTION_OPENAI][0]
                # 2.9.2：声明里的 prefix 被忽略，生成配置不写模型名前缀。
                self.assertNotIn("prefix", site)
                self.assertEqual(site.get("request-retry"), 3)
                self.assertTrue(site.get("support-prompt-cache-key"))

    def test_new_flat_credentials_apply_per_key_properties(self):
        for kind in ("claude", "codex", "gemini", "xai"):
            with self.subTest(kind=kind):
                self.load_declaration(kind, props={"weight": 2},
                                      key_props={"fixture-key": {"weight": 7, "proxy-url": "http://127.0.0.1:8899"}})
                account = core.Account(1, "https://fixture.invalid/team", "fixture-key", (kind,))
                data, _ = self.merge(["port: 8317"], [account])
                entry = data[core.TYPE_TO_SECTION[kind]][0]
                self.assertEqual(entry.get("weight"), 7)
                self.assertEqual(entry.get("proxy-url"), "http://127.0.0.1:8899")

    def test_openai_nested_key_properties_apply_without_changing_credentials(self):
        self.load_declaration("openai", key_props={"fixture-key": {"weight": 7, "proxy-url": "http://127.0.0.1:8899"},
                                                    "fixture-new": {"weight": 3}})
        account = core.Account(1, "https://fixture.invalid/team", "fixture-new", ("openai",))
        data, _ = self.merge(self.source("openai"), [account])
        keys = {k["api-key"]: k for k in data[core.SECTION_OPENAI][0]["api-key-entries"]}
        self.assertEqual(set(keys), {"fixture-key", "fixture-new"})
        self.assertEqual(keys["fixture-key"].get("weight"), 7)
        self.assertEqual(keys["fixture-key"].get("proxy-url"), "http://127.0.0.1:8899")
        self.assertEqual(keys["fixture-new"].get("weight"), 3)

    def test_explicit_false_model_override_clears_existing_true(self):
        section = core.SECTION_CODEX
        canonical = core.render_entry(section, "fixture-key", "https://fixture.invalid/team/v1", 2,
                                      [core.ModelSpec(MODELS["codex"][0], support_configuration_update=True)],
                                      "fixture-stamp", "fixture")
        source = [section + ":", *canonical]
        self.load_declaration("codex", model={"name": MODELS["codex"][0], "support-configuration-update": False})
        data, _ = self.merge(source)
        self.assertFalse(data[section][0]["models"][0].get("support-configuration-update", False))

    def test_dynamic_provider_and_model_fields_round_trip(self):
        section = core.SECTION_CODEX
        core.apply_contracts({"section_fields": {section: sorted(core.SECTION_FIELDS[section] | {"future-flag", "future-options"})},
                              "section_field_types": {section: {"future-flag": "bool", "future-options": "*FutureOptions"}},
                              "config_structs": {"FutureOptions": {"enabled": "bool", "labels": "[]string"},
                                                 "CodexModel": {"name": "string", "alias": "string", "future-tokens": "int"}},
                              "model_entry_fields": {"codex": ["name", "alias", "future-tokens"]}})
        self.load_declaration("codex", props={"future-flag": False, "future-options": {"enabled": True, "labels": []}},
                              model={"name": MODELS["codex"][0], "future-tokens": 900})
        account = core.Account(1, "https://fixture.invalid/team", "fixture-key", ("codex",))
        data, result = self.merge(["port: 8317"], [account])
        item = data[section][0]
        self.assertIn("future-flag", item)
        self.assertIs(item["future-flag"], False)
        self.assertEqual(item["future-options"], {"enabled": True, "labels": []})
        self.assertEqual(item["models"][0].get("future-tokens"), 900)
        again, text = self.merge(result)
        self.assertEqual(again, data)
        self.assertEqual(text, result)

    def test_unknown_or_wrongly_typed_properties_are_rejected(self):
        for props in ({"future-typo": True}, {"websockets": "false"}, {"request-retry": True}):
            with self.subTest(props=props):
                with self.assertRaises(core.InjectorError):
                    self.load_declaration("codex", props=props)

    def test_fetched_identity_headers_are_used_by_the_writer(self):
        core.apply_contracts({"codex_user_agent": "codex-tui/99.9.9 (fixture)", "codex_originator": "fixture-client"})
        result = core.render_entry(core.SECTION_CODEX, "fixture-key", "https://fixture.invalid/team/v1", 2,
                                   MODELS["codex"], "fixture-stamp", "fixture")
        entry = yaml.safe_load("\n".join(result))[0]
        self.assertEqual(entry["headers"]["user-agent"], "codex-tui/99.9.9 (fixture)")
        self.assertEqual(entry["headers"]["version"], "99.9.9")
        self.assertEqual(entry["headers"]["originator"], "fixture-client")

    def test_explicit_managed_properties_override_defaults_without_duplicates(self):
        rules = [{"status": 418, "match": ["fixture"], "action": "continue"}]
        for kind in ("claude", "codex", "gemini", "openai"):
            with self.subTest(kind=kind):
                props = {"headers": {"user-agent": "fixture-UA"}, "request-scoped-errors": rules}
                if kind == "claude":
                    props.update({"cloak": {"mode": "never", "strict-mode": False, "sensitive-words": []},
                                  "fingerprint-profile": ""})
                self.load_declaration(kind, props=props)
                account = core.Account(1, "https://fixture.invalid/team", "fixture-key", (kind,))
                first, text = self.merge(["port: 8317"], [account])
                item = first[core.TYPE_TO_SECTION[kind]][0]
                for name, value in props.items():
                    self.assertEqual(item.get(name), value)
                second, again = self.merge(text)
                self.assertEqual(first, second)
                self.assertEqual(text, again)

    def test_dynamic_metadata_is_preserved_on_existing_selected_models(self):
        section = core.SECTION_OPENAI
        core.apply_contracts({"model_entry_fields": {"openai": sorted(core.MODEL_ENTRY_FIELDS_BY_SECTION[section] | {"future-meta"})},
                              "config_structs": {"OpenAICompatibilityModel": {**{field: "string" for field in ("name", "alias")},
                                                                              "future-meta": "map[string][]string"}}})
        original = self.source("openai", models=[{"name": MODELS["openai"][0], "alias": "",
                                                   "future-meta": {"empty": [], "labels": ["fixture"]}, "image": False}])
        first, text = self.merge(original)
        model = first[section][0]["models"][0]
        self.assertEqual(model["future-meta"], {"empty": [], "labels": ["fixture"]})
        self.assertIs(model["image"], False)
        self.assertEqual(self.merge(text)[1], text)

    def test_empty_and_null_thinking_values_round_trip(self):
        for thinking in ({}, None):
            with self.subTest(thinking=thinking):
                spec = core._parse_model_entry({"name": MODELS["claude"][0], "thinking": thinking},
                                               "fixture", core.SECTION_CLAUDE, {})
                rendered = yaml.safe_load("\n".join(core.render_models([spec])))["models"][0]
                self.assertEqual(rendered["thinking"], thinking)

    def test_openai_append_handles_empty_and_flow_key_arrays(self):
        for keys in ([], [{"api-key": "fixture-key", "weight": 4}]):
            with self.subTest(keys=keys):
                source = self.source("openai", **{"api-key-entries": keys})
                if keys:
                    at = next(i for i, line in enumerate(source) if line.strip() == "api-key-entries:")
                    end = at + 1
                    while end < len(source) and len(source[end]) - len(source[end].lstrip()) > 4:
                        end += 1
                    source[at:end] = ["    api-key-entries: " + json.dumps(keys)]
                account = core.Account(1, "https://fixture.invalid/team", "fixture-new", ("openai",))
                data, _ = self.merge(source, [account])
                entries = data[core.SECTION_OPENAI][0]["api-key-entries"]
                self.assertEqual({entry["api-key"] for entry in entries}, {"fixture-new"} | {entry["api-key"] for entry in keys})
                if keys:
                    self.assertEqual(next(entry for entry in entries if entry["api-key"] == "fixture-key")["weight"], 4)

    def test_openai_refresh_keeps_comments_and_key_metadata(self):
        original = self.source("openai", **{"headers": {"x-fixture": "keep"},
                                            "api-key-entries": [{"api-key": "fixture-key", "weight": 2,
                                                                 "proxy-url": "http://127.0.0.1:8899"}]})
        original.insert(1, "# fixture root comment")
        header = next(i for i, line in enumerate(original) if line.strip() == "headers:")
        original.insert(header + 1, "      # fixture header comment")
        data, text = self.merge(original)
        self.assertTrue(all(comment in text for comment in ("# fixture root comment", "      # fixture header comment")))
        entry = data[core.SECTION_OPENAI][0]["api-key-entries"][0]
        self.assertEqual(entry, {"api-key": "fixture-key", "weight": 2, "proxy-url": "http://127.0.0.1:8899"})
        self.assertEqual(self.merge(text)[1], text)

    def test_existing_parameter_matrix_and_global_payload_are_preserved(self):
        payload = {"override": [{"models": [{"name": "*"}], "params": {"fixture.setting": False}}]}
        common = {"prefix": "fixture-prefix", "disable-cooling": False, "request-retry": 3}
        variants = {
            "claude": {"weight": 3, "proxy-url": "http://127.0.0.1:8899", "excluded-models": [],
                       "rebuild-mid-system-message": True, "native-tool-search": False,
                       "experimental-cch-signing": False},
            "codex": {"weight": 3, "proxy-url": "http://127.0.0.1:8899", "excluded-models": [],
                      "websockets": True, "alpha-search": False, "disable-codex-cloaking": False},
            "gemini": {"weight": 3, "proxy-url": "http://127.0.0.1:8899", "excluded-models": []},
            "openai": {"support-prompt-cache-key": False},
        }
        for kind, extra in variants.items():
            with self.subTest(kind=kind):
                core.SITE_SECTIONS = {}
                account = core.Account(1, "https://fixture.invalid/team", "fixture-key", (kind,))
                source = yaml.safe_dump({"port": 8317, "payload": payload}, sort_keys=False).splitlines()
                _, baseline = self.merge(source, [account])
                props = {**common, **extra}
                self.load_declaration(kind, props=props)
                data, result = self.merge(baseline)
                self.assertEqual(data["payload"], payload)
                item = data[core.TYPE_TO_SECTION[kind]][0]
                for name, value in props.items():
                    if name == "prefix":
                        # 2.9.2：声明里的 prefix 被忽略，生成配置不写模型名前缀。
                        self.assertNotIn(name, item)
                        continue
                    self.assertEqual(item.get(name), value)
                self.assertEqual(self.merge(result)[1], result)


if __name__ == "__main__":
    unittest.main()
