"""Synthetic merger acceptance checks; never reads user accounts or probes."""
import copy
import pathlib
import sys
import unittest
from contextlib import ExitStack
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cpa_account_injector as core
import config_integrity as integrity


class IndentedDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


MODELS = {"claude": ["claude-opus-9-1"], "codex": ["gpt-9.1"],
          "gemini": ["gemini-9.1-pro"], "openai": ["gpt-9.1"], "xai": ["grok-9.1"], "grok": ["grok-9.1"]}


def entry(kind, url, key="fixture-key", priority=2):
    item = {"base-url": core.normalize_base_url(url, core.TYPE_TO_SECTION[kind])}
    if kind == "openai":
        item = {"name": "fixture-" + url.rsplit("/", 1)[-1], **item,
                "api-key-entries": [{"api-key": key}]}
    else:
        item = {"api-key": key, **item}
    if priority is not None:
        item["priority"] = priority
    item["models"] = [{"name": "stale-fixture", "alias": "stale-fixture"}]
    return item


def config_lines(sections):
    data = {"port": 8317, **{section: None for section in core.TYPE_TO_SECTION.values()}}
    data.update(sections)
    return yaml.dump(data, Dumper=IndentedDumper, sort_keys=False, allow_unicode=True).splitlines()


class MergerAcceptanceTests(unittest.TestCase):
    def test_zero_weight_on_active_credential_is_rejected_even_when_positive_weight_was_declared(self):
        section = core.SECTION_CODEX
        active = entry("codex", "https://fixture.invalid/v1")
        disabled = {**active, "weight": 0}
        source = config_lines({section: [active]})
        output = config_lines({section: [disabled]})
        for declared in ({}, {"weight": 3}):
            with self.subTest(declared=declared), mock.patch.object(core, "credential_props", return_value=declared):
                problems = core.verify(source, output, core.Plan())
                self.assertTrue(any("weight=0" in problem or "weight: 期望 3 实为 0" in problem
                                    for problem in problems), problems)

    def setUp(self):
        self.stack = ExitStack()
        for name, value in (("SITE_SECTIONS", {}), ("ACTIVE_CATALOG", {}),
                            ("ACTIVE_ALIAS_SUFFIXES", {}), ("PROBE_REACHABLE_BY_HOST", {})):
            self.stack.enter_context(mock.patch.object(core, name, value))
        self.stack.enter_context(mock.patch.object(core, "build_plan_models", return_value=copy.deepcopy(MODELS)))
        self.stack.enter_context(mock.patch.object(core, "log"))
        self.stack.enter_context(mock.patch.object(core, "warn"))
        self.addCleanup(self.stack.close)

    def merge(self, original, accounts=(), overrides=None, *, allow_same_key_multi_host=False):
        source = integrity.prepare_sections(original, tuple(core.TYPE_TO_SECTION.values()))
        plan = core.build_plan(source, list(accounts), {}, overrides or {}, True,
                               allow_same_key_multi_host=allow_same_key_multi_host)
        result = core.apply_plan(source, plan, {a.api_key: a for a in accounts}, "fixture-stamp")
        return result, plan, core.verify(source, result, plan)

    def test_all_types_use_full_url_for_priority_groups(self):
        for kind, section in core.TYPE_TO_SECTION.items():
            with self.subTest(kind=kind):
                values = [entry(kind, "https://fixture.invalid/tenant-a", "key-a", 4),
                          entry(kind, "https://fixture.invalid/tenant-a", "key-b", 2),
                          entry(kind, "https://fixture.invalid/tenant-b", "key-c", 9)]
                result, plan, problems = self.merge(config_lines({section: values}))
                groups = {}
                for item in integrity.load_document(result)[section]:
                    groups.setdefault(item["base-url"], set()).add(item.get("priority", 0))
                self.assertEqual(groups[core.normalize_base_url("https://fixture.invalid/tenant-a", section)], {4})
                self.assertEqual(groups[core.normalize_base_url("https://fixture.invalid/tenant-b", section)], {9})
                self.assertEqual(problems, [])

    def test_same_key_on_other_tenant_and_host_is_imported_for_all_types_when_allowed(self):
        for kind, section in core.TYPE_TO_SECTION.items():
            with self.subTest(kind=kind):
                urls = ["https://fixture.invalid/tenant-a", "https://fixture.invalid/tenant-b",
                        "https://other-fixture.invalid/tenant-c"]
                source = config_lines({section: [entry(kind, urls[0])]})
                accounts = [core.Account(i + 1, url, "fixture-key", (kind,)) for i, url in enumerate(urls)]
                result, plan, problems = self.merge(source, accounts, allow_same_key_multi_host=True)
                items = integrity.load_document(result)[section]
                identities = {core.normalize_base_url(item["base-url"], section) for item in items}
                self.assertEqual(identities, {core.normalize_base_url(url, section) for url in urls})
                self.assertEqual(problems, [])

    def test_priority_override_updates_existing_entries_for_all_types(self):
        for kind, section in core.TYPE_TO_SECTION.items():
            with self.subTest(kind=kind):
                result, _, problems = self.merge(config_lines({section: [entry(kind, "https://fixture.invalid/team")]}),
                                                overrides={kind: 17})
                self.assertEqual(integrity.load_document(result)[section][0]["priority"], 17)
                self.assertEqual(problems, [])

    def test_omitted_priority_is_existing_group_zero_for_all_types(self):
        for kind, section in core.TYPE_TO_SECTION.items():
            with self.subTest(kind=kind):
                source = config_lines({section: [entry(kind, "https://fixture.invalid/team", priority=None)]})
                accounts = [core.Account(1, "https://fixture.invalid/team", "new-fixture-key", (kind,))]
                result, _, problems = self.merge(source, accounts)
                self.assertEqual({v.get("priority", 0) for v in integrity.load_document(result)[section]}, {0})
                self.assertEqual(problems, [])

    def test_openai_addition_isolates_disabled_provider_and_proxy(self):
        old = entry("openai", "https://fixture.invalid/team")
        old["disabled"] = True
        old["api-key-entries"][0].update({"weight": 0, "proxy-url": "http://localhost:12345"})
        source = config_lines({core.SECTION_OPENAI: [old]})
        accounts = [core.Account(1, "https://fixture.invalid/team", "new-fixture-key", ("openai",))]
        result, _, problems = self.merge(source, accounts)
        closed, active = integrity.load_document(result)[core.SECTION_OPENAI]
        self.assertTrue(closed.get("disabled"))
        self.assertEqual([m["name"] for m in closed["models"]], [core.DISABLED_MODEL_NAME])
        finalized = integrity.load_document(core.disable_placeholder_entries(result))[core.SECTION_OPENAI]
        self.assertEqual(finalized[0]["api-key-entries"], old["api-key-entries"])
        self.assertFalse(active.get("disabled", False))
        self.assertEqual([m["name"] for m in active["models"]], MODELS["openai"])
        self.assertEqual(active["api-key-entries"], [{"api-key": "new-fixture-key", "weight": 1}])
        self.assertEqual(active["priority"], old["priority"])
        self.assertEqual(problems, [])

    def test_active_entries_have_models_and_output_is_idempotent(self):
        original = config_lines({section: [entry(kind, "https://fixture.invalid/team")]
                                 for kind, section in core.TYPE_TO_SECTION.items()})
        result, _, problems = self.merge(original)
        self.assertEqual(problems, [])
        for kind, section in core.TYPE_TO_SECTION.items():
            self.assertTrue(integrity.load_document(result)[section][0]["models"])
        second, _, problems = self.merge(result)
        self.assertEqual(problems, [])
        self.assertEqual(second, result)

    def test_refresh_preserves_existing_model_metadata_not_overridden_by_sources(self):
        old = entry("claude", "https://fixture.invalid/team")
        old["models"] = [{"name": MODELS["claude"][0], "alias": "fixture-alias",
                          "display-name": "Preserved fixture model", "max-context-length": 98765}]
        source = config_lines({core.SECTION_CLAUDE: [old]})
        result, _, problems = self.merge(source)
        model = integrity.load_document(result)[core.SECTION_CLAUDE][0]["models"][0]
        self.assertEqual(model["alias"], "fixture-alias")
        self.assertEqual(model["display-name"], "Preserved fixture model")
        self.assertEqual(model["max-context-length"], 98765)

    def test_refresh_preserves_supported_cloak_options(self):
        old = entry("claude", "https://fixture.invalid/team")
        old["cloak"] = {"mode": core.CLAUDE_CLOAK_MODE, "strict-mode": True,
                        "sensitive-words": ["fixture-word"], "cache-user-id": True}
        source = config_lines({core.SECTION_CLAUDE: [old]})
        result, _, problems = self.merge(source)
        cloak = integrity.load_document(result)[core.SECTION_CLAUDE][0]["cloak"]
        self.assertEqual(cloak["strict-mode"], True)
        self.assertEqual(cloak["sensitive-words"], ["fixture-word"])
        self.assertEqual(cloak["cache-user-id"], True)

    def test_empty_model_selection_cannot_pass_for_active_credentials(self):
        original = config_lines({section: [entry(kind, "https://fixture.invalid/team")]
                                 for kind, section in core.TYPE_TO_SECTION.items()})
        with mock.patch.object(core, "build_plan_models", return_value={kind: [] for kind in MODELS}):
            try:
                result, _, problems = self.merge(original)
            except (core.InjectorError, integrity.ConfigError):
                return
        self.assertTrue(problems or all(integrity.load_document(result)[section][0].get("models")
                                       for section in core.TYPE_TO_SECTION.values()))


class ValueValidationTests(unittest.TestCase):
    def test_yaml_merge_allows_explicit_overrides_but_keeps_duplicate_detection(self):
        text = ("defaults: &defaults\n  port: 8317\n  future-setting: inherited\n"
                "service:\n  <<: *defaults\n  port: 8321\n")
        document = integrity.load_document(text)
        self.assertEqual(document["service"]["port"], 8321)
        self.assertEqual(document["service"]["future-setting"], "inherited")

        duplicate_text = ("defaults: &defaults\n  port: 8317\nservice:\n  <<: *defaults\n"
                         "  port: 8321\n  port: 8322\n")
        with self.assertRaisesRegex(integrity.ConfigError, "Duplicate YAML field"):
            integrity.load_document(duplicate_text)

    def test_duplicate_unknown_fields_are_rejected_without_printing_values(self):
        text = "port: 8317\nfuture-setting: first-fixture\nfuture-setting: second-fixture"
        with self.assertRaises(integrity.ConfigError) as got:
            integrity.load_document(text)
        self.assertNotIn("first-fixture", str(got.exception))
        self.assertNotIn("second-fixture", str(got.exception))

    def test_known_fields_reject_wrong_types_at_every_supported_level(self):
        bad = [
            ("codex", {"websockets": "true"}),
            ("claude", {"disable-cooling": "false"}),
            ("openai", {"disabled": "false"}),
            ("gemini", {"headers": {"x-fixture": 42}}),
            ("openai", {"api-key-entries": [{"api-key": "fixture", "weight": "1"}]}),
            ("claude", {"cloak": {"strict-mode": "false"}}),
            ("codex", {"models": [{"name": "gpt-fixture", "max-context-length": "1000"}]}),
        ]
        for kind, fields in bad:
            with self.subTest(kind=kind, field=next(iter(fields))):
                item = entry(kind, "https://fixture.invalid/team")
                item.update(fields)
                with self.assertRaises(integrity.ConfigError):
                    document = integrity.load_document(config_lines({core.TYPE_TO_SECTION[kind]: [item]}))
                    integrity.validate_schema(core, document)

    def test_unsupported_values_are_rejected_instead_of_silently_ignored(self):
        bad = [("claude", {"fingerprint-profile": "chrome"}),
               ("claude", {"cloak": {"mode": "invented-mode"}}),
               ("codex", {"proxy-url": "tls://localhost:12345"}),
               ("gemini", {"weight": 1000001}),
               ("claude", {"request-scoped-errors": [{"status": 403, "action": "retry"}]})]
        for kind, fields in bad:
            with self.subTest(kind=kind, field=next(iter(fields))):
                item = entry(kind, "https://fixture.invalid/team")
                item.update(fields)
                with self.assertRaises(integrity.ConfigError):
                    document = integrity.load_document(config_lines({core.TYPE_TO_SECTION[kind]: [item]}))
                    integrity.validate_schema(core, document)

    def test_go_invalid_proxy_percent_escapes_are_rejected_without_private_values(self):
        for kind in ('claude', 'codex', 'gemini'):
            for escape in ('%', '%z', '%zz'):
                for proxy in ('http://user:private-proxy' + escape + '@proxy.invalid:8080',
                              'http://proxy.invalid:8080/ignored' + escape,
                              'http://proxy.invalid:8080#ignored' + escape):
                    item = entry(kind, 'https://fixture.invalid/team')
                    item['proxy-url'] = proxy
                    with self.subTest(kind=kind, escape=escape, fragment='#' in proxy):
                        with self.assertRaises(integrity.ConfigError) as error:
                            integrity.load_document(config_lines({core.TYPE_TO_SECTION[kind]: [item]}))
                        self.assertNotIn('private-proxy', str(error.exception))
                        self.assertNotIn(proxy, str(error.exception))

    def test_go_valid_proxy_escapes_and_raw_query_keep_existing_semantics(self):
        values = ('http://user:p%25ss@proxy.invalid:8080',
                  'http://user%3Aadmin:pa:ss@proxy.invalid:8080/ignored%25#part%25',
                  'http://proxy.invalid:8080?ignored=%zz',
                  'http://user:p%25ss@proxy.invalid:8080?ignored=%', 'direct', ' NONE ')
        for kind in ('claude', 'codex', 'gemini'):
            for proxy in values:
                item = entry(kind, 'https://fixture.invalid/team')
                item['proxy-url'] = proxy
                with self.subTest(kind=kind, query='?' in proxy):
                    document = integrity.load_document(config_lines({core.TYPE_TO_SECTION[kind]: [item]}))
                    integrity.validate_schema(core, document)
                    self.assertEqual(document[core.TYPE_TO_SECTION[kind]][0]['proxy-url'], proxy)

    def test_go_invalid_proxy_authority_cannot_be_emitted(self):
        values = ('http://proxy%41.invalid:8080', 'http://user:pa|ss@proxy.invalid:8080',
                  'http://proxy|name.invalid:8080', 'http://proxy^name.invalid:8080',
                  'http://proxy name.invalid:8080', 'http://pro\txy.invalid:8080',
                  'http://proxy.invalid:8080?ignored=\tstill', 'http://[fe80::1%25eth%0a]:8080')
        for kind in ('claude', 'codex', 'gemini'):
            for proxy in values:
                item = entry(kind, 'https://fixture.invalid/team')
                item['proxy-url'] = proxy
                with self.subTest(kind=kind, index=values.index(proxy)):
                    with self.assertRaises(integrity.ConfigError) as error:
                        integrity.load_document(config_lines({core.TYPE_TO_SECTION[kind]: [item]}))
                    self.assertNotIn(proxy, str(error.exception))

    def test_go_valid_proxy_authority_is_preserved_without_normalization(self):
        values = ('http://proxy%25name.invalid:8080', 'http://proxy%C3%A9.invalid:8080',
                  'http://user:pa@ss@proxy.invalid:8080', 'http://user:p%7Css@proxy.invalid:8080',
                  'http://[fe80::1%25eth0]:8080',
                  'http://[::ffff:192.0.2.1]:8080', 'http://proxy!$&\'()*+,;=<>"_~.invalid:8080')
        for kind in ('claude', 'codex', 'gemini'):
            for proxy in values:
                item = entry(kind, 'https://fixture.invalid/team')
                item['proxy-url'] = proxy
                with self.subTest(kind=kind, index=values.index(proxy)):
                    document = integrity.load_document(config_lines({core.TYPE_TO_SECTION[kind]: [item]}))
                    self.assertEqual(document[core.TYPE_TO_SECTION[kind]][0]['proxy-url'], proxy)

    def test_global_openai_entry_and_child_proxy_values_share_semantic_validation(self):
        for proxy in ('http://user:%zz@proxy.invalid:8080', 'http://proxy%41.invalid:8080',
                      'http://user:pa|ss@proxy.invalid:8080', 'http://proxy.invalid:65536', False):
            documents = ({'proxy-url': proxy}, {'openai-compatibility': [{'proxy-url': proxy}]},
                {'openai-compatibility': [{'api-key-entries': [{'api-key': 'synthetic', 'proxy-url': proxy}]}]})
            for index, document in enumerate(documents):
                with self.subTest(location=index, proxy_type=type(proxy).__name__):
                    with self.assertRaises(integrity.ConfigError):
                        integrity.load_document(config_lines(document))

    def test_valid_proxy_values_are_preserved_at_all_route_locations(self):
        for proxy in ('http://user:p%25ss@proxy.invalid:8080', 'http://proxy.invalid:8080?raw=%zz',
                      'http://user:pa@ss@proxy.invalid:8080', 'http://[fe80::1%25eth0]:8080',
                      'direct', ' NONE ', ''):
            document = {'proxy-url': proxy, 'openai-compatibility': [{'proxy-url': proxy,
                'api-key-entries': [{'api-key': 'synthetic', 'proxy-url': proxy}]}]}
            with self.subTest(proxy=proxy):
                result = integrity.load_document(config_lines(document))
                self.assertEqual(result['proxy-url'], proxy)
                self.assertEqual(result['openai-compatibility'][0]['proxy-url'], proxy)
                self.assertEqual(result['openai-compatibility'][0]['api-key-entries'][0]['proxy-url'], proxy)
        integrity.load_document(config_lines({'payload': {'proxy-url': 'http://proxy%41.invalid'},
            'claude-api-key': [{'headers': {'proxy-url': 'http://proxy%41.invalid'}}]}))


if __name__ == "__main__":
    unittest.main()
