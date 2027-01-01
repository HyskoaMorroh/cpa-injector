import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

import cpa_account_injector as core
import model_audit
import site_inventory


class CredentialModelAuditTests(unittest.TestCase):
    base = "https://audit.example.invalid/a/v1"
    other_base = "https://audit.example.invalid/b/v1"
    section = core.SECTION_CODEX
    model = "gpt-9-sol"

    def flat_config(self):
        return [f"{self.section}:", "  # Keep this site note",
                "  - api-key: sample-a", f"    base-url: {self.base}", "    models:",
                f"      - name: {self.model}", "  - api-key: sample-b",
                f"    base-url: {self.other_base}", "    models:", f"      - name: {self.model}"]

    def test_exact_address_prune_and_disable_last_model(self):
        lines = self.flat_config()
        doc = yaml.safe_load("\n".join(lines))
        cache = {}
        with patch.object(model_audit, "_fetch", side_effect=[[], [self.model]]) as fetch:
            out, candidate, changed = core.prune_live_mismatches(doc, lines, "unused.yaml", cache=cache)
            summary = core.validate_live_models(candidate, "unused.yaml", cache=cache)
        first, second = candidate[self.section]
        self.assertEqual(first["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual((first["weight"], first["excluded-models"]), (0, ["*"]))
        self.assertEqual(second, doc[self.section][1])
        self.assertIn(lines[1], out)
        self.assertEqual(len(changed["changed"]), 1)
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(summary["mismatches"], 0)

    def test_same_address_conflict_keeps_majority_and_reports_key(self):
        lines = self.flat_config()
        lines[7] = f"    base-url: {self.base}"
        doc = yaml.safe_load("\n".join(lines))
        with patch.object(model_audit, "_fetch", side_effect=[[self.model], []]) as fetch:
            _out, candidate, _changed = core.prune_live_mismatches(doc, lines, "unused.yaml")
        self.assertEqual(fetch.call_count, 2)
        # One key is narrower: report it, but do not shrink the sibling that
        # actually serves the model.
        self.assertEqual(candidate[self.section][0]["models"], [{"name": self.model}])
        self.assertEqual(candidate[self.section][1]["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(doc[self.section][1]["models"], [{"name": self.model}])

    def test_separate_permission_groups_are_not_pruned_together(self):
        lines = self.flat_config()
        lines[7] = f"    base-url: {self.base}"
        doc = yaml.safe_load("\n".join(lines))
        records = {site_inventory.credential_model_binding(self.base, key, self.section):
                   {"permission_group_verified": True, "permission_group": group,
                    "complete": True, "fetched_at": "2026-12-07", "models": [self.model]}
                   for key, group in (("sample-a", "left"), ("sample-b", "right"))}
        inventory = {"audit.example.invalid": {"site": {"credential_model_lists": records}}}
        with patch.object(core, "SITE_MODEL_INVENTORY", inventory), patch.object(
                model_audit, "_fetch", side_effect=[[], [self.model]]):
            _, candidate, _ = core.prune_live_mismatches(doc, lines, "unused.yaml")
        self.assertEqual(candidate[self.section][0]["weight"], 0)
        self.assertEqual(candidate[self.section][1], doc[self.section][1])

    def test_permanent_and_custom_probe_deny_are_enforced(self):
        entries = [{"api-key": "sample", "base-url": base, "models": [{"name": self.model}]}
                   for base in ("https://motomoto.lol/v1", "https://custom.example.invalid/v1")]
        with patch.object(model_audit, "_fetch") as fetch:
            report = model_audit.audit_document({self.section: entries}, 1, True,
                                                deny_extra={"custom.example.invalid"})
        fetch.assert_not_called()
        self.assertEqual([row["error"] for row in report["rows"]], ["probe_denied"] * 2)

    def test_unreadable_receipt_is_not_zero(self):
        lines = self.flat_config()
        doc = yaml.safe_load("\n".join(lines))
        with patch.object(model_audit, "_fetch", side_effect=[model_audit.DirectoryUnavailable("HTTP 403"),
                                                            [self.model]]):
            out, candidate, audit = core.prune_live_mismatches(doc, lines, "unused.yaml")
        self.assertEqual((out, candidate, audit["changed"]), (lines, doc, []))

    def test_fresh_website_allowance_is_bound_to_credential(self):
        doc = yaml.safe_load("\n".join(self.flat_config()))
        with patch.object(model_audit, "_fetch", return_value=[]):
            report = model_audit.audit_document(doc, 1, accepted_website={
                (self.section, self.base, "sample-a"): {self.model},
            })
        self.assertEqual([row["status"] for row in report["rows"]], ["ok", "mismatch"])

    def test_openai_shared_empty_models_disable_block_and_flow_keys(self):
        section = core.SECTION_OPENAI
        lines = [f"{section}:", "  - name: example", f"    base-url: {self.base}", "    api-key-entries:",
                 "      - {api-key: sample-a, weight: 2}  # flow key", "      - api-key: sample-b",
                 "        weight: 1", "    models:", f"      - name: {self.model}"]
        doc = yaml.safe_load("\n".join(lines))
        with patch.object(model_audit, "_fetch", return_value=[]):
            out, candidate, _ = core.prune_live_mismatches(doc, lines, "unused.yaml")
        provider = candidate[section][0]
        self.assertEqual(provider["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual([key["weight"] for key in provider["api-key-entries"]], [0, 0])
        self.assertTrue(all("excluded-models" not in key for key in provider["api-key-entries"]))
        self.assertTrue(any("# flow key" in line for line in out))

    def test_prune_uses_exact_wire_names_and_preserves_supported_variant(self):
        names = ["model-4-6", "model-4.6"]
        entry = {"api-key": "a", "base-url": self.base, "models": [{"name": n} for n in names]}
        document = {self.section: [entry]}
        lines = yaml.safe_dump(document, sort_keys=False).splitlines()
        with patch.object(model_audit, "_fetch", return_value=[names[1]]):
            _, final, audit = core.prune_live_mismatches(document, lines, "unused.yaml")
        self.assertEqual(final[self.section][0]["models"], [{"name": names[1]}])
        self.assertEqual(audit["changed"][0]["removed"], [names[0]])
        self.assertEqual(audit["observed_mismatches"][0]["keys"][0]["missing"], [names[0]])

    def test_provider_split_uses_each_key_and_keeps_unchecked_key_and_settings(self):
        section = core.SECTION_OPENAI
        names = ["gpt-a", "claude-b", "grok-c"]
        keys = [{"api-key": k, "weight": index + 1, "proxy-url": "http://proxy.invalid"}
                for index, k in enumerate(["full", "one", "other", "unchecked"])]
        entry = {"name": "relay", "priority": 8, "base-url": self.base, "headers": {"X-Scope": "test"},
                 "api-key-entries": keys, "models": [{"name": n, "alias": n + "-public"} for n in names]}
        document = {section: [entry]}
        lines = yaml.safe_dump(document, sort_keys=False).splitlines()
        cache = {}
        def directory(url, key, *args, **kwargs):
            if key == "unchecked":
                raise model_audit.DirectoryUnavailable("HTTP 429")
            return names if key == "full" else names[:1]
        with tempfile.TemporaryDirectory() as folder, patch.object(model_audit, "_fetch", side_effect=directory) as fetch:
            config = str(Path(folder) / "out.yaml")
            out, final, audit = core.prune_live_mismatches(document, lines, config, cache=cache)
            self.assertEqual(yaml.safe_load(chr(10).join(out)), final)
            self.assertEqual(len(final[section]), 2)
            projected = {}
            for provider in final[section]:
                for field in ("base-url", "name", "priority", "headers"):
                    self.assertEqual(provider[field], entry[field])
                for key in provider["api-key-entries"]:
                    projected[key["api-key"]] = (key, provider["models"])
            self.assertEqual(len(projected), len(keys))
            for key in keys:
                expected = entry["models"] if key["api-key"] in ("full", "unchecked") else entry["models"][:1]
                self.assertEqual(projected[key["api-key"]], (key, expected))
            self.assertEqual(core.validate_live_models(final, config, cache=cache),
                             {"checked": 3, "ok": 3, "mismatches": 0, "unchecked": 1})
            unchanged, _, again = core.prune_live_mismatches(final, out, config, cache=cache)
            self.assertEqual((unchanged, again["changed"], fetch.call_count), (out, [], 4))
            for _ in range(2):
                core._write_model_mismatch_report(config, audit["observed_mismatches"])
            saved = json.loads((Path(folder) / "model-mismatches.json").read_text(encoding="utf-8"))
            self.assertEqual(len(saved), 1)
            self.assertEqual([k["missing"] for k in saved[0]["keys"]], [names[1:], names[1:]])

    def test_inline_providers_with_empty_and_mixed_directories_keep_neighbors(self):
        section = core.SECTION_OPENAI
        models = [{"name": "model-a"}, {"name": "model-b", "alias": "b"}]
        shared = {"name": "shared", "base-url": self.base,
                  "api-key-entries": [{"api-key": "all", "weight": 7}, {"api-key": "empty"}], "models": models}
        neighbor = {"name": "other", "base-url": self.other_base,
                    "api-key-entries": [{"api-key": "none", "weight": 3}], "models": models}
        lines = [section + ": " + json.dumps([shared, neighbor]) + " # keep note", "unrelated: true"]
        document = yaml.safe_load(chr(10).join(lines))
        with patch.object(model_audit, "_fetch", side_effect=lambda url, key, *a, **kw:
                          ["model-a", "model-b"] if key == "all" else []):
            out, result, audit = core.prune_live_mismatches(document, lines, "unused.yaml")
        self.assertEqual(len(audit["changed"]), 2)
        self.assertEqual(result[section][0]["api-key-entries"], [{"api-key": "all", "weight": 7}])
        self.assertEqual(result[section][0]["models"], models)
        for row, key, base in zip(result[section][1:], ["empty", "none"], [self.base, self.other_base]):
            self.assertEqual(row["api-key-entries"], [{"api-key": key, "weight": 0}])
            self.assertEqual(row["base-url"], base)
            self.assertEqual(row["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertTrue(result["unrelated"])
        self.assertEqual(chr(10).join(out).count("# keep note"), 1)
