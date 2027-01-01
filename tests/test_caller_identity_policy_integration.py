"""Caller identity declarations through the actual offline main/write path."""
import unittest
from unittest.mock import patch

import test_native_four_provider_generation as four


core = four.core
common = four.common
FLAG = "preserve-client-identity"


class CallerIdentityIntegrationTests(unittest.TestCase):
    setUp = four.NativeFourProviderGenerationTests.setUp
    run_main = four.NativeFourProviderGenerationTests.run_main
    account = four.NativeFourProviderGenerationTests.account
    source = four.NativeFourProviderGenerationTests.source
    output_entries = four.NativeFourProviderGenerationTests.output_entries

    def declare(self, section, **props):
        self.sites.write_text(common.yaml.safe_dump({"sites": [{
            "host": "fixture.invalid", "sections": {
                section: {"mode": "append", "props": props}}}]}), encoding="utf-8")

    def test_main_partial_override_preserves_current_custom_headers_and_repeat_bytes(self):
        for kind, section, native, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                other = next(name for name, _ in core.SECTION_HEADERS[section]
                             if name.lower() != "user-agent")
                self.source(kind, section, **{native: True, "headers": {
                    "User-Agent": "old-client", other: "old-source-identity",
                    "X-Custom": "keep exact"}})
                self.declare(section, **{FLAG: True, "headers": {
                    "USER-agent": "operator pin", "X-New": "declared"}})
                self.assertEqual(self.run_main(sites=True), 0)
                headers = self.output_entries(section)[0]["headers"]
                self.assertEqual(headers, {other: "$" + other, "X-Custom": "keep exact",
                                          "USER-agent": "operator pin", "X-New": "declared"})
                self.assertNotIn(FLAG, self.output.read_text(encoding="utf-8"))
                first = self.output.read_bytes()
                self.config.write_bytes(first)
                self.assertEqual(self.run_main(sites=True), 0)
                self.assertEqual(self.output.read_bytes(), first)

    def test_no_update_existing_still_applies_explicit_identity_declaration(self):
        for kind, section, native, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.source(kind, section, **{native: True, "headers": {
                    "User-Agent": "old-client", "X-Custom": "keep"}})
                self.declare(section, **{FLAG: True})
                self.assertEqual(self.run_main("--no-update-existing", sites=True), 0)
                self.assertEqual(self.output_entries(section)[0]["headers"], {
                    "User-Agent": "$User-Agent", "X-Custom": "keep"})
                self.assertNotIn(FLAG, self.output.read_text(encoding="utf-8"))

    def test_declaration_only_entry_uses_generation_policy_in_self_check(self):
        kind, section, native, _ = four.ALL[0]
        self.account(kind)
        self.source(kind, section, **{native: True, "headers": {
            "User-Agent": "old-client", "X-Custom": "keep"}})
        self.accounts.write_text("https://unrelated.invalid,synthetic-other-key,codex\n", encoding="utf-8")
        self.declare(section, **{FLAG: True})
        self.assertEqual(self.run_main("--no-update-existing", sites=True), 0)
        current = next(value for value in self.output_entries(section)
                       if value["api-key"] == "synthetic-provider-key")
        self.assertEqual(current["headers"], {"User-Agent": "$User-Agent", "X-Custom": "keep"})

    def test_false_with_no_update_retains_unset_native_and_original_headers(self):
        for kind, section, native, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                headers = {"User-Agent": "old-client", "X-Custom": "keep"}
                self.source(kind, section, headers=headers)
                self.declare(section, **{FLAG: False})
                self.assertEqual(self.run_main("--no-update-existing", sites=True), 0)
                value = self.output_entries(section)[0]
                self.assertNotIn(native, value)
                self.assertEqual(value["headers"], headers)
                self.assertNotIn(FLAG, value)

    def test_native_false_rejects_before_overwriting_output(self):
        for kind, section, native, _ in four.ALL:
            with self.subTest(kind=kind):
                self.account(kind)
                self.source(kind, section, **{native: False, "headers": {"User-Agent": "old"}})
                self.declare(section, **{FLAG: True})
                original = self.config.read_bytes()
                self.output.parent.mkdir(exist_ok=True)
                self.output.write_bytes(b"synthetic-existing-output\n")
                with self.assertRaisesRegex(core.InjectorError, native):
                    self.run_main("--no-update-existing", sites=True)
                self.assertEqual(self.config.read_bytes(), original)
                self.assertEqual(self.output.read_bytes(), b"synthetic-existing-output\n")

    def test_new_source_facts_cannot_own_authentication_or_request_session_state(self):
        blocked = ["Authorization", "X-Auth-Token", "api_key", "Cookie", "Host", "Connection",
                   "Content-Length", "thread-id", "thread_id", "x-client-request-id",
                   "x-codex-turn-state", "x-codex-turn-metadata", "Session-Id", "Traceparent"]
        section = core.SECTION_CLAUDE
        fields = {name: set(values) for name, values in core.SECTION_FIELDS.items()}
        fields[section].update({"native-messages", "native-header-defaults"})
        with patch.object(core, "SECTION_FIELDS", fields), patch.object(core, "_SOURCE_CLIENT_HEADER_DEFAULTS", {}):
            core.apply_contracts({"claude_identity_defaults": {
                name: "published-source" for name in [*blocked, "X-New-Client-Identity"]}})
            current = {"native-messages": True, "headers": {
                name: "existing-value" for name in [*blocked, "X-New-Client-Identity"]}}
            result = core._generation_props(section, {FLAG: True}, current)
            for name in blocked:
                self.assertEqual(result["headers"][name], "existing-value")
            self.assertEqual(result["headers"]["X-New-Client-Identity"], "$X-New-Client-Identity")
            core.apply_contracts({})
            again = core._generation_props(section, {FLAG: True}, current)
            self.assertEqual(again["headers"]["X-New-Client-Identity"], "existing-value")


if __name__ == "__main__":
    unittest.main()
