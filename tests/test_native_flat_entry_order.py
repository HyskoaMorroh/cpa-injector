"""Valid flat-provider YAML order is adapted without changing data or notes."""
from collections import Counter
import unittest

import test_native_generation_defaults as common


core = common.core
yaml = common.yaml


class NativeFlatEntryOrderTests(unittest.TestCase):
    def normalize(self, text, section):
        source = text.splitlines()
        before = list(source)
        result = core._normalize_flat_entry_order(source)
        self.assertEqual(source, before)
        self.assertEqual(yaml.safe_load("\n".join(result)), yaml.safe_load(text))
        notes = lambda rows: Counter(rows[row][column:] for row, column in core._yaml_comment_starts(rows).items())
        self.assertEqual(notes(result), notes(source))
        self.assertEqual(core._normalize_flat_entry_order(result), result)
        entries = core.parse_entries(result, section)
        self.assertEqual([entry.api_key for entry in entries],
                         [item["api-key"] for item in yaml.safe_load(text)[section]])
        return result

    def test_all_flat_types_accept_api_key_in_any_field_position(self):
        fields = ["api-key: synthetic-order-key # keep key note",
                  "base-url: https://fixture.invalid/team", "priority: 3",
                  "headers: {x-fixture: 'text # data'}"]
        for section in core.FLAT_KEY_SECTIONS:
            for position in range(len(fields)):
                with self.subTest(section=section, position=position):
                    ordered = fields[1:]
                    ordered.insert(position, fields[0])
                    text = section + ":\n  # before item\n  - " + ordered[0] + "\n"
                    text += "".join("    " + line + "\n" for line in ordered[1:])
                    self.assertEqual(len(core.parse_entries(self.normalize(text, section), section)), 1)

    def test_quoted_field_names_and_alternate_sequence_indent(self):
        self.normalize("gemini-api-key:\n    - 'base-url': https://fixture.invalid/team\n"
                       "      \"headers\":\n        x-fixture: value # keep header note\n"
                       "      'api-key': synthetic-indent-key # keep key note\n", core.SECTION_GEMINI)

    def test_multiline_scalar_keys_are_canonicalized_without_losing_string_data(self):
        variants = ("|- # keep literal note\n      synthetic-key\n      # literal string data",
                    ">- # keep folded note\n      synthetic-key\n      continuation",
                    "'synthetic-key\n      continuation'")
        for raw in variants:
            for first in (False, True):
                with self.subTest(raw=raw, first=first):
                    key = "api-key: " + raw
                    fields = [key, "base-url: https://fixture.invalid/team"] if first else ["base-url: https://fixture.invalid/team", key]
                    text = "codex-api-key:\n  - " + fields[0] + "\n    " + fields[1] + "\n"
                    self.normalize(text, core.SECTION_CODEX)

    def test_api_key_alias_to_earlier_scalar_anchor_is_resolved_in_both_positions(self):
        for first in (False, True):
            with self.subTest(first=first):
                fields = ["api-key: *credential # keep alias note", "base-url: https://fixture.invalid/team"]
                if not first:
                    fields.reverse()
                self.normalize("synthetic-anchor: &credential synthetic-alias-key\nclaude-api-key:\n  - "
                               + fields[0] + "\n    " + fields[1] + "\n", core.SECTION_CLAUDE)

    def test_scalar_key_anchor_can_be_referenced_by_a_later_field(self):
        for first in (False, True):
            with self.subTest(first=first):
                fields = ["api-key: &credential synthetic-anchor-key # keep anchor note",
                          "base-url: https://fixture.invalid/team"]
                if not first:
                    fields.reverse()
                self.normalize("gemini-api-key:\n  - " + fields[0] + "\n    " + fields[1]
                               + "\n    prefix: *credential # keep reference note\n", core.SECTION_GEMINI)

    def test_notes_and_item_boundaries_survive_with_hash_and_apostrophe_data(self):
        text = "claude-api-key:\n  # first item lead\n  - base-url: https://fixture.invalid/first # first URL\n"
        text += "    headers:\n      x-fixture: 'client''s # data' # header note\n"
        text += "    # before key\n    api-key: synthetic-first # first credential\n"
        text += "  # second item lead\n  - priority: 3 # second priority\n"
        text += "    base-url: https://fixture.invalid/second\n    api-key: synthetic-second # second credential\n"
        text += "# next section lead\nport: 8317 # final note\n"
        self.normalize(text, core.SECTION_CLAUDE)

    def test_flow_mapping_without_anchors_retains_values_and_inline_note(self):
        self.normalize("gemini-api-key:\n  - {base-url: 'https://fixture.invalid/team', headers: {x-fixture: 'data # text'}, "
                       "api-key: synthetic-flow-key} # flow note\n", core.SECTION_GEMINI)

    def test_unsupported_anchor_shapes_fail_before_mutating_working_copy(self):
        variants = (
            "gemini-api-key:\n  - &provider\n    base-url: https://fixture.invalid/team\n    api-key: synthetic-key\n",
            "gemini-api-key:\n  - &provider {base-url: 'https://fixture.invalid/team', api-key: synthetic-key}\n",
            "synthetic-field: &field api-key\ngemini-api-key:\n  - base-url: https://fixture.invalid/team\n    *field: synthetic-key\n",
        )
        for text in variants:
            with self.subTest(text=text):
                source = text.splitlines()
                with self.assertRaises(core.InjectorError):
                    core._normalize_flat_entry_order(source)
                self.assertEqual(source, text.splitlines())


if __name__ == "__main__":
    unittest.main()
