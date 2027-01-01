import unittest

import priority_policy as policy


class PriorityPolicyTest(unittest.TestCase):
    def test_sequence_and_inverse_direction(self):
        rows = policy.canonical(4)
        self.assertEqual([r[1] for r in rows], [2, 8, 14, 20])
        self.assertEqual([r[2] for r in rows], [20, 14, 8, 2])

    def test_minimum_even_and_step(self):
        for rank in range(20):
            value = policy.sub2api_priority(rank)
            self.assertTrue(policy.validate(value))
            self.assertEqual(value % 2, 0)
            if rank:
                self.assertEqual(value - policy.sub2api_priority(rank - 1), 6)

    def test_invalid_values(self):
        for value in (0, 1, 3, 4, 5, 7, 9, 10):
            self.assertFalse(policy.validate(value))
        with self.assertRaises(ValueError):
            policy.rank_from_sub2api(9)

    def test_rank_conversion(self):
        self.assertEqual(policy.rank_from_sub2api(2), 0)
        self.assertEqual(policy.rank_from_sub2api(14), 2)


if __name__ == "__main__":
    unittest.main()


class InjectorPriorityNormalizationTest(unittest.TestCase):
    def test_normalizes_cross_host_scalar_priority_anchors_without_duplicate_fields(self):
        import yaml
        import cpa_account_injector as core

        lines = """codex-api-key:
  - api-key: first
    base-url: https://first.example.invalid/v1
    priority: &shared 7 # first host
    models:
      - name: gpt-first
  - api-key: second
    base-url: https://second.example.invalid/v1
    priority: *shared # second host
    models:
      - name: gpt-second
""".splitlines()
        normalized, report = core.normalize_priorities_in_lines(lines)
        document = yaml.safe_load("\n".join(normalized))
        entries = document[core.SECTION_CODEX]

        self.assertEqual([entry["priority"] for entry in entries], [8, 2])
        normalized_text = "\n".join(normalized)
        self.assertIn("priority: &shared 8 # first host", normalized_text)
        self.assertIn("priority: 2 # second host", normalized_text)
        self.assertFalse(any(line.lstrip().startswith("priority:") and "*shared" in line
                             for line in normalized))
        self.assertEqual([row["new"] for row in report if row["section"] == core.SECTION_CODEX], [8, 2])

    def test_normalizes_each_type_independently(self):
        import cpa_account_injector as core
        lines = """claude-api-key:
  - api-key: a
    base-url: https://a.example.invalid
    priority: 99
    models:
      - name: claude-a
  - api-key: b
    base-url: https://b.example.invalid
    priority: 10
    models:
      - name: claude-b
codex-api-key:
  - api-key: c
    base-url: https://c.example.invalid/v1
    priority: 7
    models:
      - name: gpt-c
gemini-api-key:
  - api-key: d
    base-url: https://d.example.invalid
    priority: 3
    models:
      - name: gemini-d
openai-compatibility:
  - name: e
    base-url: https://e.example.invalid/v1
    priority: 5
    api-key-entries:
      - api-key: e
    models:
      - name: gpt-e
""".splitlines()
        new, report = core.normalize_priorities_in_lines(lines)
        import yaml
        doc = yaml.safe_load("\n".join(new))
        for section in ("claude-api-key", "codex-api-key", "gemini-api-key", "openai-compatibility"):
            values = [entry.get("priority") for entry in doc.get(section) or []]
            self.assertTrue(values)
            self.assertEqual(values[0] % 2, 0)
            self.assertEqual(values[0], 2 if len(values) == 1 else values[0])
            for value in values:
                self.assertGreaterEqual(value, 2)
                self.assertEqual(value % 2, 0)
        self.assertGreaterEqual(len(report), 4)
