import unittest

import yaml

import cpa_account_injector as injector


class PlaceholderWeightRestorationTest(unittest.TestCase):
    def test_reactivation_policy_keeps_placeholder_disabled(self):
        for section in (injector.SECTION_CLAUDE, injector.SECTION_CODEX, injector.SECTION_GEMINI):
            for weight in (0, 1):
                for scope in ("all", "host", "credential"):
                    with self.subTest(section=section, weight=weight, scope=scope):
                        base_url = "https://example.test/v1"
                        lines = [
                            f"{section}:", '  - api-key: "fixture"',
                            f'    base-url: "{base_url}"', '    models:',
                            f'      - name: "{injector.DISABLED_MODEL_NAME}"',
                            f'    weight: {weight}', '    excluded-models: ["retired*"]',
                        ]
                        options = {
                            "all": {"preserve_all": True},
                            "host": {"preserve_hosts": {"example.test"}},
                            "credential": {"preserve_scopes": {
                                (section, injector.normalize_base_url(base_url, section), "fixture")
                            }},
                        }[scope]
                        result = injector.disable_placeholder_entries(lines, **options)
                        entry = yaml.safe_load("\n".join(result))[section][0]
                        self.assertEqual(entry["weight"], 0)
                        self.assertEqual(entry["excluded-models"], ["retired*", "*"])
                        self.assertEqual(injector.disable_placeholder_entries(result, **options), result)
                        self.assertEqual(lines[-2], f"    weight: {weight}")

    def test_routable_entry_is_unchanged(self):
        lines = [
            f"{injector.SECTION_CODEX}:", '  - api-key: "fixture"',
            '    base-url: "https://example.test"', '    models:',
            '      - name: "fixture-model"', '    weight: 1',
        ]
        self.assertEqual(injector.disable_placeholder_entries(lines, preserve_all=True), lines)
