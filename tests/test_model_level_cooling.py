import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core


class ModelLevelCoolingTests(unittest.TestCase):
    def test_runtime_policy_adds_codex_and_claude_model_level_cooling(self):
        lines = ["codex:", "  disable-codex-cloaking: true", ""]
        out, changes, _replaced, _notes = core.apply_runtime_policy(lines)
        text = "\n".join(out)
        self.assertIn("codex:", text)
        self.assertIn("  model-level-cooling: true", text)
        self.assertIn("claude:\n  model-level-cooling: true", text)
        self.assertTrue(any("codex.model-level-cooling = true" in c for c in changes))
        self.assertTrue(any("claude.model-level-cooling = true" in c for c in changes))

    def test_existing_true_is_preserved_without_duplicate(self):
        lines = ["codex:", "  model-level-cooling: true", "claude:", "  model-level-cooling: true", ""]
        out, _changes, _replaced, _notes = core.apply_runtime_policy(lines)
        text = "\n".join(out)
        self.assertEqual(text.count("model-level-cooling: true"), 2)


if __name__ == "__main__":
    unittest.main()
