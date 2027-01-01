import unittest

import cpa_account_injector as injector


class ErrorRuleTests(unittest.TestCase):
    def test_transient_messages_are_not_cooled(self):
        rules = {status: set(matches) for status, matches, _action in injector.COOLDOWN_RULES}
        self.assertIn("Upstream request failed", rules[502])
        self.assertIn("Service temporarily unavailable", rules[503])
        self.assertIn("Our servers are currently overloaded", rules[503])
