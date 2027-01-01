from unittest import TestCase
from unittest.mock import Mock
from browser_inventory import _visible_pricing_cards


class PricingCardProof(TestCase):
    def test_complete_and_partial(self):
        for labels, total, nxt, expected in [(["one", "two"], "2", 0, True),
                (["two", "one"], "2", 0, True), (["one"], "2", 0, False),
                (["one", "two"], "3", 0, False), (["one", "two"], "2", 1, False),
                (["one", "two"], "", 0, False), (["one", "Two"], "2", 0, False)]:
            with self.subTest(labels=labels, total=total, nxt=nxt):
                page = Mock()
                page.locator.return_value.all_inner_texts.return_value = labels
                page.locator.return_value.inner_text.return_value = "All vendors\n" + total
                page.locator.return_value.count.return_value = nxt
                self.assertEqual(_visible_pricing_cards(page, [{"name":"one"}, {"name":"two"}]), expected)

    def test_empty_not_proof(self):
        self.assertFalse(_visible_pricing_cards(Mock(), []))
