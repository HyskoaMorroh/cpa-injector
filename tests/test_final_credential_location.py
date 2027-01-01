import unittest
import cpa_account_injector as core
from site_inventory import credential_model_binding


class Locations(unittest.TestCase):
    def test_split_and_ambiguity(self):
        sec = "openai-compatibility"
        url = "https://fixture.invalid"
        binding = credential_model_binding(url, "sample", sec)
        item = dict(binding=binding, entry_index=0, key_index=1)
        scopes = [dict(section=sec, keys=[item])]
        group = {"base-url": url, "api-key-entries": [{"api-key": "sample"}]}
        doc = {sec: [{"base-url": "https://other.invalid", "api-key": "sample"}, group]}
        core._locate_pruned_credentials(doc, scopes)
        self.assertEqual((item["final_entry_index"], item["final_key_index"]), (1, 0))
        self.assertEqual((item["entry_index"], item["key_index"]), (0, 1))
        doc[sec].append(group)
        core._locate_pruned_credentials(doc, scopes)
        self.assertEqual(item["final_location"], "ambiguous")
        self.assertIsNone(item["final_key_index"])
        core._locate_pruned_credentials({}, scopes)
        self.assertEqual(item["final_location"], "unresolved")
