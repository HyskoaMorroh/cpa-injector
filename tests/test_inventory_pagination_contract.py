"""Model directory pages count as complete only when their full extent is proved."""
import unittest
from unittest.mock import patch

import browser_inventory
import cpa_account_injector as core
import probe


class InventoryPaginationContractTests(unittest.TestCase):
    def test_models_receipt_requires_all_ids_and_complete_envelope(self):
        row = {"id": "gpt-fixture"}
        for obj in ([row], {"result": [row]}, {"models": [row]},
                    {"data": {"models": [row], "total": 1}},
                    {"data": [row], "pageInfo": {"hasNextPage": False}}):
            with self.subTest(obj=obj):
                self.assertEqual(browser_inventory._complete_model_ids(obj), ["gpt-fixture"])
        self.assertEqual(browser_inventory._complete_model_ids({"data": []}), [])
        for obj in ({"success": False, "data": [row]}, {"data": [row, {}], "total": 2},
                    {"data": [row], "models": [row]}, {"data": [row], "error": "failed"},
                    {"data": {"models": [row], "nextCursor": "more"}},
                    {"data": {"models": [row]}, "total": 3}, [row, "bad name"]):
            with self.subTest(obj=obj):
                self.assertIsNone(browser_inventory._complete_model_ids(obj))

    def test_more_pages_cannot_be_promoted_in_browser_or_probe(self):
        for fields in ({"pageInfo": {"hasNextPage": True}}, {"has_next_page": True},
                       {"meta": {"pagination": {"hasNextPage": "false"}}},
                       {"links": {"next": "more"}}, {"success": False}, {"cursor": "later"}):
            payload = {"data": [{"id": "gpt-fixture"}], **fields}
            with self.subTest(fields=fields):
                self.assertFalse(browser_inventory._model_payload_is_complete(payload))
                self.assertIsNone(probe._complete_model_rows(payload))

    def test_header_only_directory_cannot_erase_positive_evidence(self):
        empty = [[[{'text': 'Model'}, {'text': 'Endpoint types'}]]]
        row = [{'text': 'gpt-fixture'}, {'text': 'openai'}]
        page = unittest.mock.Mock()
        page.evaluate.side_effect = [empty, [empty[0] + [row]]]
        self.assertEqual(browser_inventory._read_directory_rows(page, True)[0]['name'], 'gpt-fixture')
        page.evaluate.side_effect = None
        page.evaluate.return_value = empty
        with self.assertRaises(browser_inventory.InventoryError):
            browser_inventory._read_directory_rows(page, True)
        self.assertEqual(browser_inventory._read_directory_rows(page, False), [])
        page.evaluate.return_value = []
        self.assertIsNone(browser_inventory._read_directory_rows(page, True))

    def test_probe_rows_require_complete_metadata(self):
        row = {"id": "gpt-fixture"}
        self.assertEqual(probe._complete_model_rows({"data": [row]}), [row])
        self.assertEqual(probe._complete_model_rows({"data": [row], "meta": {"total": 1}}), [row])
        self.assertEqual(probe._complete_model_rows(
            {"data": [row], "meta": {"page": 1, "total_pages": 1}}), [row])
        incomplete = (
            {"data": [row], "has_more": True},
            {"data": [row], "meta": {"links": {"next": "/models?cursor=2"}}},
            {"data": [row], "pagination": {"page": 2, "total_pages": 2}},
            {"data": [row], "meta": {"total_count": 2}},
            {"data": [row], "pagination": {"page": 1}},
        )
        for payload in incomplete:
            with self.subTest(payload=payload):
                self.assertIsNone(probe._complete_model_rows(payload))

    def test_browser_page_does_not_promote_a_last_page_to_a_full_directory(self):
        row = {"id": "gpt-fixture"}
        self.assertTrue(browser_inventory._model_payload_is_complete({"data": [row]}))
        self.assertTrue(browser_inventory._model_payload_is_complete(
            {"data": [row], "meta": {"total": 1, "page": 1, "total_pages": 1}}))
        incomplete = (
            {"data": [row], "hasMore": True},
            {"data": [row], "meta": {"pagination": {"nextToken": "next"}}},
            {"data": [row], "pageInfo": {"page": 2, "totalPages": 2}},
            {"data": [row], "meta": {"totalCount": 2}},
            {"data": [row], "meta": {"currentPage": 1}},
        )
        for payload in incomplete:
            with self.subTest(payload=payload):
                self.assertFalse(browser_inventory._model_payload_is_complete(payload))

    def test_pricing_catalog_rejects_a_partial_page_even_when_rows_are_well_formed(self):
        row = {"model_name": "gpt-fixture", "supported_endpoint_types": ["openai"]}
        base = {"success": True, "supported_endpoint": {}, "data": [row]}
        self.assertEqual(browser_inventory._pricing_rows({**base, "total": 1}), [
            {"name": "gpt-fixture", "endpoint_types": ["openai"], "available": None}
        ])
        incomplete = (
            {**base, "total": 100},
            {**base, "pageInfo": {"currentPage": 1, "totalPages": 2}},
            {**base, "meta": {"pagination": {"hasMore": True}}},
        )
        for payload in incomplete:
            with self.subTest(payload=payload):
                self.assertIsNone(browser_inventory._pricing_rows(payload))

    def test_representative_order_prefers_eligible_accounts_and_recovered_403(self):
        class InventoryStub:
            def credential_model_binding(self, base, key, section=None):
                return key + (":" + section if section else ":legacy")

            def checked_on(self, record):
                return bool(record.get("fetched_at"))

        inventory = InventoryStub()
        host = "representative.fixture.invalid"
        section = core.SECTION_CODEX
        base = "https://" + host + "/v1"
        names = ("normal", "unconfirmed", "failed", "recovered", "suppressed")
        failures = {
            "unconfirmed:codex-api-key": {"section": section, "http_status": 403,
                                                "operator_confirmed": False, "fetched_at": "2026-12-26T10:00:00+00:00"},
            "failed:codex-api-key": {"section": section, "http_status": 403,
                                           "operator_confirmed": True, "fetched_at": "2026-12-26T10:00:00+00:00"},
            "recovered:codex-api-key": {"section": section, "http_status": 403,
                                              "operator_confirmed": True, "fetched_at": "2026-12-25T10:00:00+00:00"},
        }
        histories = {
            "recovered:codex-api-key": {"section": section, "complete": True,
                                              "fetched_at": "2026-12-26T10:00:00+00:00"},
        }
        with patch.object(core, "SITE_MODEL_INVENTORY", {host: {"site": {
                "credential_failures": failures, "credential_model_lists": histories}}}):
            items = [(name, {"host": host, "section": section, "origin": base, "api_key": name,
                            "suppressed": name == "suppressed"}) for name in names]
            ordered = sorted(items, key=lambda item: core._probe_candidate_sort_key(item, inventory))
        self.assertEqual([name for name, _ in ordered], ["normal", "unconfirmed", "recovered", "failed", "suppressed"])
