import json
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess

import browser_inventory as browser


class CurrentWindowResult(unittest.TestCase):
    def read(self, payload, *, explicit=True):
        proc = CompletedProcess([], 0, stdout=json.dumps(payload))
        with patch.object(browser.subprocess, "run", return_value=proc):
            return browser._current_chrome_models("https://fixture.invalid/pricing", "fixture.invalid",
                                                  incognito_only=True, visible_only=explicit)

    def test_window_errors_are_distinct_but_optional_preflight_can_continue(self):
        for stage, message in (("window", "没有匹配"), ("ambiguous", "多个"), ("paginated", "多页"),
                               ("unreadable", "未能读取")):
            with self.subTest(stage=stage):
                with self.assertRaisesRegex(browser.InventoryError, message):
                    self.read({"ok": False, "stage": stage})
                self.assertEqual(self.read({"ok": False, "stage": stage}, explicit=False), [])

    def test_recognized_empty_table_is_a_successful_read(self):
        payload = {"ok": True, "stage": "visible", "models": [], "complete": True, "page_count": 1,
                   "catalog_url": "https://fixture.invalid/pricing",
                   "directory_tables": [[[{"text": "Model Name"}, {"text": "Supported endpoint types"}]]]}
        self.assertEqual(self.read(payload), [])

    def test_empty_table_without_completion_evidence_is_rejected(self):
        payload = {"ok": True, "stage": "visible", "models": [],
                   "directory_tables": [[[{"text": "Model Name"}, {"text": "Supported endpoint types"}]]]}
        for completion in ({}, {"complete": False, "page_count": 1}):
            with self.subTest(completion=completion):
                with self.assertRaisesRegex(browser.InventoryError, "未证明模型表和分页均已读完"):
                    self.read({**payload, **completion})
