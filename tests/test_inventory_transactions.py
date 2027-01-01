import json
import multiprocessing
import tempfile
import unittest
from pathlib import Path

import site_inventory as inventory


def add_failure(path, index, ready, start):
    ready.put(True)
    if not start.wait(15):
        raise RuntimeError("test start timed out")
    inventory.record_directory_failures(path, [
        ("fixture.invalid", str(index) * 64, "codex-api-key", "2026-12-05T04:00:00+00:00", "quota")])


class InventoryTransactions(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "inventory.json"
        self.path.write_text('{"fixture.invalid":{"site":{"legacy":{"keep":true}}}}', encoding="utf-8")

    def test_first_edit_creates_nested_parent_before_lock_and_keeps_siblings(self):
        path = self.path.parent / "new" / "nested" / "inventory.json"
        with inventory.edit_inventory(str(path)) as data:
            self.assertEqual(data, {})
            data["first.invalid"] = {"site": {"legacy": True}}
        self.assertTrue(path.with_suffix(".json.lock").is_file())
        with inventory.edit_inventory(path) as data:
            data["second.invalid"] = {}
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {
            "first.invalid": {"site": {"legacy": True}}, "second.invalid": {}})

    def test_blocked_parent_does_not_replace_file(self):
        saved = self.path.read_bytes()
        with self.assertRaises(OSError):
            with inventory.edit_inventory(self.path / "inventory.json"):
                self.fail("edit should not start")
        self.assertEqual(self.path.read_bytes(), saved)

    def test_multiprocess_failures_do_not_overwrite_sibling_credentials(self):
        ctx = multiprocessing.get_context("spawn")
        ready, start = ctx.Queue(), ctx.Event()
        workers = [ctx.Process(target=add_failure, args=(self.path, i, ready, start)) for i in range(1, 5)]
        try:
            for worker in workers:
                worker.start()
            for _ in workers:
                self.assertTrue(ready.get(timeout=20))
            start.set()
            for worker in workers:
                worker.join(timeout=20)
                self.assertEqual(worker.exitcode, 0)
        finally:
            start.set()
            for worker in workers:
                if worker.is_alive():
                    worker.terminate()
                    worker.join(5)
            ready.close()
            ready.join_thread()
        meta = json.loads(self.path.read_bytes())["fixture.invalid"]["site"]
        self.assertEqual(set(meta["credential_failures"]), {str(i) * 64 for i in range(1, 5)})
        self.assertEqual(meta["legacy"], {"keep": True})

    def test_stale_browser_view_keeps_manual_decision_and_unrelated_raw_fields(self):
        old, browser = inventory.inventory_view(self.path)
        browser["fixture.invalid"]["site"]["public_listing"] = {"models": ["gpt-fixture"]}
        with inventory.edit_inventory(self.path) as fresh:
            fresh["fixture.invalid"]["site"]["credential_failures"] = {"1" * 64: {
                "section": "codex-api-key", "http_status": 403, "operator_confirmed": True,
                "reason": "permission", "fetched_at": "2026-12-04T04:00:00+00:00"}}
            fresh["fixture.invalid"]["site"]["unrecognized"] = ["preserve"]
        inventory.record_directory_failures(self.path, [("fixture.invalid", "1" * 64, "codex-api-key",
                                                         "2026-12-05T04:00:00+00:00", "quota")])
        inventory.commit_inventory_view(self.path, old, browser)
        meta = json.loads(self.path.read_bytes())["fixture.invalid"]["site"]
        failure = meta["credential_failures"]["1" * 64]
        self.assertTrue(failure["operator_confirmed"])
        self.assertEqual((failure["reason"], failure["last_observed"]["reason"]), ("permission", "quota"))
        self.assertEqual((meta["unrecognized"], meta["legacy"], meta["public_listing"]),
                         (["preserve"], {"keep": True}, {"models": ["gpt-fixture"]}))

    def test_overlapping_stale_edit_rolls_back_every_field(self):
        old, view = inventory.inventory_view(self.path)
        section = view["fixture.invalid"]["site"]
        section.update(legacy={"keep": "stale"}, extra="do not publish")
        with inventory.edit_inventory(self.path) as fresh:
            fresh["fixture.invalid"]["site"]["legacy"]["keep"] = "current"
        before = self.path.read_bytes()
        with self.assertRaises(inventory.InventoryError):
            inventory.commit_inventory_view(self.path, old, view)
        self.assertEqual(self.path.read_bytes(), before)

    def test_resume_keeps_timestamp_identity_and_newest_complete_observation(self):
        host = "fixture.invalid"
        binding = "a" * 64
        old = {"section": "codex-api-key", "source": "https://fixture.invalid/v1/models",
               "fetched_at": "2026-12-10T22:00:00+08:00", "complete": True, "models": ["old"]}
        fresh = dict(old, fetched_at="2026-12-10T15:00:00+00:00", models=["fresh"])
        web = {"source_kind": "website_session", "source": "https://fixture.invalid/pricing",
               "complete": True, "login_verified": True, "page_count": 2,
               "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12,
               "fetched_at": old["fetched_at"], "models": ["website"]}
        inventory.record_credential_directory(self.path, host, binding, old)
        with inventory.edit_inventory(self.path) as db:
            db[host]["site"]["authenticated_listing"] = web
        prior = self.path.with_name("prior.json")
        prior.write_text(json.dumps({host: {"site": {"credential_model_lists": {binding: fresh},
                         "authenticated_listing": dict(web, account_fingerprint="e" * 12,
                         fetched_at=fresh["fetched_at"], models=["other-account"])}}}), encoding="utf-8")
        self.assertEqual(inventory.resume_verified_inventory(self.path, [prior]), 1)
        inventory.record_credential_directory(self.path, host, binding, old)
        self.assertEqual(inventory.resume_verified_inventory(self.path, [prior]), 0)
        result = json.loads(self.path.read_bytes())[host]["site"]
        self.assertEqual(result["credential_model_lists"][binding], fresh)
        self.assertEqual(result["authenticated_listing"], web)
        self.assertEqual(result["legacy"], {"keep": True})
