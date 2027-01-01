"""Catalog sync: Fast tiers are never guessed and one run keeps one true pre-change backup."""
import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sync_ccswitch_catalog", ROOT / "tools" / "sync_ccswitch_catalog.py")
sync = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)

FAST = {"service_tiers": [{"id": "priority", "name": "Fast"}], "additional_speed_tiers": ["fast"],
        "default_service_tier": "priority"}


def catalog(*models):
    return {"models": [dict(m) for m in models]}


def model(slug, **extra):
    return dict({"slug": slug, "display_name": slug, "priority": 1, "context_window": 1000}, **extra)


def by_slug(result):
    return {m["slug"]: m for m in result["models"]}


class MergeCatalogTierTests(unittest.TestCase):
    def test_model_without_a_known_base_does_not_inherit_the_template_models_fast_tier(self):
        base = catalog(model("gpt-x", **FAST))
        merged, added = sync.merge_catalog(base, [], [{"model": "claude-x"}, {"model": "custom-y"}], {})
        got = by_slug(merged)
        self.assertEqual(set(added), {"claude-x", "custom-y"})
        for slug in ("claude-x", "custom-y"):
            self.assertFalse(got[slug].get("service_tiers"), slug)
            self.assertFalse(got[slug].get("additional_speed_tiers"), slug)
            self.assertFalse(got[slug].get("default_service_tier"), slug)
            # the template is still used for the structural fields Codex needs
            self.assertEqual(got[slug]["context_window"], 1000)

    def test_alias_of_a_known_base_takes_that_bases_tiers(self):
        base = catalog(model("gpt-plain"), model("gpt-x", **FAST))
        merged, _ = sync.merge_catalog(base, [("gpt-x", "gpt-x-agt", "agt"), ("gpt-plain", "gpt-plain-agt", "agt")], [], {})
        got = by_slug(merged)
        self.assertEqual(got["gpt-x-agt"]["service_tiers"], FAST["service_tiers"])
        self.assertFalse(got["gpt-plain-agt"].get("service_tiers"))

    def test_existing_models_keep_their_own_tiers(self):
        custom = [{"id": "flex", "name": "Flex"}]
        base = catalog(model("gpt-x", **FAST), model("gpt-x-agt", service_tiers=custom, additional_speed_tiers=["flex"]),
                       model("orphan-alias", service_tiers=custom))
        merged, _ = sync.merge_catalog(base, [("gpt-x", "gpt-x-agt", "agt"), ("missing-base", "orphan-alias", "x")], [], {})
        got = by_slug(merged)
        self.assertEqual(got["gpt-x-agt"]["service_tiers"], custom)
        self.assertEqual(got["gpt-x-agt"]["additional_speed_tiers"], ["flex"])
        self.assertEqual(got["orphan-alias"]["service_tiers"], custom)

    def test_existing_model_without_tiers_and_without_a_known_base_stays_without(self):
        base = catalog(model("gpt-x", **FAST), model("claude-x"), model("orphan-alias"))
        merged, _ = sync.merge_catalog(base, [("missing-base", "orphan-alias", "x")], [{"model": "claude-x"}], {})
        self.assertFalse(by_slug(merged)["claude-x"].get("service_tiers"))
        self.assertFalse(by_slug(merged)["orphan-alias"].get("service_tiers"))

    def test_officially_known_base_still_receives_fast_through_the_map(self):
        base = catalog(model("template"))
        fast_map = {"gpt-x": dict(FAST)}
        merged, _ = sync.merge_catalog(base, [("gpt-x", "gpt-x-agt", "agt")], [{"model": "gpt-x"}], fast_map)
        got = by_slug(merged)
        self.assertEqual(got["gpt-x"]["service_tiers"], FAST["service_tiers"])
        self.assertEqual(got["gpt-x-agt"]["service_tiers"], FAST["service_tiers"])


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.db = self.base / "cc-switch.db"
        con = sqlite3.connect(self.db)
        con.execute("create table providers (id text primary key, app_type text, name text, is_current integer, settings_config text)")
        for pid in ("a", "b", "c"):
            con.execute("insert into providers values (?,?,?,?,?)",
                        (pid, "codex", pid, int(pid == "a"), json.dumps({"marker": "original-" + pid})))
        con.commit()
        con.close()
        self.backups = self.base / "backups"

    def stored(self, path):
        con = sqlite3.connect(path)
        try:
            return {row[0]: json.loads(row[1]) for row in con.execute("select id, settings_config from providers")}
        finally:
            con.close()

    def test_several_writes_in_one_run_leave_one_backup_of_the_untouched_database(self):
        backup = sync.backup_database(self.db, self.backups)
        for pid in ("a", "b", "c"):
            sync.write_provider(self.db, pid, {"marker": "changed-" + pid})
        self.assertEqual([p.name for p in self.backups.iterdir()], [backup.name])
        self.assertEqual(self.stored(backup), {pid: {"marker": "original-" + pid} for pid in "abc"})
        self.assertEqual(self.stored(self.db), {pid: {"marker": "changed-" + pid} for pid in "abc"})

    def test_backups_taken_in_the_same_second_never_overwrite_each_other(self):
        with mock.patch.object(sync.time, "strftime", return_value="20260101-000000"):
            first = sync.backup_database(self.db, self.backups)
            sync.write_provider(self.db, "a", {"marker": "changed-a"})
            second = sync.backup_database(self.db, self.backups)
        self.assertNotEqual(first, second)
        self.assertEqual(self.stored(first)["a"], {"marker": "original-a"})
        self.assertEqual(self.stored(second)["a"], {"marker": "changed-a"})


class AtomicCatalogWriteTests(unittest.TestCase):
    def test_failed_write_keeps_the_previous_catalog_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.json"
            path.write_text('{"models": [{"slug": "old"}]}\n', encoding="utf-8")
            with mock.patch.object(sync.os, "replace", side_effect=OSError("disk")):
                with self.assertRaises(OSError):
                    sync.write_catalog(path, {"models": [{"slug": "new"}]})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"models": [{"slug": "old"}]})
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["catalog.json"])
            sync.write_catalog(path, {"models": [{"slug": "new"}]})
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            self.assertEqual(json.loads(raw.decode("utf-8")), {"models": [{"slug": "new"}]})


class WholeRunTests(unittest.TestCase):
    """main() against a synthetic database, catalog and config in a temp folder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.config = base / "config.yaml"
        self.config.write_text(json.dumps({"codex-api-key": [{"models": [{"name": "gpt-x", "alias": "gpt-x-agt"}]}]}),
                               encoding="utf-8")  # JSON is valid YAML
        self.catalog = base / "catalog.json"
        self.catalog.write_text(json.dumps(catalog(model("gpt-x", **FAST))), encoding="utf-8")
        self.db = base / "cc-switch.db"
        con = sqlite3.connect(self.db)
        con.execute("create table providers (id text primary key, app_type text, name text, is_current integer, "
                    "sort_index integer, settings_config text)")
        rows = {"a": [{"model": "gpt-x"}, {"model": "claude-x"}], "b": [{"model": "other-y"}]}
        for index, (pid, models) in enumerate(rows.items()):
            con.execute("insert into providers values (?,?,?,?,?,?)", (pid, "codex", pid, int(pid == "a"), index,
                        json.dumps({"modelCatalog": {"models": models}})))
        con.commit()
        con.close()
        self.backups = base / "backups"
        self.original_db = self.db.read_bytes()
        self.original_catalog = self.catalog.read_bytes()
        patches = [mock.patch.object(sync, "FAST_CACHE", base / "fast-cache.json"),
                   mock.patch.object(sync, "load_official_models", return_value=[]),
                   mock.patch.object(sync, "cc_switch_running", return_value=False),
                   mock.patch.object(sys, "argv", ["sync", "--config", str(self.config), "--catalog", str(self.catalog),
                                                    "--ccswitch-db", str(self.db), "--backup-dir", str(self.backups),
                                                    "--sync-db", "--all-providers", "--offline"])]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_run_writes_both_stores_and_keeps_one_database_backup(self):
        self.assertEqual(sync.main(), 0)
        written = by_slug(json.loads(self.catalog.read_text(encoding="utf-8")))
        self.assertEqual(written["gpt-x-agt"]["service_tiers"], FAST["service_tiers"])
        self.assertFalse(written["claude-x"].get("service_tiers"))
        names = sorted(p.name for p in self.backups.iterdir())
        self.assertEqual(len([n for n in names if n.startswith("cc-switch.db")]), 1)
        self.assertEqual(len([n for n in names if n.startswith("catalog.json")]), 1)
        database_backup = next(p for p in self.backups.iterdir() if p.name.startswith("cc-switch.db"))
        self.assertEqual(database_backup.read_bytes(), self.original_db)
        self.assertNotEqual(self.db.read_bytes(), self.original_db)

    def test_failed_catalog_write_restores_the_database(self):
        with mock.patch.object(sync, "write_catalog", side_effect=OSError("disk")):
            with self.assertRaises(OSError):
                sync.main()
        self.assertEqual(self.db.read_bytes(), self.original_db)
        self.assertEqual(self.catalog.read_bytes(), self.original_catalog)

    def test_repair_runs_only_after_a_successful_sync_and_uses_the_catalog_codex_home(self):
        sync.sys.argv.append("--repair-config")
        with mock.patch.object(sync.subprocess, "run") as run_repair:
            run_repair.return_value.returncode = 0
            self.assertEqual(sync.main(), 0)
        run_repair.assert_called_once_with(
            [sync.sys.executable, str(ROOT / "tools" / "codex_config_repair.py"),
             "--codex-home", str(self.catalog.parent), "--db", str(self.db)],
            check=False,
        )

    def test_repair_failure_reports_models_already_synced_as_partial(self):
        sync.sys.argv.append("--repair-config")
        with mock.patch.object(sync.subprocess, "run") as run_repair:
            run_repair.return_value.returncode = 2
            self.assertEqual(sync.main(), 5)
        self.assertNotEqual(self.db.read_bytes(), self.original_db)


if __name__ == "__main__":
    unittest.main()
