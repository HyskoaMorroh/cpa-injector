import json
import hashlib
from datetime import date
import os
import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import ttk
from types import SimpleNamespace
from unittest.mock import Mock, patch

import browser_inventory
import checkin_bridge
import cpa_gui
import site_inventory


class AgentRouterPanelTests(unittest.TestCase):
    def test_existing_daily_reward_must_match_site_day_identity_and_credit(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "logs").mkdir()
            log = folder / "logs" / "run-20261204-010328.jsonl"
            inventory = folder / "inventory.json"
            listing = {"login_verified":True, "source_kind":"website_session",
                       "source":"https://agentrouter.org/pricing",
                       "account_fingerprint":hashlib.sha256(b"test-user").hexdigest()[:12],
                       "site_user_fingerprint":hashlib.sha256(b"member").hexdigest()[:12]}
            inventory.write_text(json.dumps({"agentrouter.org":{"site":{"authenticated_listing":listing}}}))
            start = {"event":"run_start","site":"agentrouter"}
            signal = {"event":"crosscheck","account":"test-user","strongToast":True,
                      "verdict":"rewarded","ts":"2026-12-04T01:04:03"}
            end = {"event":"account_result","account":"test-user","ok":True,"verified":True,"siteUser":"member",
                   "toast":"签到成功，新增额度已到账","url":"https://agentrouter.org/console","ts":"2026-12-04T01:04:04"}
            def check(*rows):
                log.write_text("\n".join(json.dumps(r) for r in rows))
                return checkin_bridge.agentrouter_reward_time(folder, inventory, date(2026,12,4))
            self.assertEqual(check(start,signal,end),"01:04:04")
            for rows in ((start,end),(dict(start,site="other"),signal,end),(start,dict(signal,strongToast=False),end),
                         (start,signal,dict(end,account="other-user")),(start,signal,dict(end,siteUser="other-member")),
                         (start,dict(signal,verdict="none"),end),(start,signal,dict(end,ts="2026-12-03T23:12:00")),
                         (start,signal,dict(end,verified=False)),(start,signal,dict(end,url="https://other.invalid/"))):
                with self.subTest(rows=rows):
                    self.assertIsNone(check(*rows))

    def test_browser_only_button_reports_existing_reward_and_starts_catalog_once(self):
        host="agentrouter.org"
        tab=SimpleNamespace(
            inventory_busy=False, offline_var=Mock(get=lambda:False),preview_var=Mock(get=lambda:False),
            reference_directory=Mock(get=lambda:"fixture"),inventory_host=Mock(),inventory_account=Mock(),
            _show_login_method=Mock(),_collect_models=Mock(),write_log=Mock(),inventory_dir=Path("."),
            _refresh_inventory_hosts=lambda: [host])
        recipe={"host":host,"base_url":"https://agentrouter.org"}
        for stamp in ("01:04:04", None):
            tab._collect_models.reset_mock()
            with patch.dict(os.environ, CPA_AGENTROUTER_USERNAME="", CPA_AGENTROUTER_PASSWORD=""), \
                    patch.object(checkin_bridge,"reference_site_for_id",return_value=recipe), \
                    patch.object(checkin_bridge,"agentrouter_reward_time",return_value=stamp):
                cpa_gui.GenerateTab._agentrouter_daily(tab)
            tab._collect_models.assert_called_once_with(False)
            self.assertIn(stamp or "未找到",tab.write_log.call_args.args[0])

    def test_selected_site_checkin_shows_receipt_and_keeps_website_inventory_separate(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        root.withdraw()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name)
        host = "agentrouter.org"
        (path / "browser_sites.json").write_text(json.dumps({host: {"page": f"https://{host}/pricing"}}))
        tab = cpa_gui.GenerateTab.__new__(cpa_gui.GenerateTab)
        ttk.Frame.__init__(tab, root)
        tab.browser_hosts_var = tk.StringVar(root)
        tab.browser_login_var = tk.BooleanVar(root, value=True)
        tab.offline_var = tk.BooleanVar(root)
        tab.preview_var = tk.BooleanVar(root)
        with patch.object(cpa_gui.core, "program_dir", return_value=str(path)):
            tab._inventory_controls(tab)
        tab.app = SimpleNamespace(sites_glob={})
        tab.write_log = Mock()
        tab._show_inventory_models = Mock()
        button = ttk.Button(tab, command=tab._agentrouter_daily)
        tab.reference_directory.set(str(Path(cpa_gui.__file__).parent / "checkin-recipes"))

        def capture(hostname, *, checkin_login, page_url, login_url, evidence, deny_hosts):
            self.assertTrue(callable(checkin_login))
            self.assertEqual(hostname, host)
            self.assertEqual(page_url, "https://agentrouter.org/pricing")
            evidence.update(account_verified=True, checked_in=True, complete=True, page_count=1, catalog_url=page_url)
            return ["gpt-fixture"]

        with patch.dict(os.environ, CPA_AGENTROUTER_USERNAME="fixture-user", CPA_AGENTROUTER_PASSWORD="fixture-secret"), \
                patch.object(browser_inventory, "capture_site", side_effect=capture) as collect:
            tab.offline_var.set(True)
            button.invoke()
            collect.assert_not_called()
            tab.offline_var.set(False)
            button.invoke()
            timeout = time.monotonic() + 5
            while tab.inventory_busy and time.monotonic() < timeout:
                root.update()
                time.sleep(0.02)
        self.assertFalse(tab.inventory_busy)
        collect.assert_called_once()
        log = tab.write_log.call_args.args[0]
        self.assertIn("站点已确认当日签到", log)
        self.assertNotIn("fixture-user", log)
        self.assertNotIn("fixture-secret", log)
        tab._show_inventory_models.assert_called_once_with(host, ["gpt-fixture"])
        data = json.loads((path / "site_model_inventory.json").read_bytes())[host]["site"]
        binding = site_inventory.credential_model_binding("https://agentrouter.org", "web-account:fixture-user")
        self.assertEqual(set(data), {"browser_model_lists"})
        self.assertEqual(data["browser_model_lists"][binding]["models"], ["gpt-fixture"])
