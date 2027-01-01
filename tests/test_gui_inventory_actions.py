"""Exercise the inventory controls with Tk, synthetic names, and no external browser."""
import gc
import json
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
import cpa_gui as gui
import probe


def descendants(widget):
    for child in widget.winfo_children():
        yield child
        yield from descendants(child)


class InventoryActions(unittest.TestCase):
    def setUp(self):
        # Release the previous fixture's unreachable Tk objects on the Tk thread.
        gc.collect()
        try:
            self.root = tk.Tk()
        except tk.TclError as error:
            self.skipTest(str(error))
        self.addCleanup(self.root.destroy)
        self.root.withdraw()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "browser_sites.json").write_text(json.dumps({
            "one.invalid": {"page": "https://one.invalid/models"},
            "two.invalid": {"page": "https://two.invalid/models"},
        }), encoding="utf8")
        self.default_reference = self.folder / "checkin-reference"
        self.default_reference.mkdir()
        (self.default_reference / "sites.json").write_text("{}")
        installation = patch.object(checkin_bridge, "project_directory", return_value=self.folder)
        installation.start()
        self.addCleanup(installation.stop)
        environment = patch.dict(os.environ, {"CPA_CHECKIN_ROOT": str(self.default_reference)})
        environment.start()
        self.addCleanup(environment.stop)
        detection = patch("sub2api_detection.detect_sub2api", return_value=False)
        detection.start()
        self.addCleanup(detection.stop)
        # Mount the actual controls on a real Tk frame without loading the user's project.
        self.tab = gui.GenerateTab.__new__(gui.GenerateTab)
        ttk.Frame.__init__(self.tab, self.root)
        self.tab.browser_hosts_var = tk.StringVar(self.root)
        self.tab.browser_login_var = tk.BooleanVar(self.root, value=True)
        with patch.object(gui.core, "program_dir", return_value=str(self.folder)):
            self.tab._inventory_controls(self.tab)
        self.tab.app = SimpleNamespace(nb=Mock(), site_tab=SimpleNamespace(
            combo=ttk.Combobox(self.root), host_var=tk.StringVar(self.root), refresh_sections=Mock()))

    def wait_result(self):
        deadline = time.monotonic() + 4
        while self.tab.inventory_busy and time.monotonic() < deadline:
            self.root.update()
            time.sleep(.015)
        self.assertFalse(self.tab.inventory_busy)

    def test_manual_api_read_respects_unsaved_deny(self):
        self.tab.inventory_host.set("one.invalid")
        self.tab.app.sites_glob = {"probe-deny": ["one.invalid"]}
        with patch.object(gui.subprocess, "run", side_effect=AssertionError("directory subprocess")):
            self.tab._probe_selected_catalog()
        self.assertIn("禁探", self.tab.inventory_status.get())
        self.assertFalse(self.tab.inventory_busy)

    def test_current_page_filter_busy_copy_and_open_existing_editor(self):
        tab = self.tab
        tab.browser_hosts_var.set("two.invalid")
        tab._refresh_inventory_hosts()
        with patch.object(checkin_bridge, "run_site", side_effect=AssertionError("unexpected authentication")), \
                patch.object(browser_inventory, "collect_logged_in_site", return_value=["model-a","model-b"]) as capture:
            tab.inventory_read.invoke()
            tab.inventory_login.invoke()
            self.wait_result()
            capture.assert_called_once_with("two.invalid", self.folder / "browser_sites.json",
                                            self.folder / "site_model_inventory.json", current_only=True,
                                            reference_directory=self.default_reference, evidence={})
        window = next(w for w in descendants(tab) if isinstance(w, tk.Toplevel))
        listing = next(w for w in descendants(window) if isinstance(w, tk.Listbox))
        self.assertEqual(listing.get(0, "end"), ("model-a","model-b"))
        listing.selection_set(0,"end")
        buttons = {w.cget("text"): w for w in descendants(window) if isinstance(w, ttk.Button)}
        with patch.object(tab,"clipboard_clear"), patch.object(tab,"clipboard_append") as clipboard:
            buttons["复制所选型号"].invoke()
            clipboard.assert_called_once_with("model-a\nmodel-b")
        buttons["打开该站模型编辑页"].invoke()
        tab.app.nb.select.assert_called_once_with(tab.app.site_tab)
        self.assertEqual(tab.app.site_tab.host_var.get(), "two.invalid")
        tab.app.site_tab.refresh_sections.assert_called_once()

    def test_current_page_uses_its_own_protocol_badges(self):
        tab = self.tab
        tab.browser_hosts_var.set("two.invalid")
        tab._refresh_inventory_hosts()
        model = "gpt-test"
        stored = {"two.invalid": {"site": {"public_listing": {"source": "https://two.invalid/pricing",
                  "fetched_at": "2026-12-03", "models": [model],
                  "endpoint_rows": [{"name": model, "endpoint_types": ["gemini"], "available": True}]}}}}
        (self.folder / "site_model_inventory.json").write_text(json.dumps(stored), encoding="utf8")
        def collect(*args, evidence, **options):
            evidence["endpoint_rows"] = [{"name": model, "endpoint_types": ["openai"], "available": None}]
            return [model]
        with patch.object(browser_inventory, "collect_logged_in_site", side_effect=collect):
            tab.inventory_read.invoke()
            self.wait_result()
        table = next(w for w in descendants(tab) if isinstance(w, ttk.Treeview))
        self.assertEqual(table.item("0", "values"), (model, "openai", "未标明"))

    def test_explicit_profile_choice_is_reused_and_visible_read_does_not_change_it(self):
        self.tab.app.account_tab = SimpleNamespace(rows=[
            {"url": "https://one.invalid", "key": "fixture-" + name, "types": ["codex"]} for name in ("a", "b")])
        self.tab.inventory_host.set("one.invalid")
        self.tab._refresh_inventory_hosts()
        account, label = list(self.tab.inventory_bindings["one.invalid"].items())[1]
        self.tab.inventory_account.set(label)
        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.folder / "settings")}), \
                patch("site_inventory.probe_only", return_value=False), \
                patch.object(checkin_bridge, "select_web_representative", wraps=checkin_bridge.select_web_representative) as choose, \
                patch.object(browser_inventory, "collect_logged_in_site", return_value=[]) as read:
            self.tab.inventory_login.invoke()
            self.wait_result()
            self.assertEqual(choose.call_args.kwargs["account"], account)
            self.assertEqual(read.call_args.kwargs["account_binding"], account)
            choose.reset_mock()
            self.tab.inventory_read.invoke()
            self.wait_result()
            choose.assert_not_called()
            self.assertTrue(read.call_args.kwargs["current_only"])

    def test_probe_only_selector_disables_web_actions_and_restores_other_site(self):
        recipes = {"freegg.app": {"model_source": "probe_only"}, "two.invalid": {}}
        (self.folder / "browser_sites.json").write_text(json.dumps(recipes), encoding="utf8")
        self.tab.inventory_host.set("freegg.app")
        self.tab._refresh_inventory_hosts()
        for button in (self.tab.inventory_login, self.tab.inventory_read, self.tab.inventory_saved):
            self.assertTrue(button.instate(["disabled"]))
        self.assertIn("API 模型清单", self.tab.inventory_method.get())
        self.tab.inventory_host.set("two.invalid")
        self.tab._show_login_method()
        self.assertTrue(self.tab.inventory_login.instate(["!disabled"]))

    @patch("probe.WEBSITE_HISTORY_ONLY", frozenset())  # Exercise the explicitly authorized web-only path.
    def test_permanent_probe_deny_allows_registered_catalog_login_but_blocks_api_probe(self):
        host = "api.facai.cloudns.org"
        recipes = {host: {
            "page": "https://ai.facai.cloudns.org/pricing",
            "model_page_hosts": ["ai.facai.cloudns.org"],
            "login_host": "ai.facai.cloudns.org",
            "login_method": "passkey",
            "login_required": True,
        }}
        (self.folder / "browser_sites.json").write_text(json.dumps(recipes), encoding="utf8")
        (self.default_reference / "sites.json").write_text(json.dumps({
            "Order": ["facai"],
            "Sites": {"facai": {
                "BaseUrl": "https://ai.facai.cloudns.org",
                "LoginUrl": "/login",
                "LoginMethod": "passkey",
            }},
        }), encoding="utf8")
        self.tab.reference_directory.set(str(self.default_reference))
        self.tab.inventory_host.set(host)
        self.tab._refresh_inventory_hosts()
        with patch.object(probe, "PROBE_DENY_EXTRA", set()):
            self.tab._show_login_method()
            self.assertTrue(self.tab.inventory_login.instate(["!disabled"]))
            self.assertTrue(self.tab.inventory_probe.instate(["disabled"]))
            self.assertIn("通行密钥", self.tab.inventory_method.get())
            with patch.object(browser_inventory, "collect_logged_in_site", return_value=["catalog-model"]) as collect:
                self.tab._collect_models(False, login_only=True)
                self.wait_result()

        self.assertEqual(collect.call_count, 1, self.tab.inventory_status.get())
        self.assertEqual(collect.call_args.args[0], host)
        self.assertTrue(collect.call_args.kwargs["allow_login"])

    def test_history_only_precedes_registered_web_exception(self):
        host = "api.facai.cloudns.org"
        recipe = browser_inventory._load_sites(Path(gui.__file__).with_name("browser_sites.json"))[host]
        (self.folder / "browser_sites.json").write_text(json.dumps({host: recipe}), encoding="utf8")
        self.tab.inventory_host.set(host)
        self.tab._refresh_inventory_hosts()
        with patch.object(self.tab, "_has_registered_website_login", return_value=True), \
             patch.object(browser_inventory, "collect_logged_in_site") as collect:
            self.tab._show_login_method()
            for button in (self.tab.inventory_login, self.tab.inventory_read, self.tab.inventory_probe):
                self.assertTrue(button.instate(["disabled"]))
            self.assertTrue(self.tab.inventory_saved.instate(["!disabled"]))
            self.assertIn("仅保留历史", self.tab.inventory_method.get())
            self.tab._collect_models(False, login_only=True)
            collect.assert_not_called()

    def test_manual_mode_without_bridge_and_recoverable_error(self):
        with patch.object(checkin_bridge, "run_site", side_effect=AssertionError("unexpected authentication")), \
                patch.object(checkin_bridge, "available", return_value=False), \
                patch.object(browser_inventory, "collect_logged_in_site",
                             side_effect=[ValueError("private contents"), []]) as capture:
            self.tab.inventory_login.invoke()
            self.wait_result()
            self.assertNotIn("private contents", self.tab.inventory_status.get())
            self.assertIn("读取失败", self.tab.inventory_status.get())
            self.tab.inventory_login.invoke()
            self.wait_result()
            self.assertIn("没有返回型号", self.tab.inventory_status.get())
            self.assertEqual(capture.call_count,2)
            self.assertFalse(capture.call_args.kwargs["current_only"])

    def test_primary_public_page_action_starts_without_prompting_for_login(self):
        self.tab.browser_login_var.set(False)
        buttons = self.tab.inventory_login.master.pack_slaves()
        self.assertLess(buttons.index(self.tab.inventory_login), buttons.index(self.tab.inventory_read))
        self.assertEqual(self.tab.inventory_login.cget("text"), "读取公开模型页")
        self.assertIn("页面要求登录时", self.tab.inventory_method.get())
        with patch.object(checkin_bridge, "run_site", side_effect=AssertionError("unexpected authentication")), \
                patch.object(browser_inventory, "collect_logged_in_site", return_value=[]) as capture:
            self.tab.inventory_login.invoke()
            self.assertIn("公开模型页", self.tab.inventory_status.get())
            self.assertNotIn("登录", self.tab.inventory_status.get())
            self.wait_result()
            self.assertFalse(capture.call_args.kwargs["current_only"])
            self.assertFalse(capture.call_args.kwargs["allow_login"])
            self.assertNotIn("require_authenticated", capture.call_args.kwargs)

    def test_reference_directory_and_filter_have_no_authentication_side_effects(self):
        chosen = self.folder / "ref"
        chosen.mkdir()
        with patch.dict(os.environ, {"CPA_CHECKIN_ROOT": str(self.folder/"env"), "LOCALAPPDATA": str(self.folder)}), \
                patch.object(gui.filedialog,"askdirectory", side_effect=["", str(chosen),str(chosen)]), \
                patch.object(gui.messagebox,"showerror") as notice, \
                patch.object(checkin_bridge,"run_site",side_effect=AssertionError("unexpected authentication")):
            self.tab._choose_reference_directory()
            self.assertEqual(self.tab.reference_directory.get(), str(self.default_reference))
            self.tab._choose_reference_directory()
            notice.assert_called_once()
            (chosen / "agentrouter-checkin.ps1").touch()
            self.tab._choose_reference_directory()
            self.assertEqual(checkin_bridge.root(self.tab.reference_directory.get()),chosen)
            self.assertEqual(checkin_bridge.root(), self.folder/"env")
        self.tab.browser_hosts_var.set("absent.invalid")
        with patch.object(browser_inventory, "collect_logged_in_site") as capture:
            self.tab.inventory_login.invoke()
            capture.assert_not_called()
        self.assertIn("没有匹配",self.tab.inventory_status.get())

    def test_manual_capture_uses_selected_same_host_login_only(self):
        ref = self.folder / "ref"
        ref.mkdir()
        self.tab.reference_directory.set(str(ref))
        manifest = {"Sites":{"example":{"BaseUrl":"https://one.invalid/v1","LoginUrl":"https://one.invalid/custom-login",
                                         "AccountsFile":"not-read.txt"}}}
        (ref / "sites.json").write_text(json.dumps(manifest), encoding="utf-8-sig")
        with patch.object(browser_inventory, "collect_logged_in_site", return_value=[]) as read:
            self.tab.inventory_login.invoke()
            self.wait_result()
            self.assertEqual(read.call_args.kwargs["current_only"], False)
            self.assertFalse(read.call_args.kwargs["allow_login"])
            self.assertEqual(read.call_args.kwargs["login_url"], "https://one.invalid/custom-login")
            self.assertEqual(read.call_args.kwargs["login_method"], "")
            self.assertEqual(Path(read.call_args.kwargs["reference_directory"]), ref.resolve())
            self.assertTrue(callable(read.call_args.kwargs["login_log"]))
            self.tab.inventory_read.invoke()
            self.wait_result()
            self.assertEqual(read.call_args.kwargs["current_only"], True)
            self.assertEqual(Path(read.call_args.kwargs["reference_directory"]), ref.resolve())
            self.assertNotIn("login_log", read.call_args.kwargs)
            self.assertNotIn("require_authenticated", read.call_args.kwargs)
            manifest["Sites"]["example"]["LoginUrl"] = "https://one.invalid:9443/login"
            (ref / "sites.json").write_text(json.dumps(manifest),encoding="utf8")
            self.tab.inventory_login.invoke()
            self.wait_result()
            self.assertEqual(read.call_args.kwargs["current_only"], False)
            self.assertNotIn("login_url", read.call_args.kwargs)

    def test_automatic_login_action_uses_selected_recipe_and_checks_models_first(self):
        reference = self.folder / "reference"
        reference.mkdir()
        (reference / "agentrouter-checkin.ps1").write_text("# fixture\n", encoding="utf-8")
        (reference / "sites.json").write_text(json.dumps({
            "Order": ["demo"],
            "Sites": {"demo": {
                "BaseUrl": "https://one.invalid/",
                "LoginUrl": "/sign-in",
            "LoginMethod": "passkey",
            }},
        }), encoding="utf-8")
        self.tab.reference_directory.set(str(reference))
        self.tab.checkin_site_var = tk.StringVar(self.root, value="demo")
        self.tab.btn_checkin = ttk.Button(self.root)
        self.tab.write_log = Mock()

        with patch.object(checkin_bridge, "run_site", side_effect=AssertionError("login-only must not run check-in")) as run_login, \
                patch.object(self.tab, "_collect_models") as collect:
            self.tab._run_checkin()
            self.root.after(1500, self.root.quit)
            self.root.mainloop()

        run_login.assert_not_called()
        collect.assert_called_once_with(False, login_only=True)
        self.assertEqual(self.tab.inventory_host.get(), "one.invalid")

    def test_automatic_login_action_logs_in_once_then_reads_same_site_models(self):
        reference = self.folder / "reference"
        reference.mkdir()
        (reference / "agentrouter-checkin.ps1").write_text("# synthetic fixture\n", encoding="utf-8")
        (reference / "sites.json").write_text(json.dumps({
            "Order": ["demo"],
            "Sites": {"demo": {
                "BaseUrl": "https://one.invalid/",
                "LoginUrl": "/sign-in",
                "LoginMethod": "passkey",
            }},
        }), encoding="utf-8")
        self.tab.reference_directory.set(str(reference))
        (self.folder / "browser_sites.json").write_text(json.dumps({
            "one.invalid": {"page": "https://one.invalid/models", "login_required": True},
        }), encoding="utf-8")
        self.tab.browser_hosts_var.set("one.invalid")
        self.tab.checkin_site_var = tk.StringVar(self.root, value="demo")
        self.tab.btn_checkin = ttk.Button(self.root)
        self.tab.write_log = Mock()
        def collect(*args, evidence, **options):
            evidence.update(complete=True, login_verified=True, page_count=2,
                            endpoint_rows=[{"name": "gpt-model", "endpoint_types": ["openai"], "available": True}],
                            catalog_url="https://one.invalid/models")
            return ["gpt-model"]

        with patch.object(checkin_bridge, "run_site", side_effect=AssertionError("check-in must not run")), \
                patch.object(browser_inventory, "collect_logged_in_site", side_effect=collect) as read_models:
            self.tab._run_checkin()
            self.wait_result()

        read_models.assert_called_once()
        self.assertEqual(read_models.call_args.args[0], "one.invalid")
        self.assertTrue(read_models.call_args.kwargs["allow_login"])
        self.assertTrue(read_models.call_args.kwargs["require_authenticated"])
        self.assertEqual(read_models.call_args.kwargs["login_method"], "passkey")
        self.assertIn("已读取 1 个型号", self.tab.inventory_status.get())

    def test_native_login_default_and_explicit_github_match_both_actions(self):
        reference = self.folder / "reference"
        reference.mkdir()
        (reference / "sites.json").write_text(json.dumps({"Sites": {"dual": {
            "BaseUrl": "https://one.invalid", "LoginUrl": "/github-login",
            "LoginMethod": "passkey", "Pages": {"InteractiveLogin": "/sign-in"},
        }}}), encoding="utf-8")
        (self.folder / "browser_sites.json").write_text(json.dumps({"one.invalid": {
            "page": "https://one.invalid/models", "login_method": "saved_password",
        }}), encoding="utf-8")
        self.tab.reference_directory.set(str(reference))
        self.tab.checkin_site_var = tk.StringVar(self.root, value="dual")
        self.tab.write_log = Mock()
        self.tab._refresh_inventory_hosts()

        with patch("site_inventory.probe_only", return_value=False), \
                patch.object(browser_inventory, "collect_logged_in_site", return_value=[]) as capture:
            for choice, method, suffix, hint in (
                ("站点默认", "saved_password", "/sign-in", "保存账号"),
                ("GitHub", "passkey", "/github-login", "通行密钥"),
                ("本站登录", "saved_password", "/sign-in", "保存账号"),
            ):
                self.tab.inventory_login_choice.set(choice)
                self.tab.inventory_login_choice_box.event_generate("<<ComboboxSelected>>")
                self.root.update()
                for action in (self.tab._run_checkin, self.tab.inventory_login.invoke):
                    with self.subTest(choice=choice, action=action.__name__):
                        self.assertIn(hint, self.tab.inventory_method.get())
                        capture.reset_mock()
                        action()
                        self.wait_result()
                        capture.assert_called_once()
                        self.assertEqual(capture.call_args.kwargs["login_method"], method)
                        self.assertEqual(capture.call_args.kwargs["login_url"], "https://one.invalid" + suffix)

    def test_failed_login_only_reports_error_without_claiming_a_model_listing(self):
        reference = self.folder / "reference"
        reference.mkdir()
        (reference / "agentrouter-checkin.ps1").write_text("# synthetic fixture\n", encoding="utf-8")
        (reference / "sites.json").write_text(json.dumps({
            "Order": ["demo"], "Sites": {"demo": {"BaseUrl": "https://one.invalid/", "LoginUrl": "/login"}},
        }), encoding="utf-8")
        self.tab.reference_directory.set(str(reference))
        self.tab.browser_hosts_var.set("one.invalid")
        (self.folder / "browser_sites.json").write_text(json.dumps({
            "one.invalid": {"page": "https://one.invalid/models"},
        }), encoding="utf-8")
        self.tab.checkin_site_var = tk.StringVar(self.root, value="demo")
        self.tab.btn_checkin = ttk.Button(self.root)
        self.tab.write_log = Mock()

        with patch.object(browser_inventory, "collect_logged_in_site",
                          side_effect=browser_inventory.InventoryError("参考登录未完成，原网页清单已保留。")) as read_models:
            self.tab._run_checkin()
            self.wait_result()

        read_models.assert_called_once()
        self.assertIn("读取失败", self.tab.inventory_status.get())

    def test_reference_urls_validate_both_origins_and_reject_ambiguity(self):
        host = "one.invalid:8443"
        url = f"https://{host}/login"
        data = {"Sites":{"a":{"BaseUrl":url, "LoginUrl":url}}}
        def lookup():
            (self.folder / "sites.json").write_text(json.dumps(data),encoding="utf8")
            return checkin_bridge.reference_login_url(self.folder, host)
        self.assertEqual(lookup(), url)
        for key in ("BaseUrl","LoginUrl"):
            for invalid in ("https://one.invalid/login","https://one.invalid:8444/login",
                            "https://one.invalid.extra:8443/login","file://one.invalid:8443/path",
                            "https://user@one.invalid:8443/path", "http://one.invalid:90000/login"):
                with self.subTest(key=key, invalid=invalid):
                    data["Sites"]["a"][key] = invalid
                    self.assertIsNone(lookup())
            data["Sites"]["a"][key] = url
        data["Sites"]["b"] = {"BaseUrl":url, "LoginUrl":url+"/alternative"}
        self.assertIsNone(lookup())

    def test_gui_builtin_deny_list_matches_enforced_policy(self):
        import probe
        self.assertTrue(probe.PROBE_DENY)
        self.assertEqual(gui.PROBE_DENY, probe.PROBE_DENY)

    def test_saved_inventory_reopens_offline_after_destroying_previous_tab(self):
        saved = self.folder / "site_model_inventory.json"
        data = {"one.invalid":{"site":{"public_listing":{"source":"https://one.invalid/models",
                "fetched_at":"2026-12-02T09:00:00+0800","models":["fixture-a","fixture-b"]}}}}
        saved.write_text(json.dumps(data), encoding="utf8")
        previous = saved.read_bytes()
        self.tab.destroy()
        self.tab = gui.GenerateTab.__new__(gui.GenerateTab)
        ttk.Frame.__init__(self.tab, self.root)
        self.tab.browser_hosts_var = tk.StringVar(self.root)
        with patch.object(gui.core, "program_dir",return_value=str(self.folder)):
            self.tab._inventory_controls(self.tab)
        with patch.object(browser_inventory, "collect_logged_in_site",side_effect=AssertionError("network")), \
                patch("socket.getaddrinfo",side_effect=AssertionError("network")):
            self.tab.inventory_host.set("one.invalid")
            self.tab.inventory_saved.invoke()
            win = next(w for w in descendants(self.tab) if isinstance(w,tk.Toplevel))
            listing = next(w for w in descendants(win) if isinstance(w,tk.Listbox))
            self.assertEqual(listing.get(0,"end"),("fixture-a","fixture-b"))
            win.destroy()
            self.tab.inventory_host.set("two.invalid")
            self.tab.inventory_saved.invoke()
            self.assertIn("暂无已存",self.tab.inventory_status.get())
        self.assertEqual(saved.read_bytes(), previous)

    def test_directory_failure_visible_without_a_successful_model_list(self):
        import site_inventory
        base = "https://one.invalid/v1"
        self.tab.app.account_tab = SimpleNamespace(rows=[{"url":base,"key":"fixture-key","types":["codex","claude"]}])
        self.tab.inventory_host.set("one.invalid")
        self.tab._refresh_inventory_hosts()
        binding = site_inventory.credential_model_binding(gui.core.normalize_base_url(base, "codex-api-key"),
                                                          "fixture-key", "codex-api-key")
        self.assertEqual(len(self.tab.inventory_bindings["one.invalid"]), 2)
        observed = {"section":"codex-api-key","http_status":403,"reason":"permission",
                    "operator_confirmed":False,"fetched_at":"2026-12-05T00:00:00+0800"}
        data = {"one.invalid":{"site":{"credential_failures":{binding:observed}}}}
        (self.folder / "site_model_inventory.json").write_text(json.dumps(data), encoding="utf8")
        self.tab.inventory_host.set("one.invalid")
        self.tab.inventory_account.set(self.tab.inventory_bindings["one.invalid"][binding])
        self.tab._open_saved_inventory(api=True)
        self.assertIn("403 · 权限（自动记录）", self.tab.inventory_status.get())

    def test_protocol_add_requires_explicit_mode_and_keeps_aliases_and_settings(self):
        tab = self.tab.app.site_tab
        tab.host_var.set("one.invalid")
        tab.body = ttk.Frame(self.root)
        box = gui.SectionBox.__new__(gui.SectionBox)
        ttk.LabelFrame.__init__(box,tab.body)
        box.section = "codex-api-key"
        original = {"name":"fixture-wire","alias":"fixture-alias","custom-setting":True}
        box.data = {"models":[original.copy()], "props":{"fixture":1}}
        box.mode_var = tk.StringVar(self.root,value=gui.MODE_AUTO)
        box._touch = Mock()
        box._refresh_tree = Mock()
        self.tab._show_inventory_models("one.invalid",["fixture-alias","another"])
        win = next(w for w in descendants(self.tab) if isinstance(w,tk.Toplevel))
        controls = list(descendants(win))
        listing = next(w for w in controls if isinstance(w,tk.Listbox))
        listing.selection_set(0,"end")
        combo = next(w for w in controls if isinstance(w,ttk.Combobox))
        button = next(w for w in controls if isinstance(w,ttk.Button) and w.cget("text")=="加入所选协议")
        button.invoke()
        box._touch.assert_not_called()
        combo.set("Codex 模型")
        button.invoke()
        box._touch.assert_not_called()
        box.mode_var.set("append")
        button.invoke()
        button.invoke()
        self.assertEqual(box.data,{"models":[original,{"name":"another"}],"props":{"fixture":1}})
        box._touch.assert_called_once()
        box._refresh_tree.assert_called_once()

    def test_relative_paths_order_origin_and_local_fallback_method(self):
        local = {"one.invalid": {"login_method":"saved_password"}, "two.invalid": {"login_method":"passkey"}}
        (self.folder/"browser_sites.json").write_text(json.dumps(local))
        self.tab.inventory_host.set("one.invalid")
        self.tab._refresh_inventory_hosts()
        self.assertIn("自动填充", self.tab.inventory_method.get())
        ref = self.folder / "ref"
        ref.mkdir()
        entries = {"first":{"BaseUrl":"https://one.invalid", "LoginUrl":"/sign-in?next=/models","LoginMethod":"mixed"},
                   "second":{"BaseUrl":"https://two.invalid/area/", "LoginUrl":"sign-in","LoginMethod":"passkey"},
                   "unlisted":{"BaseUrl":"https://extra.invalid","LoginUrl":"/login","LoginMethod":"github"}}
        (ref/"sites.json").write_text(json.dumps({"Order":["second","first"],"Sites":entries}))
        self.tab.reference_directory.set(str(ref))
        self.assertEqual(self.tab._refresh_inventory_hosts(), ["two.invalid","one.invalid","extra.invalid"])
        self.assertIn("自动填充", self.tab.inventory_method.get())
        self.assertEqual(checkin_bridge.reference_login_url(ref,"two.invalid"),"https://two.invalid/area/sign-in")
        with patch.object(browser_inventory,"collect_logged_in_site",return_value=[]) as read:
            self.tab.inventory_login.invoke()
            self.wait_result()
            self.assertEqual(read.call_args.kwargs["login_url"], "https://one.invalid/sign-in?next=/models")
            self.assertEqual(read.call_args.kwargs["login_method"], "saved_password")
            del local["one.invalid"]["login_method"]
            (self.folder/"browser_sites.json").write_text(json.dumps(local))
            self.tab._refresh_inventory_hosts()
            self.assertIn("通行密钥", self.tab.inventory_method.get())
            self.assertIn("保存账号", self.tab.inventory_method.get())
            self.tab.inventory_login.invoke()
            self.wait_result()
            self.assertEqual(read.call_args.kwargs["login_method"], "mixed")
        for bad in ("//external.invalid/login", "http://one.invalid/login", "https://one.invalid:444/login", "/\\external.invalid"):
            entries["first"]["LoginUrl"] = bad
            (ref/"sites.json").write_text(json.dumps({"Sites":entries}))
            self.assertIsNone(checkin_bridge.reference_login_url(ref,"one.invalid"))
