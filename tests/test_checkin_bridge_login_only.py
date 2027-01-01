"""Contract tests for the reference project's one-account login-only bridge."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import browser_inventory
import checkin_bridge


_release_match = checkin_bridge._matches_login_release


class LoginOnlyBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        (self.root / "agentrouter-checkin.ps1").write_text(
            "param([switch]$LoginOnly, [switch]$KeepWindows, [switch]$SkipEnumerate, [switch]$PreserveExistingBrowser, "
            "[string[]]$Accounts, [string]$Site, [int]$AccountTimeoutSec)\n"
            "Write-Log 'login_only_done' @{account=$a;ok=$ok;verified=$v;siteUser=$u;stage=$s;url=$url;windowHandle=4321;browserPid=8765}\n", encoding="utf-8")
        release_match = patch.object(checkin_bridge, "_matches_login_release", return_value=True)
        release_match.start()
        self.addCleanup(release_match.stop)
        binding_path = patch.object(checkin_bridge, "_binding_path",
                                    side_effect=lambda name: self.root / "bindings" / (name + ".txt"))
        binding_path.start()
        self.addCleanup(binding_path.stop)
        (self.root / "sites.json").write_text(json.dumps({
            "Order": ["demo"],
            "Sites": {"demo": {
                "BaseUrl": "https://demo.invalid/",
                "LoginUrl": "/sign-in",
                "AccountsFileName": "demo-accounts.json",
            }},
        }), encoding="utf-8")
        (self.root / "config.json").write_text(json.dumps({"excludedAccounts": []}), encoding="utf-8")
        (self.root / "demo-accounts.json").write_text(json.dumps(["alpha-fixture", "beta-fixture"]), encoding="utf-8")

    def _unpinned_passkey_sources(self):
        bundle = Path(checkin_bridge.__file__).resolve().parent / "checkin-reference"
        shipped = json.loads((bundle / "sites.json").read_text(encoding="utf-8-sig"))
        path = self.root / "sites.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["Sites"]["demo"]["LoginMethod"] = "passkey"
        for site_id in ("agentrouter", "freegg"):
            source_accounts = f"source-{site_id}-accounts.json"
            manifest["Sites"][site_id] = {**shipped["Sites"][site_id], "AccountsFileName": source_accounts}
            (self.root / source_accounts).write_text(
                json.dumps(["alpha-fixture", "beta-fixture", "excluded-fixture"]), encoding="utf-8")
        (self.root / "config.json").write_text(
            json.dumps({"excludedAccounts": ["excluded-fixture"], "pinFile": "source-only.fixture",
                        "unrelated": "source-only-fixture"}),
            encoding="utf-8")
        (self.root / "source-only.fixture").write_text("source-only-fixture", encoding="utf-8")
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return bundle, shipped, manifest

    def tearDown(self):
        self.temporary_directory.cleanup()

    def test_reference_release_rejects_a_modified_script_before_launch(self):
        script = self.root / "agentrouter-checkin.ps1"
        expected = {script.name: hashlib.sha256(script.read_bytes()).hexdigest()}
        with patch.object(checkin_bridge, "LOGIN_ONLY_RELEASE", expected), \
                patch.object(checkin_bridge, "_matches_login_release", wraps=_release_match), \
                patch.object(checkin_bridge.subprocess, "run") as run:
            self.assertTrue(checkin_bridge.available(self.root))
            script.write_bytes(script.read_bytes() + b"\n# unexpected release")
            self.assertFalse(checkin_bridge.available(self.root))
            with self.assertRaisesRegex(RuntimeError, "版本或接口"):
                checkin_bridge.login_only_for_host("demo.invalid", self.root)
            run.assert_not_called()

    def test_reference_release_accepts_guarded_entry_and_keeps_older_hash_paths(self):
        bundle = Path(checkin_bridge.__file__).resolve().parent / "checkin-reference"
        entry = bundle / "agentrouter-checkin.ps1"
        actual = hashlib.sha256(entry.read_bytes()).hexdigest()
        self.assertEqual(actual, checkin_bridge._12ZX_CATALOG_ENTRY_SHA256)
        with patch.object(checkin_bridge, "_matches_login_release", wraps=_release_match) as match_release:
            self.assertTrue(match_release(bundle))

        with (
                patch.object(checkin_bridge, "LOGIN_ONLY_RELEASE", {entry.name: "prior-release"}),
                patch.object(checkin_bridge, "_LOGIN_ONLY_REFRESHED_ENTRY_SHA256", actual),
                patch.object(checkin_bridge, "_LOGIN_ONLY_TARGET_GUARD_ENTRY_SHA256", "new-release"),
                patch.object(checkin_bridge, "_matches_login_release", wraps=_release_match) as match_release,
        ):
            self.assertTrue(match_release(bundle))

    def test_catalog_only_allows_a_recipe_backed_read_only_login(self):
        recipe = {"id": "demo", "base_url": "https://demo.invalid/",
                  "login_url": "https://demo.invalid/sign-in", "login_method": "passkey"}
        receipt = {"ok": True, "verified": True, "origin": "https://demo.invalid"}
        with patch.object(checkin_bridge, "_reference_account_choices",
                          return_value=(recipe, {}, ["alpha-fixture"])) as choices, \
                patch.object(checkin_bridge, "_supports_login", return_value=True), \
                patch("probe.probe_allowed", return_value=(True, "")), \
                patch.object(checkin_bridge, "select_web_representative", return_value="alpha-fixture"), \
                patch.object(checkin_bridge, "_run_verified_login", return_value=receipt) as run:
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root,
                                                        account="alpha-fixture", catalog_only=True)

        self.assertEqual(result, receipt)
        choices.assert_called_once()
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], "demo.invalid")
        self.assertEqual(run.call_args.args[4], "alpha-fixture")

    @patch("probe.WEBSITE_HISTORY_ONLY", frozenset())  # Exercise the explicitly authorized web-only path.
    def test_facai_denylist_exception_is_limited_to_its_catalog_login_recipe(self):
        host = "ai.facai.cloudns.org"
        recipe = {"id": "facai", "base_url": "https://ai.facai.cloudns.org",
                  "login_url": "https://ai.facai.cloudns.org/login", "login_method": "passkey"}
        site_row = {"AccountsFileName": "facai-accounts.json", "LoginMethod": "passkey"}
        receipt = {"ok": True, "verified": True, "origin": "https://ai.facai.cloudns.org"}
        with patch.object(checkin_bridge, "_reference_account_choices",
                          return_value=(recipe, site_row, ["alpha-fixture"])), \
                patch.object(checkin_bridge, "_supports_login", return_value=True), \
                patch("probe.probe_allowed", return_value=(False, "denylist")), \
                patch.object(checkin_bridge, "select_web_representative", return_value="alpha-fixture"), \
                patch.object(checkin_bridge, "_run_verified_login", return_value=receipt) as run:
            result = checkin_bridge.login_only_for_host(host, self.root, account="alpha-fixture", catalog_only=True)
            self.assertEqual(result, receipt)
            run.assert_called_once()
            with self.assertRaisesRegex(ValueError, "禁探"):
                checkin_bridge.login_only_for_host(host, self.root, account="alpha-fixture", catalog_only=False)
            self.assertEqual(run.call_count, 1, "普通登录模式不能绕过 Facai 禁探")

    def test_catalog_root_uses_bundled_data_despite_persisted_reference(self):
        bundled = self.root / "checkin-reference"
        bundled.mkdir()
        (bundled / "sites.json").write_text("{}")
        with patch.object(checkin_bridge, "project_directory", return_value=self.root), patch.object(checkin_bridge, "saved_directory") as saved:
            self.assertEqual(checkin_bridge.catalog_root(), bundled)
            self.assertEqual(checkin_bridge.catalog_root(self.root), self.root)
            saved.assert_not_called()

    def test_unpinned_passkey_reference_stages_only_the_selected_account(self):
        bundle, shipped, _ = self._unpinned_passkey_sources()
        for site_id, host in (("agentrouter", "agentrouter.org"), ("freegg", "freegg.app")):
            with self.subTest(site=site_id):
                def invoke(command, **kwargs):
                    runtime = Path(kwargs["cwd"])
                    self.assertNotIn(runtime, (self.root, bundle))
                    self.assertTrue(_release_match(runtime))
                    self.assertEqual(Path(command[command.index("-File") + 1]), runtime / "agentrouter-checkin.ps1")
                    self.assertEqual(command[command.index("-Site") + 1], site_id)
                    self.assertEqual(command[command.index("-Accounts") + 1], "beta-fixture")
                    for flag in ("-LoginOnly", "-SkipEnumerate", "-PreserveExistingBrowser", "-KeepWindows"):
                        self.assertIn(flag, command)
                    for value in ("-EnumerateOnly", "-CleanupLeftovers", "alpha-fixture", "excluded-fixture"):
                        self.assertNotIn(value, command)
                    account_file = shipped["Sites"][site_id]["AccountsFileName"]
                    staged_files = {file.name for file in runtime.iterdir() if file.is_file()}
                    expected_files = checkin_bridge.LOGIN_ONLY_RELEASE.keys() | {"config.json", "sites.json", account_file}
                    if site_id == "freegg":
                        expected_files.add("freegg-checkin.ps1")
                        self.assertEqual(checkin_bridge._verified_freegg_login_adapter(runtime),
                                         (bundle / "freegg-checkin.ps1").read_bytes())
                    self.assertEqual(staged_files, expected_files)
                    staged_config = json.loads((runtime / "config.json").read_text(encoding="utf-8"))
                    self.assertEqual(staged_config, {"excludedAccounts": [],
                                                     "pinFile": str((self.root / "source-only.fixture").resolve())})
                    self.assertEqual(json.loads((runtime / account_file).read_text(encoding="utf-8")),
                                     ["beta-fixture"])
                    log_directory = runtime / "logs"
                    log_directory.mkdir(exist_ok=True)
                    rows = [
                        {"event": "run_start", "site": site_id, "accounts": ["beta-fixture"]},
                        {"event": "login_only_done", "account": "beta-fixture", "ok": True, "verified": True,
                         "siteUser": "site-user-fixture", "stage": "login_only", "url": f"https://{host}/console"},
                    ]
                    (log_directory / "run-fixture.jsonl").write_text(
                        "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
                    return checkin_bridge.subprocess.CompletedProcess(command, 0)

                messages = []
                with patch.object(checkin_bridge, "_matches_login_release", wraps=_release_match), \
                        patch.object(checkin_bridge.secrets, "choice", return_value="beta-fixture") as choose, \
                        patch.object(checkin_bridge, "select_web_representative",
                                     wraps=checkin_bridge.select_web_representative) as select, \
                        patch.object(checkin_bridge.subprocess, "run", side_effect=invoke) as run:
                    result = checkin_bridge.login_only_for_host(host, self.root, log=messages.append)
                choose.assert_called_once_with(["alpha-fixture", "beta-fixture"])
                select.assert_called_once()
                self.assertEqual(select.call_args.args[0], self.root.resolve())
                run.assert_called_once()
                self.assertNotIn("beta-fixture", " ".join(messages))
                self.assertTrue(result["verified"])
                self.assertEqual(result["origin"], f"https://{host}")
                self.assertEqual(result["account_fingerprint"], hashlib.sha256(b"beta-fixture").hexdigest()[:12])
                self.assertFalse(Path(run.call_args.kwargs["cwd"]).exists())

    def test_unpinned_passkey_reference_rejects_unapproved_account_site_and_recipe(self):
        _, _, manifest = self._unpinned_passkey_sources()
        path = self.root / "sites.json"
        agentrouter = manifest["Sites"]["agentrouter"]
        with patch.object(checkin_bridge, "_matches_login_release", wraps=_release_match), \
                patch.object(checkin_bridge.subprocess, "run") as run:
            for account in ("excluded-fixture", "unlisted-fixture"):
                with self.subTest(account=account), self.assertRaisesRegex(ValueError, "允许列表"):
                    checkin_bridge.login_only_for_host("freegg.app", self.root, account=account)
            with self.assertRaisesRegex(checkin_bridge.LoginBridgeError, "版本或接口"):
                checkin_bridge.login_only_for_host("demo.invalid", self.root)

            agentrouter["LoginUrl"] = "/different-login"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(checkin_bridge.LoginBridgeError, "配方一致"):
                checkin_bridge.login_only_for_host("agentrouter.org", self.root)

            agentrouter["LoginUrl"] = "https://different.invalid/login"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "同源账号配方"):
                checkin_bridge.login_only_for_host("agentrouter.org", self.root)
            run.assert_not_called()

    def test_deprecated_helpers_require_a_verified_login_receipt(self):
        with patch.object(checkin_bridge, "login_only_for_host") as login:
            login.return_value = {"ok": True, "verified": False}
            self.assertEqual(checkin_bridge.run_site("demo", directory=self.root), 1)
            login.return_value = {"ok": True, "verified": True}
            self.assertEqual(checkin_bridge.run_site_for_host("demo.invalid", self.root), 0)

    def test_reference_event_must_include_verified_site_identity(self):
        script = self.root / "agentrouter-checkin.ps1"
        script.write_text(script.read_text(encoding="utf-8").replace("siteUser=$u;", ""), encoding="utf-8")
        self.assertFalse(checkin_bridge.available(self.root))

    def test_commented_interface_is_not_a_login_contract(self):
        self.assertTrue(checkin_bridge.available(self.root))
        script = self.root / "agentrouter-checkin.ps1"
        original = script.read_text(encoding="utf-8")
        script.write_text("param([string]$Site)\n<# " + original + " #>", encoding="utf-8")
        self.assertFalse(checkin_bridge.available(self.root))
        script.write_text(original.replace("[string[]]$Accounts", "[string]$Accounts"), encoding="utf-8")
        self.assertFalse(checkin_bridge.available(self.root))

    def test_invokes_login_only_with_one_selected_account_and_requires_verified_return(self):
        def invoke(command, **kwargs):
            self.assertEqual(kwargs["cwd"], str(self.root))
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-fixture.jsonl").write_text(
                json.dumps({"event": "run_start", "site": "demo",
                            "accounts": [command[command.index("-Accounts") + 1]]}) + "\n" + json.dumps({
                "ts": "2026-12-04T00:00:00",
                "event": "login_only_done",
                "account": "beta-fixture",
                "ok": True,
                "verified": True,
                "siteUser": "site-user-fixture",
                "stage": "login_only",
                "url": "demo.invalid/console/token",
            }) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="beta-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke) as run:
            messages = []
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root, log=messages.append)

        command = run.call_args.args[0]
        self.assertIn("-SkipEnumerate", command)
        self.assertIn("-LoginOnly", command)
        self.assertIn("-KeepWindows", command)
        self.assertIn("-PreserveExistingBrowser", command)
        self.assertEqual(command[command.index("-Accounts") + 1], "beta-fixture")
        self.assertNotIn("beta-fixture", "\n".join(messages))
        self.assertTrue(result["ok"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["account_fingerprint"], hashlib.sha256(b"beta-fixture").hexdigest()[:12])
        self.assertEqual(result["site_user_fingerprint"], hashlib.sha256(b"site-user-fixture").hexdigest()[:12])
        self.assertEqual(result["origin"], "https://demo.invalid")

    def test_current_run_reports_browser_in_use_without_reusing_prior_success(self):
        def invoke(command, **kwargs):
            account = command[command.index("-Accounts") + 1]
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            rows = [
                {"event": "run_start", "site": "other", "accounts": [account]},
                {"event": "login_only_account_result", "ok": False, "verified": False, "stage": "ignored_fixture"},
                {"event": "run_start", "site": "demo", "accounts": [account]},
                {"event": "login_only_account_result", "ok": False, "verified": False, "stage": "browser_in_use"},
            ]
            (log_directory / "run-fixture.jsonl").write_text(
                "\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 1)

        with patch.object(checkin_bridge, "latest_verified_login_for_host", return_value={"ok": True}) as reuse, \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke) as run:
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root, account="alpha-fixture")
        self.assertIn("-PreserveExistingBrowser", run.call_args.args[0])
        self.assertEqual((result["ok"], result["verified"], result["stage"]), (False, False, "browser_in_use"))
        reuse.assert_not_called()

    def test_current_run_preserves_session_issuance_limit_without_retry(self):
        def invoke(command, **kwargs):
            account = command[command.index("-Accounts") + 1]
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            rows = [
                {"event": "run_start", "site": "demo", "accounts": [account]},
                {"event": "login_only_account_result", "ok": False, "verified": False,
                 "stage": "session_issuance_limit"},
            ]
            (log_directory / "run-session-issuance.jsonl").write_text(
                "\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with (
                patch.object(checkin_bridge, "latest_verified_login_for_host", return_value={"ok": True}) as reuse,
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke) as run,
        ):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root, account="alpha-fixture")

        self.assertEqual((result["ok"], result["verified"], result["stage"]),
                         (False, False, "session_issuance_limit"))
        self.assertEqual(run.call_count, 1)
        reuse.assert_not_called()

    def test_anyrouter_login_failure_classifies_session_issuance_separately(self):
        source = (Path(checkin_bridge.__file__).resolve().parent / "checkin-reference" /
                  "agentrouter-checkin.ps1").read_text(encoding="utf-8-sig")
        marker = "$Script:AnyRouterLoginJs = @'\n"
        start = source.index(marker) + len(marker)
        end = source.index("\n'@", start)
        javascript = source[start:end]
        fixture = r"""
const assert = require('node:assert/strict');
const code = process.argv[1].replace(/__CLICK_GITHUB__/g, 'false')
    .replace(/__RECOVERED_REGISTER__/g, 'false');
const evaluate = new Function('__checkinSite', code);
const site = {Origin:'https://anyrouter.top', Pages:{Login:'/login', Register:'/register'}, Api:{}};
function phase(text) {
    global.location = {origin:site.Origin, pathname:site.Pages.Login};
    global.document = {title:'AnyRouter', body:{innerText:text}, querySelectorAll:()=>[]};
    global.window = {};
    return evaluate(site).phase;
}
assert.equal(phase('Too many login sessions were created recently'), 'session_issuance_limit');
assert.equal(phase('Too many active login sessions'), 'session_limit');
"""
        node = checkin_bridge.shutil.which("node")
        self.assertTrue(node, "Node.js is required to run the existing AnyRouter browser-script regression checks.")
        completed = checkin_bridge.subprocess.run([node, "-e", fixture, javascript], capture_output=True,
                                                  text=True, check=False, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)

    def test_login_only_pointer_clicks_require_hit_target_while_regular_flow_is_unchanged(self):
        source = (Path(checkin_bridge.__file__).resolve().parent / "checkin-reference" /
                  "agentrouter-checkin.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("function Click-LoginTarget($el) {\n    if ($LoginOnly) { return (Click-El $el -RequireHitTarget) }\n    return (Click-El $el)\n}", source)
        self.assertIn("if ($RequireHitTarget -and -not $hitTarget)", source)
        self.assertIn("Write-Log 'click_target_mismatch'", source)

    def test_login_only_uses_safe_row_fallback_after_pointer_mismatch(self):
        source = (Path(checkin_bridge.__file__).parent / 'checkin-reference/agentrouter-checkin.ps1').read_text('utf-8-sig')
        for target, stage in [('pk','github_passkey_click_failed'), ('pk2','github_passkey_retry_failed')]:
            call = '$clickedTarget = Click-LoginTarget $' + target + chr(10)
            self.assertEqual(source.count(call), 1)
            guard = source.split(call)[1].lstrip().splitlines()[0]
            self.assertEqual(guard, "if ($LoginOnly -and -not $clickedTarget) { $result.stage = '" + stage + "'; return $result }")
        picker = source.split('$clickedTarget = Click-LoginTarget $acctEl', 1)[1]
        self.assertIn("Write-Log 'picker_pointer_fallback'", picker)
        self.assertIn('$clicked = Select-RowNoCoords $acctEl $account', picker)
        self.assertNotIn("if ($LoginOnly -and -not $clickedTarget) { $result.stage = 'passkey_row_click_failed'; return $result }", picker)

    def test_browser_ownership_abort_is_not_reported_as_component_start_failure(self):
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-fixture.jsonl").write_text(json.dumps({
                "event": "run_abort",
                "error": "已有浏览器签到批次正在运行，请等待当前批次结束",
                "line": 56,
            }, ensure_ascii=False) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 2)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)
        self.assertFalse(result["ok"])
        self.assertFalse(result["verified"])
        self.assertEqual(result["stage"], "browser_in_use")
        self.assertIn("已有浏览器签到批次正在运行", result["message"])

    def test_saved_password_handler_is_rejected_before_any_reference_script_runs(self):
        manifest = json.loads((self.root / "sites.json").read_text(encoding="utf-8"))
        manifest["Sites"]["demo"]["LoginMethod"] = "saved_password"
        (self.root / "sites.json").write_text(json.dumps(manifest), encoding="utf-8")
        with patch.object(checkin_bridge.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "签到流程"):
                checkin_bridge.login_only_for_host("demo.invalid", self.root)
        run.assert_not_called()

    def test_existing_login_receipt_is_reused_only_when_account_map_and_site_origin_match(self):
        state = self.root / "state"
        logs = self.root / "logs"
        state.mkdir()
        logs.mkdir()
        (state / "site-users-demo.json").write_text(
            json.dumps({"beta-fixture": "site-user-fixture"}), encoding="utf-8")
        (logs / "run-previous.jsonl").write_text(json.dumps({
            "ts": "2026-12-04T06:00:00", "event": "login_only_done", "account": "beta-fixture",
            "ok": True, "verified": True, "siteUser": "site-user-fixture", "stage": "login_only",
            "url": "demo.invalid/dashboard",
        }) + "\n", encoding="utf-8")

        result = checkin_bridge.latest_verified_login_for_host("demo.invalid", self.root)

        self.assertTrue(result["ok"])
        self.assertTrue(result["verified"])
        self.assertTrue(result["reused"])
        self.assertEqual(result["origin"], "https://demo.invalid")
        self.assertEqual(result["account_fingerprint"], hashlib.sha256(b"beta-fixture").hexdigest()[:12])
        self.assertEqual(result["site_user_fingerprint"], hashlib.sha256(b"site-user-fixture").hexdigest()[:12])

        (state / "site-users-demo.json").write_text(json.dumps({"beta-fixture": "different-user"}), encoding="utf-8")
        self.assertIsNone(checkin_bridge.latest_verified_login_for_host("demo.invalid", self.root))

    def test_login_without_verified_site_identity_is_not_accepted(self):
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-fixture.jsonl").write_text(
                json.dumps({"event": "run_start", "site": "demo",
                            "accounts": [command[command.index("-Accounts") + 1]]}) + "\n" + json.dumps({
                "ts": "2026-12-04T00:00:00",
                "event": "login_only_done",
                "account": "alpha-fixture",
                "ok": True,
                "verified": False,
                "siteUser": "",
                "stage": "login_identity_unverified",
                "url": "https://demo.invalid/dashboard",
            }) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)

        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "login_identity_unverified")

    def test_login_cannot_claim_success_after_cross_origin_return(self):
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-fixture.jsonl").write_text(
                json.dumps({"event": "run_start", "site": "demo",
                            "accounts": [command[command.index("-Accounts") + 1]]}) + "\n" + json.dumps({
                "ts": "2026-12-04T00:00:00",
                "event": "login_only_done",
                "account": "alpha-fixture",
                "ok": True,
                "verified": True,
                "siteUser": "site-user-fixture",
                "stage": "login_only",
                "url": "https://other.invalid/dashboard",
            }) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)

        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "login_origin_mismatch")

    def test_unchanged_historical_login_event_cannot_prove_current_run(self):
        log_directory = self.root / "logs"
        log_directory.mkdir(exist_ok=True)
        log_file = log_directory / "run-old.jsonl"
        log_file.write_text(json.dumps({
            "ts": "2026-12-03T00:00:00",
            "event": "login_only_done",
            "account": "alpha-fixture",
            "ok": True,
            "verified": True,
            "siteUser": "site-user-fixture",
            "stage": "login_only",
            "url": "https://demo.invalid/dashboard",
        }) + "\n", encoding="utf-8")

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", return_value=checkin_bridge.subprocess.CompletedProcess([], 0)):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)

        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "login_identity_unverified")

    def test_old_success_in_reused_log_is_ignored_when_current_attempt_fails(self):
        log_directory = self.root / "logs"
        log_directory.mkdir(exist_ok=True)
        log_file = log_directory / "run-reused.jsonl"
        log_file.write_text(json.dumps({
            "ts": "2026-12-03T00:00:00",
            "event": "login_only_done",
            "account": "alpha-fixture",
            "ok": True,
            "verified": True,
            "siteUser": "site-user-fixture",
            "stage": "login_only",
            "url": "https://demo.invalid/dashboard",
        }) + "\n", encoding="utf-8")

        def invoke(command, **kwargs):
            with log_file.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({
                    "ts": "2026-12-04T00:00:00",
                    "event": "login_only_done",
                    "account": "alpha-fixture",
                    "ok": False,
                    "verified": False,
                    "siteUser": "",
                    "stage": "login_identity_unverified",
                    "url": "https://demo.invalid/login",
                }) + "\n")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)

        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "login_identity_unverified")

    def test_nonzero_script_exit_cannot_turn_a_login_event_into_success(self):
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            # Mirror the component log when two attempts use the same file.
            with (log_directory / "run-fixture.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(
                    json.dumps({"event": "run_start", "site": "demo",
                                "accounts": [command[command.index("-Accounts") + 1]]}) + "\n" + json.dumps({
                    "event": "login_only_done",
                    "account": "alpha-fixture",
                    "ok": True,
                    "verified": True,
                    "siteUser": "site-user-fixture",
                    "stage": "login_only",
                    "url": "https://demo.invalid/dashboard",
                }) + "\n")
            return checkin_bridge.subprocess.CompletedProcess(command, 2)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)

        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "login_identity_unverified")

    def test_login_only_cleans_owned_failed_window_before_retry(self):
        # A failed login must still release its own incognito window; otherwise
        # the next account/site sees browser_in_use from the previous attempt.
        close = patch.object(checkin_bridge, "close_owned_catalog_window", return_value=True)
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-failed.jsonl").write_text(json.dumps({
                "event": "run_start", "site": "demo",
                "accounts": [command[command.index("-Accounts") + 1]],
            }) + "\n" + json.dumps({
                "event": "login_only_done", "account": "alpha-fixture", "ok": False,
                "verified": False, "stage": "login_identity_unverified",
                "url": "https://demo.invalid/login", "windowHandle": 4321, "browserPid": 8765,
            }) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with close as close_mock, patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)
        self.assertFalse(result["ok"])
        self.assertGreaterEqual(close_mock.call_count, 1)
        for call in close_mock.call_args_list:
            self.assertEqual(call.args[0]["browser_pid"], 8765)
            self.assertEqual(call.args[0]["window_handle"], 4321)

    def test_failed_provider_window_cleanup_uses_receipt_url_origin(self):
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-provider.jsonl").write_text(
                json.dumps({"event": "run_start", "site": "demo",
                            "accounts": [command[command.index("-Accounts") + 1]]}) + "\n" + json.dumps({
                "event": "login_only_done", "account": "alpha-fixture", "ok": False,
                "verified": False, "stage": "passkey_picker", "url": "https://github.com/login",
                "windowHandle": 4321, "browserPid": 8765,
            }) + "\n" + json.dumps({
                "event": "login_only_account_result", "ok": False, "verified": False,
                "stage": "passkey_picker",
            }) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke), \
                patch.object(checkin_bridge, "close_owned_catalog_window", return_value=True) as close:
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)

        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "passkey_picker")
        self.assertEqual(close.call_args.args[0]["origin"], "https://github.com/login")
        self.assertEqual(close.call_args.args[1], "https://github.com/login")

        self.assertGreater(close.call_args.kwargs["timeout"], 5)

    def test_owned_window_failures_log_only_known_stages(self):
        session = {"window_handle": 4321, "browser_pid": 8765, "origin": "https://demo.invalid"}
        for stage, expected in [("close_binding_mismatch", "close_binding_mismatch"),
                                ("private-test-value", "close_component_error")]:
            output = json.dumps({"ok": True, "closed": True, "stage": stage, "extra": "private-test-value"})
            messages = []
            with patch("shutil.which", return_value="pwsh"), patch.object(
                    checkin_bridge.subprocess, "run", return_value=checkin_bridge.subprocess.CompletedProcess(
                        [], 6, stdout=output, stderr="private-test-value")):
                self.assertFalse(checkin_bridge.close_owned_catalog_window(
                    session, session["origin"], log=messages.append))
            self.assertIn(expected, " ".join(messages))
            self.assertNotIn("private-test-value", " ".join(messages))

    def test_failed_window_cleanup_failure_is_reported_and_not_forwarded(self):
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-cleanup-failure.jsonl").write_text(
                json.dumps({"event": "run_start", "site": "demo",
                            "accounts": [command[command.index("-Accounts") + 1]]}) + "\n" + json.dumps({
                "event": "login_only_done", "account": "alpha-fixture", "ok": False,
                "verified": False, "stage": "passkey_picker", "url": "https://github.com/login",
                "windowHandle": 4321, "browserPid": 8765,
            }) + "\n" + json.dumps({
                "event": "login_only_account_result", "ok": False, "verified": False,
                "stage": "passkey_picker",
            }) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke), \
                patch.object(checkin_bridge, "close_owned_catalog_window", return_value=False):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)

        self.assertFalse(result["ok"])
        self.assertFalse(result["verified"])
        self.assertEqual(result["stage"], "cleanup_failed")
        self.assertEqual(result["login_stage"], "passkey_picker")

    def test_login_only_success_receipt_closes_window_after_catalog_read_not_before(self):
        close = patch.object(checkin_bridge, "close_owned_catalog_window", return_value=True)
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-ok.jsonl").write_text(json.dumps({
                "event": "run_start", "site": "demo",
                "accounts": [command[command.index("-Accounts") + 1]],
            }) + "\n" + json.dumps({
                "event": "login_only_done", "account": "alpha-fixture", "ok": True,
                "verified": True, "siteUser": "site-user-fixture", "stage": "login_only",
                "url": "https://demo.invalid/dashboard", "windowHandle": 4321, "browserPid": 8765,
            }) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with close as close_mock, patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root, keep_windows=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["window_handle"], 4321)
        close_mock.assert_not_called()

    def test_window_and_browser_identity_survive_verified_login_receipt(self):
        def invoke(command, **kwargs):
            log_directory = self.root / "logs"
            log_directory.mkdir(exist_ok=True)
            (log_directory / "run-window.jsonl").write_text(
                json.dumps({"event": "run_start", "site": "demo",
                            "accounts": [command[command.index("-Accounts") + 1]]}) + "\n" + json.dumps({
                    "ts": "2026-12-04T00:00:00",
                    "event": "login_only_done",
                    "account": "alpha-fixture",
                    "ok": True,
                    "verified": True,
                    "siteUser": "site-user-fixture",
                    "stage": "login_only",
                    "url": "https://demo.invalid/dashboard",
                    "windowHandle": 4321,
                    "browserPid": 8765,
                }) + "\n", encoding="utf-8")
            return checkin_bridge.subprocess.CompletedProcess(command, 0)

        with patch("shutil.which", return_value="pwsh"), \
                patch.object(checkin_bridge.secrets, "choice", return_value="alpha-fixture"), \
                patch.object(checkin_bridge.subprocess, "run", side_effect=invoke):
            result = checkin_bridge.login_only_for_host("demo.invalid", self.root)

        self.assertTrue(result["ok"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["window_handle"], 4321)
        self.assertEqual(result["browser_pid"], 8765)

    def test_owned_catalog_window_close_is_exact_and_origin_bound(self):
        receipt = {"window_handle": 4321, "browser_pid": 8765, "origin": "https://demo.invalid"}
        with patch("shutil.which", return_value="pwsh"), patch.object(checkin_bridge.subprocess, "run") as run:
            run.return_value = checkin_bridge.subprocess.CompletedProcess(
                [], 0, stdout='{"ok":true,"closed":true}', stderr="")
            self.assertTrue(checkin_bridge.close_owned_catalog_window(receipt, "https://demo.invalid/models"))
            command = run.call_args.args[0]
            self.assertIn("-CloseOwnedWindow", command)
            self.assertEqual(command[command.index("-CloseOwnedWindowHandle") + 1], "4321")
            self.assertEqual(command[command.index("-CloseOwnedBrowserProcessId") + 1], "8765")
        with patch("shutil.which", return_value="pwsh"), patch.object(checkin_bridge.subprocess, "run") as run:
            self.assertFalse(checkin_bridge.close_owned_catalog_window(receipt, "https://evil.invalid/models"))
            run.assert_not_called()

    def test_incomplete_pages_cannot_be_recorded_as_a_complete_listing(self):
        original = {"demo.invalid": {"site": {"authenticated_listing": {"models": ["old-model"]}}}}
        inventory = json.loads(json.dumps(original))

        with self.assertRaises(browser_inventory.InventoryError):
            browser_inventory.record_browser_listing(
                inventory, "demo.invalid", "https://demo.invalid/models", ["partial-model"],
                website_session=True, login_verified=True, complete=False, page_count=1,
            )

        self.assertEqual(inventory, original)

    def test_verified_login_without_account_identity_cannot_be_recorded(self):
        inventory = {}

        with self.assertRaises(browser_inventory.InventoryError):
            browser_inventory.record_browser_listing(
                inventory, "demo.invalid", "https://demo.invalid/models", ["fixture-model"],
                website_session=True, login_verified=False, complete=True, page_count=1,
            )

        self.assertEqual(inventory, {})


if __name__ == "__main__":
    unittest.main()
