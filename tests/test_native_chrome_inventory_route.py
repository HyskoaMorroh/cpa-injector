import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import browser_inventory as browser


class NativeChromeRouteTests(unittest.TestCase):
    def test_public_table_next_to_optional_login_and_service_failure(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from threading import Thread
        class Catalog(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                failed = self.path.startswith("/login-error")
                table = ('<table><tr><th>Model</th></tr><tr><td>gpt-public-table</td></tr></table>'
                         if not failed else "")
                self.send_response(503 if failed else 200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write((table + '<form><input type=password><button>Login</button></form>').encode())
        server = ThreadingHTTPServer(("127.0.0.1", 0), Catalog)
        self.addCleanup(server.server_close)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        for path, expected in (("/pricing", ["gpt-public-table"]), ("/login-error", [])):
            with self.subTest(path=path):
                evidence = {}
                names = browser.capture_site(origin, page_url=origin+path, login_url=origin+"/login",
                                             evidence=evidence, wait_ms=30, timeout_ms=3000)
                self.assertEqual(names, expected)
                self.assertFalse(evidence["login_gate"])
                self.assertFalse(evidence["opened_login"])

    def test_public_visible_and_returned_model_pages(self):
        host = "example.invalid"
        page = f"https://{host}/pricing"
        login = f"https://{host}/login"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sites = root / "sites.json"
            sites.write_text(json.dumps({host: {"page": page, "login_url": login}}))
            inventory = root / "inventory.json"
            def collect(**options):
                return browser.collect_logged_in_site(host, sites, inventory, reference_directory=root, **options)

            def public(*args, evidence, **options):
                self.assertFalse(options["login"])
                evidence.update(login_gate=False, source_kind="public", complete=True, page_count=1, catalog_url=page)
                return ["gpt-public"]

            def gate(*args, evidence, **options):
                self.assertFalse(options["login"])
                evidence.update(login_gate=True, complete=False)
                return []

            receipt = {"ok": True, "verified": True, "origin": f"https://{host}",
                       "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12}
            def native(*args, evidence, **options):
                self.assertTrue(options["incognito_only"])
                self.assertEqual(options["expected_site_user_fingerprint"], receipt["site_user_fingerprint"])
                evidence.update(complete=True, page_count=2, catalog_url=page)
                return ["gpt-native"]

            with patch("site_inventory.probe_only", return_value=False), \
                    patch("checkin_bridge.login_only_for_host", return_value=receipt) as authenticate, \
                    patch("checkin_bridge.close_owned_catalog_window", return_value=True) as close_window, \
                    patch.object(browser, "capture_site", side_effect=public) as capture, \
                    patch.object(browser, "_current_chrome_models") as read:
                self.assertEqual(collect(current_only=False, allow_login=True), ["gpt-public"])
                read.assert_not_called()
                authenticate.assert_not_called()
                original = inventory.read_bytes()
                self.assertEqual(json.loads(original)[host]["site"]["public_listing"]["models"], ["gpt-public"])

                capture.side_effect = gate
                with self.assertRaisesRegex(browser.InventoryError, "关闭了自动登录"):
                    collect(current_only=False, allow_login=False)
                authenticate.assert_not_called()
                read.assert_not_called()
                self.assertEqual(inventory.read_bytes(), original)

                capture.reset_mock()
                read.return_value = ["gpt-visible"]
                self.assertEqual(collect(current_only=True), ["gpt-visible"])
                self.assertTrue(read.call_args.kwargs["visible_only"])
                self.assertTrue(read.call_args.kwargs["incognito_only"])
                capture.assert_not_called()
                authenticate.assert_not_called()
                self.assertEqual(inventory.read_bytes(), original)

                read.side_effect = native
                self.assertEqual(collect(current_only=False, allow_login=True), ["gpt-native"])
                authenticate.assert_called_once()
                close_window.assert_called_once()
                self.assertEqual(close_window.call_args.args, (receipt, page))
                stored = json.loads(inventory.read_bytes())[host]["site"]
                self.assertEqual(stored["public_listing"]["models"], ["gpt-public"])
                self.assertEqual(stored["authenticated_listing"]["models"], ["gpt-native"])
                self.assertEqual(stored["authenticated_listing"]["site_user_fingerprint"], "b" * 12)
                self.assertTrue(stored["authenticated_listing"]["login_verified"])

                verified = inventory.read_bytes()
                close_window.return_value = False
                with self.assertRaisesRegex(browser.InventoryError, "未能安全关闭"):
                    collect(current_only=False, allow_login=True)
                self.assertEqual(inventory.read_bytes(), verified)
                close_window.return_value = True
                read.side_effect = None
                read.return_value = ["gpt-incomplete"]
                with self.assertRaisesRegex(browser.InventoryError, "缺少完整清单证据"):
                    collect(current_only=False, allow_login=True)
                authenticate.return_value = {**receipt, "verified": False}
                read.reset_mock()
                with self.assertRaisesRegex(browser.InventoryError, "未核验"):
                    collect(current_only=False, allow_login=True)
                read.assert_not_called()
                self.assertEqual(inventory.read_bytes(), verified)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell is required for the native catalog parser")
    def test_anyrouter_card_end_and_directory_evidence(self):
        fixture = r"""
        $ErrorActionPreference='Stop'
        Add-Type -AssemblyName UIAutomationClient
        Add-Type -AssemblyName UIAutomationTypes
        $tree = [Management.Automation.Language.Parser]::ParseFile($args[0], [ref]$null, [ref]$null)
        $fn = $tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $n.Name -eq 'Get-InventoryPageState' }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
        function Node($type, $name) {
            [pscustomobject]@{ Current = @{ Name=$name; ControlType=@{ProgrammaticName="ControlType.$type"} } }
        }
        function Sample($nodes) {
            $doc = [pscustomobject]@{ Children = $nodes }
            $doc | Add-Member ScriptMethod FindAll { param($scope, $condition) return $this.Children }
            try {
                $state = Get-InventoryPageState $doc 1
                @{ models=$state.Models; tables=$state.Tables.Count; rows=$state.Tables }
            } catch { @{error=$_.Exception.Message} }
        }
        $targetUri=[Uri]'https://anyrouter.top/pricing'
        $card = @((Node Text 'gpt-test'), (Node Button 'Copy model name'), (Node ListItem 'Endpoints'))
        $header = Node Text 'Enabled models: 1'
        $protocol = Node Text 'openai, anthropic'
        $text = @((Node Text 'Examples include gpt-demo and claude-fiction.'))
        $result = @{
            eof = Sample (@($header) + $card + @($protocol))
            delimiter = Sample (@($header) + $card + @($protocol, (Node Group '')))
            missing = Sample (@($header) + $card)
            count = Sample (@((Node Text 'Enabled models: 2')) + $card + @($protocol))
            duplicates = Sample (@((Node Text 'Enabled models: 2')) + $card + @($protocol, (Node Group '')) + $card + @($protocol))
            empty = Sample @((Node Text 'Enabled models: 0'))
            arbitrary = Sample $text
            missing_header = Sample ($card + @($protocol))
        }
        $targetUri=[Uri]'https://example.invalid/catalog'
        $result.other_site = Sample $text
        ConvertTo-Json -InputObject $result -Depth 9 -Compress
        """
        with tempfile.TemporaryDirectory() as directory:
            runner = Path(directory) / "catalog-test.ps1"
            runner.write_text(fixture, encoding="utf-8-sig")
            source = Path(browser.__file__).with_name("chrome_current_inventory.ps1")
            result = subprocess.run(["pwsh", "-NoProfile", "-File", str(runner), str(source)],
                                    capture_output=True, text=True, check=True, timeout=12)
        samples = json.loads(result.stdout)
        self.assertEqual(samples["eof"], samples["delimiter"])
        self.assertEqual(samples["eof"]["models"], ["gpt-test"])
        self.assertEqual(samples["eof"]["rows"][0][1][1]["text"], "openai, anthropic")
        for invalid in ("missing", "count", "duplicates"):
            self.assertEqual(samples[invalid].get("error"), "incomplete_cards", invalid)
        self.assertEqual((samples["empty"]["models"], samples["empty"]["tables"]), ([], 1))
        for invalid in ("arbitrary", "missing_header"):
            self.assertEqual((samples[invalid]["models"], samples[invalid]["tables"]), ([], 0))
        self.assertEqual(samples["other_site"]["models"], ["gpt-demo", "claude-fiction"])
