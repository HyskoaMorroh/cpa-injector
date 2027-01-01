"""Exercise screenshot-equivalent pricing tables through both Chrome collectors."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

import browser_inventory as browser


EXPECTED = [
    {"name": "gpt-6.2-sol", "endpoint_types": ["openai"], "available": True},
    {"name": "deepseek-v4.1-flash", "endpoint_types": ["openai", "anthropic"], "available": True},
    {"name": "gemini-4-carbon", "endpoint_types": ["gemini", "openai"], "available": None},
    {"name": "gemini-4-neon", "endpoint_types": ["gemini", "openai"], "available": None},
    {"name": "gpt-disabled", "endpoint_types": ["openai"], "available": False},
]


@unittest.skipUnless(os.name == "nt", "native Chrome reader uses Windows UI automation")
class NativeLoginAddressTests(unittest.TestCase):
    def test_startup_wait_and_same_origin_login_redirect(self):
        script = Path(__file__).resolve().parents[1] / "chrome_current_inventory.ps1"
        command = r"""
$ErrorActionPreference='Stop'
$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($env:CPA_NATIVE_ADDRESS_TEST_SCRIPT,[ref]$null,[ref]$errors)
if($errors.Count){throw 'Native script did not parse'}
foreach($name in @('Test-CpaNativeStartupAddress','Test-CpaNativeLoginAddress')){
    $fn=$ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name},$true)
    if(-not $fn){throw 'Native address function missing'}
    . ([scriptblock]::Create($fn.Extent.Text))
}
$marker='C:\Temp\cpa-models-fixture.html'
foreach($value in @($marker,'C:/Temp/cpa-models-fixture.html','file/C:/Temp/cpa-models-fixture.html','about:blank','chrome://newtab/','')){
    if(-not (Test-CpaNativeStartupAddress $value $marker)){throw 'Owned window did not wait for navigation'}
}
foreach($value in @('https://fixture.invalid/login','https://other.invalid/sign-in','C:/Temp/another-file.html')){
    if(Test-CpaNativeStartupAddress $value $marker){throw 'Unrelated address was treated as the owned marker'}
}
$login=[Uri]'https://fixture.invalid/login'
if(-not (Test-CpaNativeLoginAddress ([Uri]'https://fixture.invalid/sign-in?redirect=%2Fpricing') $login)){throw 'Same-origin sign-in alias not recognized'}
foreach($value in @('https://other.invalid/sign-in','http://fixture.invalid/sign-in','https://fixture.invalid:8443/sign-in','https://fixture.invalid/pricing')){
    if(Test-CpaNativeLoginAddress ([Uri]$value) $login){throw 'An unrelated origin or route was accepted'}
}
"""
        result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
                                env={**os.environ, "CPA_NATIVE_ADDRESS_TEST_SCRIPT": str(script)},
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)


class EndpointDirectoryTests(unittest.TestCase):
    def setUp(self):
        title = "cpa-endpoint-table-" + uuid4().hex
        self.title = title

        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.path == "/models":
                    body = b'{"data":[{"id":"gpt-api-decoy"}]}'
                    content_type = "application/json"
                elif self.path == "/pricing":
                    body = ("""<!DOCTYPE html><meta charset="utf-8"><title>TITLE</title>
                        <p>Unrelated gpt-footer-decoy</p>
                        <table><thead><tr><th></th><th>Supported Endpoint Types</th><th>Model Name</th><th>Available</th>
                        </tr></thead><tbody></tbody></table><button aria-label="Next" id="next">Next</button>
                        <script>
                        const records = RECORDS;
                        function show(rows) {
                            const tbody = document.querySelector('tbody');
                            tbody.replaceChildren();
                            for (const {name, endpoint_types, available} of rows) {
                                const row = tbody.insertRow();
                                row.insertCell().innerHTML = '<input type="checkbox">';
                                const ep = row.insertCell();
                                for (const type of endpoint_types) {
                                    const tag = document.createElement('span');
                                    tag.textContent = type;
                                    ep.appendChild(tag);
                                }
                                row.insertCell().innerHTML = '<svg aria-hidden="true"></svg>' + name;
                                row.insertCell().innerHTML = available === true ? '<svg role="img" aria-label="Available" width="14" height="14"><title>Available</title><path d="M1 7l3 4 8-9"/></svg>' : available === false ? 'Unavailable' : '';
                            }
                        }
                        show(records.slice(0,2));
                        next.onclick = () => { show(records.slice(2)); next.disabled = true; };
                        fetch('/models');
                        </script>""".replace("TITLE", title).replace("RECORDS", json.dumps(EXPECTED))).encode()
                    content_type = "text/html; charset=utf-8"
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.host = "127.0.0.1:" + str(server.server_port)
        self.target = "http://" + self.host + "/pricing"

    def test_chrome_dom_protocols_and_storage(self):
        evidence = {}
        with patch("site_inventory.probe_only", return_value=False):
            names = browser.capture_site(self.host, page_url=self.target, evidence=evidence, wait_ms=50)
        self.assertEqual(evidence.get("endpoint_rows"), EXPECTED)
        self.assertEqual(names, [row["name"] for row in EXPECTED[:4]])
        inventory = {}
        sections = ["codex-api-key", "openai-compatibility", "claude-api-key", "gemini-api-key"]
        browser.record_browser_listing(inventory, self.host, self.target, names, sections,
                                       endpoint_rows=evidence["endpoint_rows"], complete=evidence.get("complete") is True,
                                       page_count=evidence.get("page_count"))
        directory = inventory[self.host]
        self.assertEqual(directory["site"]["public_listing"]["endpoint_rows"], EXPECTED)
        self.assertEqual(directory["site"]["public_listing"]["models"], names)
        self.assertEqual(directory["openai-compatibility"]["models"],
                         ["gpt-6.2-sol", "gemini-4-carbon", "gemini-4-neon"])
        self.assertEqual(directory["claude-api-key"]["models"], [names[1]])
        self.assertEqual(directory["gemini-api-key"]["models"], names[2:])
        self.assertEqual(directory["codex-api-key"]["models"], names[:1])

    def test_weaker_evidence_cannot_silently_replace_rows(self):
        identities = {"complete": True, "page_count": 1}
        cases = (
            {**identities},
            {**identities, "website_session": True, "login_verified": True,
             "account_fingerprint": "a" * 12, "site_user_fingerprint": "c" * 12},
            {**identities, "account_binding": "b" * 64},
        )
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                inventory = {}
                names = [row["name"] for row in EXPECTED if row["available"] is not False]
                browser.record_browser_listing(inventory, self.host, self.target, names, endpoint_rows=EXPECTED, **kwargs)
                browser.record_browser_listing(inventory, self.host, self.target, names, **kwargs)
                original = json.dumps(inventory, sort_keys=True)
                with self.assertRaisesRegex(browser.InventoryError, "已保留原协议表"):
                    browser.record_browser_listing(inventory, self.host, self.target, ["gpt-decoy"], **kwargs)
                self.assertEqual(json.dumps(inventory, sort_keys=True), original)
                browser.record_browser_listing(inventory, self.host, self.target, names[:1], endpoint_rows=EXPECTED[:1],
                                               **kwargs)
                self.assertNotIn(names[1], json.dumps(inventory))

    def test_verified_rep_or_catalog_change_uses_only_the_current_receipt(self):
        session = {"website_session": True, "login_verified": True, "account_fingerprint": "a" * 12,
                   "site_user_fingerprint": "b" * 12, "complete": True, "page_count": 1}
        names = [row["name"] for row in EXPECTED if row["available"] is not False]
        cases = ((self.target, {"account_fingerprint": "d" * 12}),
                 (self.target, {"site_user_fingerprint": "e" * 12}),
                 (self.target + "/other", {}),
                 (self.target + "?group=member", {}),
                 (self.target + "#/member", {}))
        for url, change in cases:
            for rows in (None, EXPECTED, []):
                with self.subTest(url=url, change=change, rows=rows is not None):
                    inventory = {}
                    browser.record_browser_listing(inventory, self.host, self.target, names,
                                                   endpoint_rows=EXPECTED, generation_scope="site", **session)
                    current = dict(session, **change)
                    browser.record_browser_listing(inventory, self.host, url, [] if rows == [] else names,
                                                   endpoint_rows=rows, **current)
                    record = inventory[self.host]["site"]["authenticated_listing"]
                    self.assertEqual(record["source"], url)
                    self.assertEqual(record["account_fingerprint"], current["account_fingerprint"])
                    self.assertEqual(record["site_user_fingerprint"], current["site_user_fingerprint"])
                    self.assertNotIn("generation_scope", record)
                    self.assertEqual(record.get("endpoint_rows"), rows)
                    self.assertEqual(record["models"], [] if rows == [] else names)

    def test_same_directory_refresh_keeps_protocol_rows_with_current_receipt(self):
        names = [row["name"] for row in EXPECTED if row["available"] is not False]
        binding = "b" * 64
        for slot, scope in (("public_listing", {}), ("browser_model_lists", {"account_binding": binding}),
                            ("authenticated_listing", {"website_session": True, "login_verified": True,
                             "account_fingerprint": "a" * 12, "site_user_fingerprint": "b" * 12})):
            with self.subTest(slot=slot):
                inventory = {}
                sections = ["claude-api-key"]
                with patch.object(browser.time, "strftime", return_value="2026-12-04T11:00:00+0800"):
                    browser.record_browser_listing(inventory, self.host, self.target, names, sections, complete=True,
                                                   page_count=1, endpoint_rows=EXPECTED, **scope)
                with patch.object(browser.time, "strftime", return_value="2026-12-05T11:00:00+0800"):
                    browser.record_browser_listing(inventory, self.host, self.target, names, sections, complete=True,
                                                   page_count=2, **scope)
                record = inventory[self.host]["site"][slot]
                if slot == "browser_model_lists":
                    record = record[binding]
                self.assertEqual((record["page_count"], record["fetched_at"]), (2, "2026-12-05T11:00:00+0800"))
                self.assertEqual(record["endpoint_rows"], EXPECTED)
                self.assertIs(record["endpoint_rows_inherited"], True)
                self.assertEqual(record["endpoint_rows_fetched_at"], "2026-12-04T11:00:00+0800")
                if slot == "public_listing":
                    self.assertEqual(inventory[self.host]["claude-api-key"]["models"], [names[1]])
                browser.record_browser_listing(inventory, self.host, self.target + "/new", names, sections,
                                               complete=True, page_count=1, **scope)
                record = inventory[self.host]["site"][slot]
                if slot == "browser_model_lists":
                    record = record[binding]
                self.assertNotIn("endpoint_rows", record)
                self.assertTrue(record["source"].endswith("/new"))

    def test_incomplete_or_inconsistent_old_rows_are_not_certified_by_new_plain_text(self):
        proof = dict(website_session=True, complete=True, login_verified=True, page_count=1,
                     account_fingerprint="a" * 12, site_user_fingerprint="b" * 12)
        names = [row["name"] for row in EXPECTED if row["available"] is not False]
        for stale in ({"complete": False}, {"page_count": 0}, {"endpoint_rows": EXPECTED[:1]},
                      {"endpoint_rows": [{"name": names[0]}]}, {"models": [None]}):
            with self.subTest(stale=stale):
                inventory = {}
                browser.record_browser_listing(inventory, self.host, self.target, names, endpoint_rows=EXPECTED,
                                               generation_scope="site", **proof)
                inventory[self.host]["site"]["authenticated_listing"].update(stale)
                browser.record_browser_listing(inventory, self.host, self.target, names, **proof)
                new = inventory[self.host]["site"]["authenticated_listing"]
                self.assertEqual(new["models"], names)
                self.assertNotIn("endpoint_rows", new)
                self.assertNotIn("generation_scope", new)

    @unittest.skipUnless(os.name == "nt", "requires Windows Chrome accessibility")
    def test_native_chrome_table_and_pagination(self):
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            chrome = pw.chromium.launch(executable_path=browser._chrome(), headless=False,
                                        args=["--force-renderer-accessibility"], chromium_sandbox=True)
            try:
                page = chrome.new_page()
                page.goto(self.target)
                page.bring_to_front()
                helper = Path(browser.__file__).with_name("chrome_current_inventory.ps1")
                run = subprocess.run(["pwsh", "-NoProfile", "-File", str(helper), "-Url", self.target,
                                      "-WindowTitle", self.title, "-TimeoutSec", "10"], capture_output=True,
                                     text=True, encoding="utf8", timeout=30)
                self.assertEqual(run.returncode, 0, (run.stdout, run.stderr))
                payload = json.loads(run.stdout.strip().splitlines()[-1])
                self.assertEqual(browser._directory_rows(payload.get("directory_tables")), EXPECTED)
            finally:
                chrome.close()
