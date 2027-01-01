"""Ordinary Hollow sign-in, full-site criteria and LinkAI's unverified route."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import browser_inventory as bi
import checkin_bridge as bridge
import site_inventory as inv


ROOT = Path(bi.__file__).parent
HOST, PAGE, LOGIN = "hollowapi.cv", "https://hollowapi.cv/pricing", "https://hollowapi.cv/sign-in"


class AddedCatalogTests(unittest.TestCase):
    def test_built_in_routes_are_usable_without_external_recipes(self):
        sites = bridge.reference_sites(ROOT / "checkin-reference")
        self.assertEqual(sites[HOST]["login_url"], LOGIN)
        self.assertEqual(sites["token.cdn01.us"]["login_url"], "https://token.cdn01.us/login")
        self.assertEqual(sites[HOST]["login_method"], "saved_password")
        routes = json.loads((ROOT / "browser_sites.json").read_text(encoding="utf-8-sig"))
        self.assertEqual(routes[HOST]["page"], PAGE)
        self.assertTrue(routes[HOST]["login_required"])
        self.assertEqual(routes["token.cdn01.us"]["platform_type"], "unverified")
        self.assertTrue(inv.declared_probe_only("token.cdn01.us", ROOT / "browser_sites.json", for_website_login=True))
        self.assertFalse(inv.declared_probe_only(HOST, ROOT / "browser_sites.json", for_website_login=True))

    def test_external_manifest_not_expanded(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "sites.json"
            f.write_text('{"Sites":{}}', encoding="utf8")
            self.assertNotIn(HOST, bridge.reference_sites(Path(tmp)))

    def test_explicit_consent_is_required_before_account_selection(self):
        for url, login, agree in ((PAGE, LOGIN, False), (PAGE+"?other", LOGIN, True),
                                  (PAGE, LOGIN+"/other", True), (PAGE, LOGIN, 1)):
            with self.subTest(url=url, login=login, agree=agree), patch.object(bridge, "reference_account_for_host") as choose:
                with self.assertRaises(bi.InventoryError):
                    bi._read_saved_password_catalog(HOST, url, login, ROOT, {}, accept_hollow_terms_once=agree)
                choose.assert_not_called()

    def test_consent_cannot_cover_batch_public_or_different_login(self):
        with patch.object(bi, "_current_chrome_models") as chrome:
            for host, auth, login in ((HOST, False, True), ("ccll.xyz", True, True), (HOST, True, False)):
                with self.subTest(host=host, auth=auth, login=login), self.assertRaises(bi.InventoryError):
                    bi.collect_logged_in_site(host, ROOT / "browser_sites.json", ROOT / "unused-test.json",
                                              current_only=False, allow_login=login, require_authenticated=auth,
                                              accept_hollow_terms_once=True)
            chrome.assert_not_called()

    def test_public_results_and_partial_cards_never_attest_identity(self):
        account = dict(origin="https://hollowapi.cv", account_fingerprint="a"*64,
                       site_id="hollowapi", account="fixture.invalid")
        good = dict(passwordSuggestionSelected=True, hollowTermsChecked=True, passwordSubmitted=True,
                    catalog_url=PAGE, page_count=1, complete=True, account_identity_verified=True,
                    expected_model_count=1, endpoint_rows=[dict(name="model-a",endpoint_types=["openai"])])
        for bad in ({}, {"passwordSubmitted": False}, {"passwordSuggestionSelected": False},
                    {"account_identity_verified": False}, {"complete": False}, {"page_count": 0},
                    {"hollowTermsChecked": False}, {"endpoint_rows": []}, {"expected_model_count": 2},
                    {"catalog_url": "https://example.invalid/pricing"}):
            def capture(*args, **kw):
                self.assertIs(kw["accept_hollow_terms_once"], True)
                kw["evidence"].update({**good, **bad})
                return ["model-a"]
            evidence = {}
            with self.subTest(bad=bad), patch.object(bridge,"reference_account_for_host",return_value=account), \
                    patch.object(bi, "_current_chrome_models",side_effect=capture) as chrome:
                def collect():
                    return bi._read_saved_password_catalog(HOST, PAGE, LOGIN, ROOT, evidence,
                                                          accept_hollow_terms_once=True)
                if bad:
                    with self.assertRaises(bi.InventoryError):
                        collect()
                    self.assertFalse(evidence.get("login_verified"))
                else:
                    self.assertEqual(collect(), ["model-a"])
                    self.assertTrue(evidence.get("login_verified"))
                chrome.assert_called_once()

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell is not available")
    def test_native_card_counts_controls_and_endpoints(self):
        fixture = r"""
$ErrorActionPreference="Stop"
$ast=[Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$null,[ref]$null)
foreach ($name in @('WinN','Get-CpaHollowCards','Test-CpaHollowIdentity')) {
    $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Node($type, $name, $pressed=$true) {
    [pscustomobject]@{Current=@{Name=$name;ControlType=@{ProgrammaticName="ControlType.$type"};IsOffscreen=$false};Pressed=$pressed}
}
function Test-CpaHollowPressed($control) {return $control.Pressed}
$cards = @((Node Button 'All Groups'),(Node Button 'All Vendors 1'),(Node Text 'model-a'),
           (Node Text 'Vendor'),(Node Button 'Copy model name'),(Node Text 'Endpoints'),(Node Text 'openai'),
           (Node Text 'Status'),(Node Button 'Details'))
$full=Get-CpaHollowCards $cards 1
if ($full.Models.Count -ne 1 -or $full.Models[0] -cne 'model-a' -or $full.Tables[0][1][1].text -cne 'openai') {throw 'card layout'}
foreach($index in 0,1,4,5,6,8) {
    $bad=$cards.Clone()
    if ($index -le 1) { $bad[$index]=Node Button $bad[$index].Current.Name $false }
    else {$bad[$index]=Node Text ''}
    $fail=$false
    try { [void](Get-CpaHollowCards $bad 1) } catch { $fail=$true }
    if (-not $fail){throw "accepted incomplete card [$index]"}
}
$duplicate=$cards+$cards[2..8]
$fail=$false
try {[void](Get-CpaHollowCards $duplicate 1)} catch {$fail=$true}
if (-not $fail) {throw 'duplicate'}
function Desc($doc) {$doc}
if (-not (Test-CpaHollowIdentity @((Node Button 'fixture')) 'fixture')) {throw 'missing identity'}
if (Test-CpaHollowIdentity @((Node Button 'fixture.other')) 'fixture') {throw 'partial identity'}
if (Test-CpaHollowIdentity @((Node Button 'fixture'),(Node Button 'Sign in')) 'fixture') {throw 'login still present'}
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "native.ps1"
            path.write_text(fixture, encoding="utf-8")
            r = subprocess.run(["pwsh", "-NoProfile", "-File", str(path), str(ROOT/"chrome_current_inventory.ps1")],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr[-900:])
