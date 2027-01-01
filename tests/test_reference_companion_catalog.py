import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import checkin_bridge as bridge


class CompanionCatalogTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_login_only_challenge_pauses_without_turnstile_click(self):
        script = r"""
$ErrorActionPreference='Stop'
$tree=[Management.Automation.Language.Parser]::ParseFile($env:CPA_LOGIN_TEST_HELPER,[ref]$null,[ref]$null)
foreach($name in 'Test-CheckinGithubLoginEntry','Wait-AccountManualVerification','Invoke-AccountTurnstileSweep'){
    $node=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if($node){ . ([ScriptBlock]::Create($node.Extent.Text)) }
}
$LoginOnly=$true
$Script:clicks=0
function Get-AccountWafFailure { return @{stage='challenge'} }
function SHandle($window) { return 4321 }
function Test-OwnedSiteWindow($window) { return $true }
function WindowAddress($window) { return 'https://fixture.invalid/login' }
function Invoke-CheckinHumanVerificationClick { $Script:clicks++; throw 'human verification click was called' }
$result=Wait-AccountManualVerification 'fixture' 'account' 'login'
if($result.stage -ne 'challenge' -or $result.causeStage -ne 'challenge' -or -not $result.windowRetained){throw 'login-only challenge did not pause the site'}
if(Get-Command Invoke-AccountTurnstileSweep -ErrorAction SilentlyContinue){Invoke-AccountTurnstileSweep 'fixture' 'account' 'login'}
if($Script:clicks -ne 0){throw 'login-only challenge attempted a Turnstile click'}
"""
        root = Path(bridge.__file__).parent
        for relative in ("checkin-reference/agentrouter-checkin.ps1",
                         "checkin-omniai/agentrouter-checkin.ps1"):
            with self.subTest(helper=relative), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "challenge-pause.ps1"
                path.write_text(script, encoding="utf-8-sig")
                result = subprocess.run(
                    ["pwsh", "-NoProfile", "-File", str(path)], capture_output=True,
                    encoding="utf-8", timeout=20,
                    env={**os.environ, "CPA_LOGIN_TEST_HELPER": str(root / relative)},
                )
                self.assertEqual(result.returncode, 0, result.stderr)

        newapi = (root / "checkin-omniai" / "newapi-passkey.ps1").read_text(encoding="utf-8-sig")
        self.assertNotIn("Invoke-CheckinHumanVerificationClick", newapi)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_catalog_stops_on_observed_challenge_even_beside_a_same_origin_github_entry(self):
        helper = Path(bridge.__file__).parent / "checkin-reference" / "agentrouter-checkin.ps1"
        script = r"""
$ErrorActionPreference='Stop'
$tree=[Management.Automation.Language.Parser]::ParseFile($env:CPA_LOGIN_TEST_HELPER,[ref]$null,[ref]$null)
foreach($name in 'Test-CheckinGithubLoginEntry','Wait-AccountManualVerification','Invoke-AccountTurnstileSweep'){
    $node=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if(-not $node){throw "missing $name"}
    . ([ScriptBlock]::Create($node.Extent.Text))
}
$Cfg=@{Origin='https://fixture.invalid';LoginMethod='github'}
$CheckinBrowserLabels=@{Github='Continue with GitHub'}
$Site='fixture';$Script:address='https://fixture.invalid/login';$Script:githubVisible=$true;$Script:clicks=0
function WindowAddress($window) { return $Script:address }
function Test-CheckinConfiguredUrl($address,$origin,$path,[switch]$Prefix) {
    return ([Uri]$address).GetLeftPart([UriPartial]::Authority) -eq $origin
}
function FindAll($window,$label) { if($Script:githubVisible -and $label -eq $CheckinBrowserLabels.Github){return @('github-entry')}; return @() }
function Get-AccountWafFailure { if($Script:challenge){return @{stage='challenge'}} }
function SHandle($window) { return 4321 }
function Test-OwnedSiteWindow($window) { return $true }
function Invoke-CheckinHumanVerificationClick { $Script:clicks++; return $true }
function Write-Log($event,$data) {}
$LoginOnly=$true
$result=Wait-AccountManualVerification 'fixture' 'account' 'login'
if($result.active){throw 'ordinary GitHub entry was treated as a challenge'}
$Script:challenge=$true
$result=Wait-AccountManualVerification 'fixture' 'account' 'login'
if(-not $result.active -or $result.stage -ne 'challenge'){throw 'explicit challenge ignored beside an OAuth entry'}
Invoke-AccountTurnstileSweep 'fixture' 'account' 'login'
if($Script:clicks -ne 0){throw 'login-only mode attempted to click Turnstile'}
$LoginOnly=$false
$result=Wait-AccountManualVerification 'fixture' 'account' 'login'
if($result.active){throw 'optional GitHub entry blocked the normal login flow'}
Invoke-AccountTurnstileSweep 'fixture' 'account' 'login'
if($Script:clicks -ne 0){throw 'optional Turnstile was clicked before OAuth'}
$Script:githubVisible=$false;$LoginOnly=$true
$result=Wait-AccountManualVerification 'fixture' 'account' 'login'
if(-not $result.active -or $result.stage -ne 'challenge'){throw 'actual challenge without a GitHub entry did not pause'}
$Script:githubVisible=$true;$Script:address='https://other.invalid/login'
$result=Wait-AccountManualVerification 'fixture' 'account' 'login'
if(-not $result.active -or $result.stage -ne 'challenge'){throw 'foreign-origin GitHub label was accepted'}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "github-login-entry.ps1"
            path.write_text(script, encoding="utf-8-sig")
            result = subprocess.run(["pwsh", "-NoProfile", "-File", str(path)], capture_output=True,
                                    encoding="utf-8", timeout=20,
                                    env={**os.environ, "CPA_LOGIN_TEST_HELPER": str(helper)})
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_newapi_login_only_uses_the_normal_profile_incognito_when_an_incognito_browser_is_open(self):
        helper = Path(bridge.__file__).parent / "checkin-omniai" / "agentrouter-checkin.ps1"
        script = r"""
$ErrorActionPreference='Stop'
$tree=[Management.Automation.Language.Parser]::ParseFile($env:CPA_LOGIN_TEST_HELPER,[ref]$null,[ref]$null)
foreach($name in 'Get-CheckinCatalogBrowserArguments','Test-CheckinBrowserInUse'){
    $node=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if(-not $node){throw "missing $name"}
    . ([ScriptBlock]::Create($node.Extent.Text))
}
$Site='newapi';$LoginOnly=$true;$PreserveExistingBrowser=$true;$ProfileDir='Profile 1'
$RuntimeConfig=@{browserUserDataDir=''};$Script:NewApiCatalogUserDataDir=''
$args=@(Get-CheckinCatalogBrowserArguments)
$userData=@($args|Where-Object {$_ -like '--user-data-dir=*'})
if($userData.Count -ne 0){throw 'NewAPI login invented a blank temporary Chrome profile instead of using the normal profile'}
if($args -notcontains '--profile-directory=Profile 1'){throw 'NewAPI login did not use the configured normal Chrome profile'}
$Script:fakeWindows=@('incognito-window')
function ChromeWins {return $Script:fakeWindows}
function FindAll($window,$badge){return @('badge')}
function Write-Log($event,$data){}
if(Test-CheckinBrowserInUse){throw 'normal-profile NewAPI incognito login was unnecessarily blocked by a preserved user browser'}
$Site='omniai';$Script:NewApiCatalogUserDataDir=''
if(Test-CheckinBrowserInUse){throw 'another login-only site was unnecessarily blocked by an existing incognito window'}
$LoginOnly=$false
if(-not (Test-CheckinBrowserInUse)){throw 'non-login operations must keep the existing browser guard'}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "newapi-profile.ps1"
            path.write_text(script, encoding="utf-8-sig")
            result = subprocess.run(["pwsh", "-NoProfile", "-File", str(path)], capture_output=True,
                                    encoding="utf-8", timeout=20,
                                    env={**os.environ, "CPA_LOGIN_TEST_HELPER": str(helper)})
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_omniai_login_stops_after_one_identity_rejection(self):
        helper = Path(bridge.__file__).parent / "checkin-omniai" / "omniai-checkin.ps1"
        script = r"""
$ErrorActionPreference = 'Stop'
. $env:CPA_OMNIAI_TEST_HELPER
$Cfg = @{Origin='https://sub.omniai.cc'}
$Site = 'omniai'; $Root = ''
function Test-Budget {
    $Script:checks++
    if ($Script:checks -gt 1) { throw 'identity rejection retried' }
    return $true
}
function Resolve-AccountWindow { return 'fixture' }
function Get-CheckinPageFailure {
    param($window, [switch]$ObserveVerification)
    if (-not $ObserveVerification) { throw 'interactive challenge handler called' }
    return $null
}
function WindowAddress($window) { return 'https://sub.omniai.cc/dashboard' }
function Test-CheckinSitePageUrl { return $false }
function Test-CheckinConfiguredUrl { return $true }
function Confirm-SavedPasswordLoginSubmission { return $true }
function Invoke-ChatflowsPageScript {
    $Script:reads++
    return @{apiVerified=$false; httpStatus=$Script:status; error='read_failed'}
}
$cases = @{401='authentication_error';402='quota';403='permission_denied';429='rate_limited';0='identity_read_failed'}
foreach ($code in $cases.Keys) {
    $Script:status=$code; $Script:reads=0; $Script:checks=0
    $result = Invoke-OmniAiCheckin 'fixture' 'fixture@example.invalid' -LoginOnly
    if ($Script:reads -ne 1 -or $result.stage -ne $cases[$code] -or $result.ok -or $result.verified) {
        throw "incorrect identity rejection result for $code"
    }
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "omni-rejection.ps1"
            path.write_text(script, encoding="utf-8-sig")
            result = subprocess.run(["pwsh", "-NoProfile", "-File", str(path)], capture_output=True,
                                    encoding="utf-8", timeout=20,
                                    env={**os.environ, "CPA_OMNIAI_TEST_HELPER": str(helper)})
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_runtime_files_match_the_declared_hashes(self):
        directory = Path(bridge.__file__).parent / "checkin-omniai"
        for name, digest in bridge.OMNIAI_COMPANION_RELEASE.items():
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_complete_catalog_closes_only_its_owned_single_tab(self):
        helper = Path(bridge.__file__).parent / "checkin-omniai" / "agentrouter-checkin.ps1"
        script = r"""
$ErrorActionPreference='Stop'
$tree=[Management.Automation.Language.Parser]::ParseFile($env:CPA_LOGIN_TEST_HELPER,[ref]$null,[ref]$null)
$node=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Do-OneAccount'},$true)
. ([ScriptBlock]::Create($node.Extent.Text))
$LoginOnly=$true; $KeepWindows=$true; $PreserveExistingBrowser=$true
$Script:OwnedPrimaryHandle=123
$Cfg=@{BrowserAdapter=@{Handler='fixture'}}
function Open-IncognitoWindow {return 'owned'}
function Invoke-CpaNewApiNativePasskey {return @{ok=$true;verified=$true;stage='login_only'}}
function Invoke-OmniAiCheckin {return @{ok=$true;verified=$true;stage='login_only'}}
function WindowAddress {return 'https://fixture.invalid/'}
function SHandle($window) {return 123}
function Test-OwnedSiteWindow {return $Script:sameOrigin}
function AllDesc {
    for($i=0;$i -lt $Script:tabCount;$i++){
        [pscustomobject]@{Current=[pscustomobject]@{ControlType=[pscustomobject]@{ProgrammaticName='ControlType.TabItem'}}}
    }
}
function Close-OurWindow {$Script:closed++;return $true}
function Write-Log {}
foreach($siteName in 'newapi','omniai'){
    $Site=$siteName; $SavedPasswordSite=$siteName -eq 'omniai'
    foreach($tabCount in 1,2){
        foreach($sameOrigin in $true,$false){
            $Script:tabCount=$tabCount;$Script:sameOrigin=$sameOrigin;$Script:closed=0
            $result=Do-OneAccount 'selected-fixture' 'unused-fixture'
            $expected=[int]($tabCount -eq 1 -and $sameOrigin)
            if($Script:closed -ne $expected -or -not $result.verified){throw 'incorrect window cleanup'}
        }
    }
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "owned-window.ps1"
            path.write_text(script, encoding="utf-8-sig")
            result = subprocess.run(["pwsh", "-NoProfile", "-File", str(path)], capture_output=True,
                                    encoding="utf-8", timeout=20,
                                    env={**os.environ, "CPA_LOGIN_TEST_HELPER": str(helper)})
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_omniai_sanitizes_catalog_failure_and_deduplicates_valid_models(self):
        raw = {"catalogStage": "forbidden", "catalogUrl": bridge.OMNIAI_CATALOG_PATH,
               "catalogComplete": True, "catalogModels": ["gpt-fixture"]}
        self.assertEqual(bridge._omniai_catalog_receipt(raw)["catalog_models"], [])
        raw.update(catalogStage="complete", catalogModels=["gpt-fixture", "gpt-fixture", "claude-fixture"])
        self.assertEqual(bridge._omniai_catalog_receipt(raw)["catalog_models"], ["gpt-fixture", "claude-fixture"])
        raw["catalogUrl"] = bridge.OMNIAI_CATALOG_PATH + "?untrusted=yes"
        self.assertFalse(bridge._omniai_catalog_receipt(raw)["catalog_complete"])

    def test_newapi_pricing_strips_extra_fields_and_retains_blank_row(self):
        event = {"catalogStage": "complete", "catalogUrl": bridge.NEWAPI_CATALOG_PATH,
                 "catalogPricing": {"success": True, "supported_endpoint": {"example": "not transferred"},
                                    "auth": "fixture-private", "data": [
                                        {"model_name": "gpt-fixture", "supported_endpoint_types": ["openai"],
                                         "key": "fixture-private"},
                                        {"model_name": "", "supported_endpoint_types": []},
                                    ]}}
        receipt = bridge._newapi_catalog_receipt(event)
        self.assertTrue(receipt["catalog_complete"])
        self.assertEqual(receipt["catalog_pricing"]["data"][1]["model_name"], "")
        self.assertNotIn("fixture-private", json.dumps(receipt))

    def test_newapi_preserves_incomplete_status_before_stripping_metadata(self):
        base = {"success": True, "supported_endpoint": {}, "data": [
            {"model_name": "gpt-fixture", "supported_endpoint_types": ["openai"]}]}
        event = {"catalogStage": "complete", "catalogUrl": bridge.NEWAPI_CATALOG_PATH}
        for fields in ({"total": 2}, {"hasMore": True}, {"pageInfo": {"hasNextPage": True}},
                       {"meta": {"pagination": {"nextToken": "fixture-private"}}},
                       {"page": 2, "total_pages": 2}):
            with self.subTest(fields=fields):
                receipt = bridge._newapi_catalog_receipt({**event, "catalogPricing": {**base, **fields}})
                self.assertFalse(receipt["catalog_complete"])
                self.assertIsNone(receipt["catalog_pricing"])
                self.assertNotIn("fixture-private", json.dumps(receipt))

    def test_newapi_rejects_a_different_origin_before_running_the_bridge(self):
        with self.assertRaisesRegex(ValueError, "NewAPI"):
            bridge.login_native_passkey_for_host("fixture.invalid", ".", account="fixture")

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_browser_read_contracts(self):
        directory = Path(bridge.__file__).parent / "checkin-omniai"
        paths = (("omniai-checkin.ps1", "OmniAiLoginInventoryJs"),
                 ("newapi-passkey.ps1", "CpaNewApiIdentity"))
        bodies = []
        for filename, name in paths:
            source = (directory / filename).read_text(encoding="utf-8-sig")
            body = re.search(rf"\$Script:{name} = @'\n(.*?)\n'@", source, re.DOTALL)
            self.assertIsNotNone(body, name)
            bodies.append(body[1])

        program = r"""
const A = Object.getPrototypeOf(async function(){}).constructor;
const assert = require('node:assert/strict');
const input = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
async function run(body, origin, identity, pricing, options = {}) {
    const calls = [];
    const fetch = async (url, arg) => {
        calls.push(new URL(url).pathname);
        assert.equal(new URL(url).origin, origin);
        assert.equal(arg.method, 'GET');
        assert.equal(arg.redirect, 'error');
        const value = calls.length === 1 ? identity : pricing;
        const status = calls.length === 1 ? 200 : options.priceStatus || 200;
        return {ok:status === 200,status,json:async () => value};
    };
    const mode = origin.includes('omniai') ? 'omniai' : 'newapi';
    const runtime = new A('__checkinSite','__chatflowsExpectedEmail','location','localStorage','fetch',body);
    const got = await runtime({Origin:origin,Api:{UserSelf:'/api/v1/auth/me'}},
        'fixture@example.invalid', new URL(origin+'/pricing'),
        {getItem:(key) => key === 'user' ? '{"id":123}' : 'synthetic-browser-session'}, fetch);
    assert.equal(calls[0], mode === 'omniai' ? '/api/v1/auth/me' : '/api/user/self');
    assert.ok(!JSON.stringify(got).includes('synthetic-browser-session'));
    return {got,calls};
}
(async () => {
    const [omni, newapi] = input;
    const id = {id:123,email:'fixture@example.invalid'};
    const omniOrigin = 'https://sub.omniai.cc';
    const nativeOrigin = 'https://newapi.chiangma.com';
    const channels = {code:0,data:[{sections:[{supported_models:[{model:'gpt-fixture'}]}]}]};
    const validOmni = await run(omni,omniOrigin,{code:0,data:id},channels);
    assert.deepEqual(validOmni.got.catalogModels,['gpt-fixture']);
    assert.equal(validOmni.got.catalogComplete,true);
    assert.deepEqual(validOmni.calls,['/api/v1/auth/me','/api/v1/channels/available']);
    const wrongOmni = await run(omni,omniOrigin,{code:0,data:{...id,email:'other@example.invalid'}},channels);
    assert.equal(wrongOmni.got.error,'wrong_account');
    assert.equal(wrongOmni.calls.length,1);
    const deniedOmni = await run(omni,omniOrigin,{code:0,data:id},channels,{priceStatus:403});
    assert.equal(deniedOmni.got.catalogComplete,false);
    assert.equal(deniedOmni.got.catalogStage,'forbidden');
    const validNative = await run(newapi,nativeOrigin,{success:true,data:id});
    assert.deepEqual(validNative.got,{stage:'identity_verified',userId:'123'});
    assert.deepEqual(validNative.calls,['/api/user/self']);
    const wrongNative = await run(newapi,nativeOrigin,{success:true,data:{...id,email:'other@example.invalid'}});
    assert.equal(wrongNative.got.stage,'wrong_account');
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        result = subprocess.run(
            ["node", "-e", program], input=json.dumps(bodies), capture_output=True,
            encoding="utf-8", timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
