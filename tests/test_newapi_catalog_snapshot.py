"""Offline 438-row browser payload and PowerShell receipt verification."""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest


HELPER = Path(__file__).resolve().parents[1] / "checkin-omniai" / "newapi-catalog.ps1"


class NewApiCatalogSnapshotTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_rendered_cards_require_all_pages_and_preserve_provider_spelling(self):
        source = HELPER.read_text(encoding="utf-8-sig")
        cards = re.search(r"\$Script:CpaNewApiCardsJs = @'\n(.*?)\n'@", source, re.DOTALL)[1]
        program = r"""
const assert=require('node:assert/strict');
const source=require('node:fs').readFileSync(0,'utf8');
const AsyncFunction=Object.getPrototypeOf(async function(){}).constructor;
const run=new AsyncFunction('document','profileBound','scalar',source+';return readVisibleCatalog();');
async function collect(total,english=false) {
    let page=1;
    const main={
        get innerText(){return english ? total+' models\nPage '+page+' of 2' : total+' 个模型\n第 '+page+' 页，共 2 页'},
        querySelectorAll(){return [{innerText:english?'Next page':'下一页',disabled:page===2,getAttribute:()=>null,click:()=>page++}]}
    };
    const groups=[['','gpt-image-2'],['DeepSeek-V4-Flash[free]','智谱/GLM-5.3']];
    const doc={querySelectorAll(){return groups[page-1].map(name=>({
        querySelector:()=>({textContent:name}),closest:()=>main,
        querySelectorAll:()=>[{childElementCount:0,textContent:'端点',parentElement:{innerText:'端点\nimage-generation, openai'}}]
    }))}};
    return run(doc,()=>true,s=>/^[a-z-]+$/.test(s));
}
(async()=>{
    for(const english of [false,true]){
        const result=await collect(4,english);
        assert.equal(result.pages,2);
        assert.deepEqual(result.rows,[['',[]],...['gpt-image-2','DeepSeek-V4-Flash[free]','智谱/GLM-5.3'].map(n=>[n,['image-generation','openai']])]);
    }
    assert.equal(await collect(5),null);
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        result = subprocess.run(["node", "-e", program], input=cards, encoding="utf-8",
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_browser_snapshot_has_complete_catalog_with_one_pricing_read(self):
        source = HELPER.read_text(encoding="utf-8-sig")
        bodies = {}
        for key in ("Start", "Chunk"):
            match = re.search(rf"\$Script:CpaNewApiSnapshot{key}Js = @'\n(.*?)\n'@", source, re.DOTALL)
            self.assertIsNotNone(match, key)
            bodies[key] = match[1]
        program = r"""
const A = Object.getPrototypeOf(async function(){}).constructor;
const assert = require('node:assert/strict');
const {createHash,webcrypto} = require('node:crypto');
const {gunzipSync} = require('node:zlib');
const bodies=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
Object.defineProperty(globalThis,'crypto',{value:webcrypto,configurable:true});
const compile = key => new A('__chatflowsExpectedEmail','__cpaSnapshotRequest',
    'document','location','localStorage','fetch',bodies[key]);
const initial=compile('Start'), chunk=compile('Chunk');
const site = 'https://newapi.chiangma.com';
const account='fixture-selected-account';
const params = {token:'fixture-random-marker',expectedId:'13'};
function scenario(mode='ok') {
    const document={}, calls=[];
    const rows=Array.from({length:438},(_,i)=>({
        model_name:i===120 ? ' ' : 'model-fixture-'+i,
        supported_endpoint_types:i%3 ? ['openai','anthropic'] : ['gemini'],
        secret:'ignored-fixture-field'
    }));
    const local={id:13};
    const location=new URL(site+'/pricing');
    const fetch = async (url, options) => {
        const next=new URL(url);
        assert.equal(next.origin,site);
        assert.equal(options.method,'GET');
        assert.equal(options.credentials,'same-origin');
        assert.equal(options.redirect,'error');
        assert.equal(options.headers['New-Api-User'],'13');
        calls.push(next.pathname);
        const status=next.pathname==='/api/pricing' && mode==='http_partial' ? 206 : 200;
        return {status,json:async ()=> next.pathname==='/api/user/self'
            ? {success:true,data:{id:13,username:mode==='wrong'?'different-account':account}}
            : {success:true,data:rows,supported_endpoint:{some:'opaque-value'},
               ...(mode==='partial' ? {pagination:{next:'more'}} : {}),
               ...(mode==='total' ? {total:439} : {}),
               ...(mode==='nested' ? {meta:{pagination:{nextToken:'fixture'}}} : {}),
               ...(mode==='graph' ? {pageInfo:{hasNextPage:true}} : {}),
               ...(mode==='more' ? {hasMore:true} : {}),
               ...(mode==='link' ? {links:{next:'fixture'}} : {}),
               ...(mode==='cursor' ? {nextCursor:'fixture'} : {}),
               ...(mode==='whole' ? {total:438,meta:{hasNextPage:false}} : {})}};
    };
    return {document,rows,calls,local,location,fetch,
        args:(request=params)=>[account,request,document,location,
            {getItem:()=>JSON.stringify(local)},fetch]};
}
(async ()=>{
    const f=scenario();
    const manifest=await initial(...f.args());
    assert.equal(manifest.catalogStage,'snapshot_ready');
    assert.equal(manifest.rowCount,438);
    assert.equal(manifest.userId,'13');
    assert.equal(Object.hasOwn(manifest,'catalogPricing'),false);
    assert.deepEqual(f.calls,['/api/user/self','/api/pricing']);
    const invalid=await chunk(...f.args({...params,offset:1}));
    assert.equal(invalid.stage,'transport_incomplete');
    const pieces=[];
    for(let offset=0;offset<manifest.wireLength;offset+=384){
        const part=await chunk(...f.args({...params,offset}));
        assert.equal(part.stage,'snapshot_chunk');
        assert.equal(part.offset,offset);
        assert.equal(part.token,params.token);
        assert.equal(part.userId,'13');
        assert.ok(part.bytes.length<=512);
        pieces.push(Buffer.from(part.bytes,'base64'));
    }
    const wire=Buffer.concat(pieces);
    assert.equal(wire.length,manifest.wireLength);
    assert.equal(createHash('sha256').update(wire).digest('hex'),manifest.hash);
    const decoded=manifest.encoding==='gzip'?gunzipSync(wire):wire;
    assert.equal(decoded.length,manifest.plainLength);
    const payload=JSON.parse(decoded);
    assert.equal(payload.rows.length,438);
    assert.deepEqual(payload.rows[120],['',[]]);
    assert.deepEqual(payload.rows[1],['model-fixture-1',['openai','anthropic']]);
    assert.equal(payload.flags,1);
    assert.ok(!decoded.includes('ignored-fixture-field')&&!decoded.includes('opaque-value'));
    const missing=await chunk(...f.args({...params,offset:0}));
    assert.equal(missing.stage,'transport_incomplete');
    assert.deepEqual(f.calls,['/api/user/self','/api/pricing']);
    assert.equal((await initial(...scenario('whole').args())).catalogStage,'snapshot_ready');
    for(const mode of ['partial','http_partial','wrong','total','nested','graph','more','link','cursor']){
        const bad=scenario(mode);
        const got=await initial(...bad.args());
        if(mode==='wrong'){
            assert.equal(got.stage,'wrong_account');
            assert.deepEqual(bad.calls,['/api/user/self']);
        }else{
            assert.equal(got.catalogStage,'unknown_response');
            assert.deepEqual(bad.calls,['/api/user/self','/api/pricing']);
        }
    }
    const changed=scenario();
    await initial(...changed.args());
    changed.local.id=14;
    const invalidated=await chunk(...changed.args({...params,offset:0}));
    assert.equal(invalidated.stage,'transport_incomplete');
    const wrongPage=scenario();
    wrongPage.location.pathname='/login';
    const blocked=await initial(...wrongPage.args());
    assert.equal(blocked.stage,'catalog_navigation');
    assert.deepEqual(wrongPage.calls,[]);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""
        command = ["node", "-e", program]
        result = subprocess.run(command, input=json.dumps(bodies), encoding="utf-8", capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_powershell_reader_rejects_missing_tampered_incomplete_or_foreign_chunks(self):
        rows = [[f"model-fixture-{index}", ["openai", "anthropic"]] for index in range(438)]
        rows[120] = ["", []]
        plain = json.dumps({"flags": 1, "rows": rows}, separators=(",", ":")).encode()
        for encoding, wire in (("gzip", gzip.compress(plain)), ("plain", plain)):
            compact = {
                "path": str(HELPER), "encoding": encoding,
                "wire": base64.b64encode(wire).decode(), "plaintext": len(plain),
                "sha": hashlib.sha256(wire).hexdigest(),
            }
            script = r"""
$ErrorActionPreference = 'Stop'
$fixture = (Get-Content -LiteralPath $env:CPA_NEWAUTH_TEST_JSON -Raw | ConvertFrom-Json -AsHashtable)
. $fixture.path
$Root = ''; $Site = 'newapi'
function Test-Budget {return $true}
function Test-OwnedSiteWindow($window) {return $true}
function Test-CheckinSitePageUrl($url,$page,$site,$root) {return $page -eq 'Pricing'}
function WindowAddress($window) {return 'https://newapi.chiangma.com/pricing'}
$Script:wire = [Convert]::FromBase64String($fixture.wire)
function Invoke-ChatflowsPageScript($window,$script,$account,$timeout,$readOnly) {
    if(-not $readOnly -or $account -cne 'selected-fixture'){throw 'unsafe invocation'}
    $arg = [regex]::Match($script,'^const __cpaSnapshotRequest=(.*?);').Groups[1].Value | ConvertFrom-Json -AsHashtable
    if(-not $arg.Contains('offset')){
        $Script:startCount++
        if ($arg.expectedId -cne '13') { throw 'wrong expected identity' }
        $announced = if($Script:mode -eq 'wrong_count'){437}else{438}
        return @{stage='identity_verified';catalogStage='snapshot_ready';catalogUrl='/api/pricing';userId='13'
            token=$arg.token;encoding=$fixture.encoding;hash=$fixture.sha;wireLength=$Script:wire.Length;
            plainLength=$fixture.plaintext;rowCount=$announced}
    }
    $start = [int]$arg.offset
    if ($Script:mode -eq 'missing' -and $start -eq 384) {return $null}
    $length = [Math]::Min(384,$Script:wire.Length-$start)
    $piece = [byte[]]::new($length)
    [Array]::Copy($Script:wire,$start,$piece,0,$length)
    if ($Script:mode -eq 'tamper' -and $start -eq 0) {$piece[0] = $piece[0] -bxor 1}
    $actual = if ($Script:mode -eq 'sequence' -and $start -eq 384){0}else{$start}
    $id = if ($Script:mode -eq 'different_user' -and $start -eq 384){'42'}else{'13'}
    return @{stage='snapshot_chunk';token=$arg.token;offset=$actual;userId=$id;
        bytes=[Convert]::ToBase64String($piece)}
}
foreach($mode in @('ok','missing','tamper','sequence','different_user','wrong_count')){
    $Script:mode = $mode
    $Script:startCount = 0
    $result = Invoke-CpaNewApiPricingSnapshot 'fixture-window' 'selected-fixture' -ExpectedUserId '13'
    if ($Script:startCount -ne 1) {throw 'snapshot was created more than once'}
    if ($mode -eq 'ok') {
        if ($result.catalogStage -ne 'complete' -or $result.catalogPricing.data.Count -ne 438 -or
            $result.catalogPricing.data[120].model_name -ne '' -or
            $result.catalogPricing.data[1].supported_endpoint_types.Count -ne 2) {
            throw "complete catalog did not round trip: $($result.catalogStage)"
        }
    } elseif ($result.catalogStage -ne 'transport_incomplete' -or $null -ne $result.catalogPricing) {
        throw "incomplete catalog accepted ($mode)"
    }
}
"""
            self.run_powershell_fixture(encoding, compact, script)

    def run_powershell_fixture(self, name, data, script):
        import os
        import tempfile

        with self.subTest(encoding=name), tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            # Use a real script file because PowerShell -Command - does not reliably
            # propagate a thrown failure as the process exit code across versions.
            harness = Path(directory) / "fixture.ps1"
            harness.write_text(script, encoding="utf-8-sig")
            result = subprocess.run(["pwsh", "-NoProfile", "-File", str(harness)], encoding="utf-8",
                                    capture_output=True, timeout=20,
                                    env={**os.environ, "CPA_NEWAUTH_TEST_JSON": str(path)})
            self.assertEqual(result.returncode, 0, result.stderr)
