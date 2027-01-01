"""Read-only checks for login-only status, origin and complete evidence retention."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import browser_inventory as web
import checkin_bridge as bridge
import cpa_account_injector as core
import site_inventory

ROOT = Path(web.__file__).resolve().parent
BUNDLE = ROOT / 'checkin-reference'


def powershell(code):
    shell = shutil.which('pwsh') or shutil.which('powershell')
    if not shell:
        raise unittest.SkipTest('PowerShell unavailable')
    proc = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-Command',
                           "$ErrorActionPreference='Stop'\n" + code], cwd=ROOT, capture_output=True,
                          encoding='utf-8', errors='replace', timeout=25, check=False)
    if proc.returncode:
        raise AssertionError(proc.stderr[-450:])
    return json.loads(proc.stdout.strip())


class CatalogSafety(unittest.TestCase):
    def test_error_classifier_uses_issuance_before_count_and_preserves_http(self):
        rows = powershell(r"""
function Get-CheckinProviderDefinition {}
function Test-CheckinProviderLoginUrl { return $false }
. ./checkin-reference/browser-errors.ps1
$cases=@(
    @{failureText='Too many login sessions were created recently'},
    @{failureText='最近创建的登录会话数量过多'},
    @{failureText='登录会话签发过于频繁';httpStatus=403},
    @{failureText='Too many active login sessions';httpStatus=403},
    @{failureText='Too many active sessions'},
    @{failureText='Too many login sessions were created recently';httpStatus=429;retryAfter='90'},
    @{failureText='Too many login sessions were created recently';httpStatus=503},
    @{failureText='登录会话数量过多';httpStatus=200;apiVerified=$true},
    @{failureText='';httpStatus=403},
    @{failureText='';httpStatus=429;retryAfter='47';apiVerified=$true}
)
@(foreach($c in $cases) {
    $result=ConvertTo-CheckinFailure $c
    [pscustomobject]@{phase=[string]$result.stage;node=[bool]$result.requiresNodeSwitch;retry=[string]$result.retryAfter}
}) | ConvertTo-Json -Compress
""")
        self.assertEqual([r['phase'] for r in rows], ['session_issuance_limit'] * 3 +
                         ['session_limit'] * 2 + ['rate_limited', 'site_error', '', 'permission_denied', 'rate_limited'])
        self.assertFalse(any(r['node'] for r in rows))
        self.assertEqual((rows[5]['retry'], rows[-1]['retry']), ('90', '47'))

    def test_freegg_rechecks_return_address_after_identity_read(self):
        rows = powershell(r"""
$code=[IO.File]::ReadAllText((Resolve-Path ./checkin-reference/agentrouter-checkin.ps1))
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($code,[ref]$null,[ref]$parseErrors)
if ($parseErrors) {throw 'syntax'}
$f=$ast.Find({param($i) $i -is [Management.Automation.Language.FunctionDefinitionAst] -and $i.Name -eq 'Wait-CpaCatalogReturn'},$true)
. ([scriptblock]::Create($f.Extent.Text))
function Test-Budget { $script:ticks++;return $script:ticks -le 1 }
function Resolve-AccountWindow {return 'owned'}
function WindowAddress {return $script:url}
function Get-AccountWafFailure {}
function Test-OwnedSiteWindow {return $script:owned}
function Test-CheckinSitePageUrl($url) {return $url -ceq 'https://fixture.invalid/dashboard'}
function Get-SiteUser {return ''}
function Write-Log {}
function Start-Sleep {}
function Get-FreeggPageProbe {
    $script:url=$script:next
    if ($script:mode -eq 'lost') {$script:owned=$false}
    return @{apiVerified=($script:mode -ne 'invalid');username='fixture'}
}
$Site='freegg'
@(foreach($mode in 'ok','navigated','lost','invalid') {
    $script:url='https://fixture.invalid/dashboard';$script:ticks=0;$script:owned=$true
    $script:next=if ($mode -eq 'navigated') {'https://elsewhere.invalid/login'} else {$script:url}
    $r=Wait-CpaCatalogReturn 1
    [pscustomobject]@{stage=$r.stage;source=[string]$r.identitySource;matched=[bool]$r.user}
}) | ConvertTo-Json -Compress
""")
        self.assertEqual([r['matched'] for r in rows], [True, False, False, False])
        self.assertEqual((rows[0]['stage'], rows[0]['source']), ('dashboard_ready', 'user_self'))

    def test_bundled_components_are_pinned_and_12zx_remains_bound(self):
        self.assertTrue(bridge._matches_login_release(BUNDLE, dual_login=True))
        self.assertTrue(bridge._verified_12zx_catalog_component(BUNDLE))

    def test_navigation_error_distinguishes_stage_without_url_or_partial_evidence(self):
        from playwright.sync_api import TimeoutError as PageTimeout
        for stage in ('public_catalog', 'login_entry', 'return_catalog'):
            with self.subTest(stage=stage):
                page = MagicMock()
                page.goto.side_effect = PageTimeout('https://fixture.invalid/?private=fixture')
                evidence = {'complete': True, 'page_count': 2, 'login_verified': True}
                with self.assertRaises(web.InventoryError) as caught:
                    web._catalog_goto(page, 'https://fixture.invalid/', evidence, stage, 3000)
                self.assertIn(stage + '_timeout', str(caught.exception))
                self.assertNotIn('private', str(caught.exception))
                self.assertEqual((evidence['stage'], evidence['complete'], evidence['page_count'],
                                  evidence['login_verified']), (stage + '_timeout', False, 0, False))
                page.goto.assert_called_once()

    def test_no_login_recipe_on_permanently_denied_site_is_not_a_required_browser_login(self):
        import contextlib
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
            for n in ('SITE_MODEL_SOURCE_RECIPES', 'BROWSER_INVENTORY_FAILURES', 'BROWSER_INVENTORY_STATUS',
                      'SITE_PLATFORM_CLASSIFICATIONS', 'BROWSER_INVENTORY_REQUIRED_HOSTS',
                      'BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS'):
                stack.enter_context(patch.object(core,n,type(getattr(core,n))()))
            args = SimpleNamespace(browser_inventory=True, browser_sites=str(ROOT/'browser_sites.json'),
                                   browser_login=True, probe_all=True, site_inventory=str(Path(d)/'inventory.json'),
                                   browser_site=['jianzhile.vip','new.invalid'], refresh_site_inventory=True)
            with patch.object(core, '_classify_site_platforms'), patch.object(web, '_load_sites', return_value={}), \
                 patch.object(site_inventory, 'probe_only', return_value=False) as probe_only, \
                 patch.object(web, 'collect_logged_in_site') as login:
                core._refresh_browser_inventory(args, {'jianzhile.vip':{'https://jianzhile.vip'},
                                                       'new.invalid':{'https://new.invalid'}})
                login.assert_not_called()
                self.assertEqual(core.BROWSER_INVENTORY_REQUIRED_HOSTS, {'new.invalid'})
                self.assertEqual(set(core.BROWSER_INVENTORY_FAILURES), {'new.invalid'})
                self.assertEqual(core.BROWSER_INVENTORY_STATUS['jianzhile.vip']['reason'], 'permanent_deny_no_web_recipe')
                self.assertTrue(all('jianzhile' not in str(c) for c in probe_only.call_args_list))
