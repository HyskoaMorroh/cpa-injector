"""Normal site forms, account isolation and completeness of the two price layouts."""
from pathlib import Path
import json
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import browser_inventory as bi


class PortalCatalog(unittest.TestCase):
    def test_reject_oauth_or_cross_site_routes_before_opening_browser(self):
        for page,login in [('https://api.12zx.net/pricing','https://www.12zx.net/auth'),
                           ('https://ultrarouter.org/pricing?q=one','https://ultrarouter.org/sign-in'),
                           ('https://ultrarouter.org/pricing','https://ultrarouter.org/sign-in?redirect=foreign'),
                           ('https://unknown.invalid/pricing','https://unknown.invalid/login')]:
            with self.subTest(page=page), patch.object(bi,'_current_chrome_models') as native:
                with self.assertRaises(bi.InventoryError):
                    bi._read_site_portal(page.split('/')[2],page,login,'.',{})
                native.assert_not_called()

    def test_login_grant_requires_verified_identity_and_a_complete_directory(self):
        host='api.12zx.net'
        page='https://'+host+'/pricing'
        login='https://'+host+'/login'
        receipt=dict(account_identity_verified=True,account_fingerprint='b'*12,site_user_fingerprint='b'*12,
                     passwordSubmitted=True,passwordSuggestionSelected=True,complete=True,page_count=1,
                     catalog_url=page,expected_model_count=2)
        for field in [None,*receipt]:
            with self.subTest(missing=field):
                info=receipt.copy()
                if field:
                    del info[field]
                def fake(*args,**options):
                    options['evidence'].update(info)
                    return ['model-main','model-pro']
                evidence={}
                with patch.object(bi,'_current_chrome_models',side_effect=fake):
                    if field:
                        with self.assertRaises(bi.InventoryError):
                            bi._read_site_portal(host,page,login,'.',evidence)
                        self.assertFalse(evidence.get('login_verified'))
                    else:
                        self.assertEqual(bi._read_site_portal(host,page,login,'.',evidence),['model-main','model-pro'])
                        self.assertTrue(evidence['login_verified'])
                        self.assertEqual([row['endpoint_types'] for row in evidence['endpoint_rows']],[[],[]])

    def test_auth_timeout_receipt_reports_nine_safe_reasons(self):
        cases = [
            ('site_portal', {'passwordSubmitted': True}, 'submitted'),
            ('site_portal', {'passwordSuggestionSelected': True}, 'selected_unconfirmed'),
            ('site_portal', {'passwordFieldFocused': True, 'pickerOpened': False}, 'picker_not_open'),
            ('site_portal', {'passwordFieldFocused': True, 'pickerOpened': True, 'pickerMatches': 0}, 'picker_no_match'),
            ('site_portal', {'passwordFieldFocused': True, 'pickerOpened': True, 'pickerMatches': False}, 'fill_unconfirmed'),
            ('site_portal', {'passwordSubmitted': 'yes'}, 'no_filled_form'),
            ('passkey', {'passkeyRequested': True}, 'passkey_waiting'),
            ('passkey', {'providerOpened': True}, 'provider_waiting'),
            ('passkey', {}, 'no_redirect'),
        ]
        page = 'https://api.12zx.net/pricing'
        login = 'https://api.12zx.net/login'
        for method, flags, reason in cases:
            with self.subTest(reason=reason):
                evidence = {}
                def run(command, **kwargs):
                    receipt = json.dumps(dict(ok=False, stage='auth_timeout', complete=False, component_line=87,
                                              auth_timeout_reason='fake-reason', **flags)).encode('utf8')
                    kwargs['stdout'].write(receipt)
                    return subprocess.CompletedProcess(command, 7)
                with patch.object(bi.subprocess, 'run', side_effect=run), patch.object(bi, '_chrome', return_value='chrome'):
                    with self.assertRaises(bi.InventoryError) as caught:
                        bi._current_chrome_models(page, 'api.12zx.net', native_login_url=login,
                                                  login_method=method, evidence=evidence)
                self.assertEqual(evidence['auth_timeout_reason'], reason)
                self.assertIn(bi._AUTH_TIMEOUT_REASONS[reason], bi.inventory_failure_reason(caught.exception, evidence))
                self.assertEqual(bi.component_diagnostics(evidence), dict(stage='auth_timeout', component_line=87,
                                                                         component_exit_code=7))
                self.assertFalse(evidence['complete'])

    def test_report_never_copies_unknown_stage_or_exception_text(self):
        raw = bi.InventoryError('sensitive https://example.invalid/hidden')
        for evidence in ({}, {'stage': ['private'], 'auth_timeout_reason': ['private']},
                         {'stage': 'auth_timeout', 'auth_timeout_reason': 'private'},
                         {'stage': 'private', 'error_type': 'private'}):
            reason = bi.inventory_failure_reason(raw, evidence)
            self.assertTrue(reason.startswith('网页目录采集未完成'))
            self.assertNotRegex(reason, r'sensitive|private|hidden|example')
        self.assertIn('人机验证', bi.inventory_failure_reason(raw, {'stage': 'human_verification_required'}))
        self.assertIn('登录页', bi.inventory_failure_reason(raw, {'stage': 'login_page'}))

    def test_portal_silent_exit_is_not_an_empty_catalog(self):
        with patch.object(bi.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1)), self.assertRaisesRegex(bi.InventoryError, '没有返回页面结果'):
            bi._read_site_portal('api.12zx.net', 'https://api.12zx.net/pricing', 'https://api.12zx.net/login', '.', {})

    def test_nonzero_component_cannot_promote_a_success_receipt(self):
        page='https://api.12zx.net/pricing'
        payload=dict(ok=True, complete=True, models=['model-main'], stage='ok')
        for native in (False, True):
            for code in (0, 17):
                with self.subTest(native=native, code=code):
                    evidence={}
                    options=({'native_login_url':'https://api.12zx.net/login', 'login_method':'site_portal'}
                             if native else {'visible_only':True})
                    if native:
                        payload['account_identity_verified']=True
                    def run(command, **kwargs):
                        receipt=json.dumps(payload)
                        if native:
                            kwargs['stdout'].write(receipt.encode('utf-8'))
                        return subprocess.CompletedProcess(command,code,stdout=receipt)
                    with patch.object(bi.subprocess,'run',side_effect=run), patch.object(bi,'_chrome',return_value='chrome'):
                        if code:
                            with self.assertRaisesRegex(bi.InventoryError,'退出码 17'):
                                bi._current_chrome_models(page,'api.12zx.net',evidence=evidence,**options)
                            self.assertEqual(evidence['component_exit_code'],17)
                            self.assertFalse(evidence['complete'])
                        else:
                            self.assertEqual(bi._current_chrome_models(page,'api.12zx.net',evidence=evidence,**options),['model-main'])
                            self.assertTrue(evidence['complete'])

    def test_nonzero_keeps_human_verification_stage(self):
        def run(command, **kwargs):
            return subprocess.CompletedProcess(command,7,stdout=json.dumps(
                {'ok':False,'complete':False,'stage':'human_verification_required'}))
        evidence={}
        with patch.object(bi.subprocess,'run',side_effect=run):
            with self.assertRaises(bi.InventoryHumanVerification):
                bi._current_chrome_models('https://api.12zx.net/pricing','api.12zx.net',visible_only=True,evidence=evidence)
        self.assertEqual(evidence['stage'],'human_verification_required')
        self.assertEqual(evidence['component_exit_code'],7)

    def test_component_receipt_normalizes_lines_and_rejects_invalid_diagnostics(self):
        for payload, expected in [
            (dict(line=37), 37), (dict(component_line=1545), 1545),
            (dict(line=37, component_line=1545), 1545),
            (dict(line=True, component_line=-1), None), (dict(line='37'), None),
        ]:
            with self.subTest(payload=payload):
                def run(command, **kwargs):
                    data = dict(payload, ok=False, complete=True, stage='window_component_error',
                                error_type='RuntimeException', detail='private-path', component_exit_code=777)
                    kwargs['stdout'].write(json.dumps(data).encode())
                    return subprocess.CompletedProcess(command, 13)
                evidence = {}
                with patch.object(bi.subprocess, 'run', side_effect=run), patch.object(bi, '_chrome', return_value='chrome'):
                    with self.assertRaises(bi.InventoryError):
                        bi._read_site_portal('api.12zx.net', 'https://api.12zx.net/pricing',
                                             'https://api.12zx.net/login', '.', evidence)
                self.assertIs(evidence['complete'], False)
                self.assertEqual(evidence.get('component_line'), expected)
                self.assertEqual(evidence.get('component_exit_code'), 13)
                self.assertEqual(evidence['error_type'], 'RuntimeException')
                self.assertNotIn('private-path', str(evidence))

    def test_failed_or_challenged_receipt_is_never_complete(self):
        for code in (0, 9):
            for stage in ('human_verification_required', 'catalog_read'):
                with self.subTest(code=code, stage=stage):
                    receipt = dict(stage=stage, ok=stage=='human_verification_required', complete=True,
                                   models=['never-accepted'], component_exit_code=319)
                    proc = subprocess.CompletedProcess([], code, stdout=json.dumps(receipt))
                    evidence = {}
                    error = bi.InventoryHumanVerification if stage=='human_verification_required' else bi.InventoryError
                    with patch.object(bi.subprocess, 'run', return_value=proc), self.assertRaises(error):
                        bi._current_chrome_models('https://api.12zx.net/pricing', 'api.12zx.net',
                                                  visible_only=True, evidence=evidence)
                    self.assertIs(evidence.get('complete'), False)
                    self.assertEqual(evidence.get('component_exit_code'), code or None)
                    self.assertEqual(evidence['stage'], stage)

    def test_untrusted_component_fields_are_not_displayed(self):
        for stage, error_type in [('private_label', 'PrivateException'), (['secret'], {'bad': 'secret'})]:
            def run(command, **kwargs):
                kwargs['stdout'].write(json.dumps(dict(ok=False, stage=stage, error_type=error_type,
                    component_line=True, detail='secret', line='private-path')).encode())
                return subprocess.CompletedProcess(command, 7)
            evidence = {}
            with patch.object(bi.subprocess, 'run', side_effect=run), patch.object(bi, '_chrome', return_value='chrome'):
                with self.assertRaises(bi.InventoryError) as caught:
                    bi._read_site_portal('api.12zx.net', 'https://api.12zx.net/pricing',
                                         'https://api.12zx.net/login', '.', evidence)
            self.assertNotRegex(str(caught.exception) + str(evidence), 'secret|private|PrivateException|True')
            self.assertEqual(evidence.get('component_exit_code'), 7)

    def test_all_read_only_catalogues_leave_announcements_untouched(self):
        script = Path(bi.__file__).with_name('chrome_current_inventory.ps1').read_text(encoding='utf-8-sig')
        for marker in ('CloseAnnouncements', 'Mark as read', '今日关闭', '不再显示'):
            self.assertNotIn(marker, script, marker + ' is not a read-only catalog action')
        self.assertIn('请完成人机验证', script)

    def test_no_join_against_stale_public_endpoint_metadata(self):
        page='https://ultrarouter.org/pricing'
        def fake(*args,**kwargs):
            kwargs['evidence'].update(account_identity_verified=True,account_fingerprint='1'*12,site_user_fingerprint='1'*12,
                passwordSubmitted=True,passwordSuggestionSelected=True,complete=True,page_count=1,catalog_url=page,expected_model_count=1)
            return ['model-main']
        evidence={'endpoint_rows':[{'name':'model-else','endpoint_types':['openai']}]}
        with patch.object(bi,'_current_chrome_models',side_effect=fake):
            self.assertEqual(bi._read_site_portal('ultrarouter.org',page,'https://ultrarouter.org/sign-in','.',evidence),['model-main'])
        self.assertEqual(evidence['endpoint_rows'],[{'name':'model-main','endpoint_types':[], 'available':None}])

    @unittest.skipUnless(shutil.which('pwsh'),'requires PowerShell 7')
    def test_native_components_parse_the_whole_board_or_nothing(self):
        fixture=r"""
        $ErrorActionPreference='Stop'
        $tree = [Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$null,[ref]$null)
        foreach ($name in @('Get-CpaPriceBoardModels','Get-CpaPortalCardModels','Test-CpaPortalIdentity','Resolve-CpaPortalProfile')) {
            $fn=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
            if (-not $fn) { throw "No function $name" }
            . ([scriptblock]::Create($fn.Extent.Text))
        }
        function Node($type, $name) {
            [pscustomobject]@{Current=@{Name=$name;ControlType=@{ProgrammaticName="ControlType.$type"};IsOffscreen=$false}}
        }
        function Grid($labels,$total) {
            try { return (@(Get-CpaPriceBoardModels $labels $total) -join ',') } catch { return 'invalid' }
        }
        function Cards($elements,$total) {
            try {return (@(Get-CpaPortalCardModels $elements $total) -join ',')} catch {return 'invalid'}
        }
        $a='OpenAI model-a 复制模型名 model-a 热门 按 Token model-a'
        $b='Google model-b 复制模型名 model-b 按 Token'
        $card=@((Node Text 'model-a'),(Node Button 'Copy model name'),(Node Text 'Input'),(Node Text 'Output'))
        $badCard=@((Node Text 'model-b'),(Node Button 'Copy model name'),(Node Text 'Input'))
        $page=@((Node Text 'testname'),(Node Button 'Log out'))
        @{
          grid=Grid @($a,$b) 2
          duplicate=Grid @($a,$a) 2
          alias=Grid @($a,($b -replace '名 model-b','名 model-X')) 2
          partial=Grid @($a) 2
          card=Cards $card 1
          repeat=Cards ($card+$card) 2
          missing=Cards ($card+$badCard) 2
          fewer=Cards $card 2
          naked=Cards @((Node Text 'model-a')) 1
          settings=(Resolve-CpaPortalProfile 'https://api.12zx.net/tokens' '用户设置' '/settings').AbsoluteUri
          rejected=@(foreach ($href in @('//other.invalid/settings','https://other.invalid/settings','/settings?next=bad','/settings#token','/tokens','/settings/delete','/../settings')) {
              Resolve-CpaPortalProfile 'https://api.12zx.net/tokens' '用户设置' $href
          })
          wrongOrigin=[bool](Resolve-CpaPortalProfile 'https://other.invalid/tokens' '用户设置' '/settings')
          wrongLabel=[bool](Resolve-CpaPortalProfile 'https://api.12zx.net/tokens' '其他' '/settings')
          ok=Test-CpaPortalIdentity $page 'testname'
          prefix=Test-CpaPortalIdentity $page 'test'
          login=Test-CpaPortalIdentity @((Node Edit 'testname'),(Node Button 'Sign in')) 'testname'
          empty=Test-CpaPortalIdentity @() 'testname'
        }|ConvertTo-Json -Compress
        """
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'fixture.ps1';p.write_text(fixture,encoding='utf8')
            exe=Path(bi.__file__).with_name('chrome_current_inventory.ps1')
            res=subprocess.run(['pwsh','-NoProfile','-File',str(p),str(exe)],capture_output=True,timeout=25)
            self.assertEqual(res.returncode,0,res.stderr.decode('utf8','replace')[:320])
            data=json.loads(res.stdout)
        self.assertEqual(data.pop('grid'),'model-a,model-b')
        self.assertEqual(data.pop('card'),'model-a')
        self.assertIs(data.pop('ok'),True)
        self.assertEqual(data.pop('settings'),'https://api.12zx.net/settings')
        self.assertEqual(data.pop('rejected'),[])
        for key in ('prefix','login','empty','wrongOrigin','wrongLabel'):
            self.assertIs(data.pop(key),False)
        self.assertTrue(data and all(value=='invalid' for value in data.values()),data)
