"""Synthetic proof for the authorized native batch; no model network calls."""
from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
# --- 依赖守卫：缺失即明确跳过，不当作失败也不当作通过 ---
_REQUIRED_AUDIT_FILES = ('audit/authorized-account-validation-20261101/native_batch.py',)
_MISSING_AUDIT_FILES = [n for n in _REQUIRED_AUDIT_FILES if not (ROOT / n).is_file()]
if _MISSING_AUDIT_FILES:
    raise unittest.SkipTest('audit 依赖脚本缺失（该证据目录已清理），本模块无法加载：' + ', '.join(_MISSING_AUDIT_FILES))
spec=importlib.util.spec_from_file_location('authorized_native_batch',ROOT/'audit/authorized-account-validation-20261101/native_batch.py')
batch=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=batch
spec.loader.exec_module(batch)


def account(host='safe.example',kind='codex',key='synthetic-private-key',row=1):
    return SimpleNamespace(raw_base_url='https://'+host,api_key=key,types=[kind],lineno=row)


def configuration(model='gpt-9.2-pro',host='safe.example'):
    return {'proxy-url':'http://proxy.example:8080','codex-api-key':[{'base-url':'https://'+host+'/v1',
            'api-key':'synthetic-private-key','native-responses':True,'models':[{'name':model}],
            'headers':{'X-Constraint':'retained'},'weight':7,'priority':11}]}


def result(provider='codex',success=True,status=200):
    if provider=='codex':
        data={'status':'completed','output':[{'type':'message','content':[{'type':'output_text','text':batch.REPLY if success else 'wrong'}]}],
              'usage':{'input_tokens':2,'output_tokens':3}}
    elif provider=='gemini':
        data={'candidates':[{'content':{'parts':[{'text':batch.REPLY}]},'finishReason':'STOP'}],'usageMetadata':{'candidatesTokenCount':3}}
    else:
        data={'choices':[{'message':{'content':batch.REPLY},'finish_reason':'stop'}],'usage':{'completion_tokens':3}}
    return {'status':status,'content_type':'application/json','body':json.dumps(data).encode(),'transport':'response'}


class NativeBatchTests(unittest.TestCase):
    def plan(self,document=None,accounts=None):
        return batch.build_plan(accounts or [account()],document or configuration(),{})

    def test_dynamic_latest_and_same_series_variant_deterministic(self):
        document=configuration()
        document['codex-api-key'][0]['models']=[{'name':'gpt-8-pro'},{'name':'gpt-9.2-zeta'},{'name':'gpt-9.2-alpha'},{'name':'gpt-10-mini'}]
        plan=self.plan(document)
        self.assertEqual(plan[0].model,'gpt-9.2-alpha')

    def test_explicit_previous_tier_uses_next_lower_configured_numeric_series(self):
        document=configuration()
        document['codex-api-key'][0]['models']=[{'name':'gpt-9.2-sol'},{'name':'gpt-9-astra'},{'name':'gpt-8.5-pro'}]
        target=batch.build_plan([account()],document,{},tier='previous')[0]
        self.assertEqual(target.model,'gpt-9-astra')
        self.assertEqual(target.public()['requested_tier'],'previous')
        self.assertEqual(self.plan(document)[0].model,'gpt-9.2-sol')

    def test_previous_custom_reference_preserves_wire_name(self):
        document=configuration()
        document['codex-api-key'][0]['models']=[{'name':'gpt-9.2-sol'},{'name':'tenant-previous'}]
        with patch.object(batch.core,'declared_model_specs',return_value={'tenant-previous':SimpleNamespace(ref='gpt-9-astra')}):
            target=batch.build_plan([account()],document,{},tier='previous')[0]
        self.assertEqual(target.model,'tenant-previous')

    def test_previous_absent_is_explicit_skip_and_does_not_use_other_vendor(self):
        document={'openai-compatibility':[{'base-url':'https://safe.example','native-openai-chat':True,
            'api-key-entries':[{'api-key':'synthetic-private-key'}],
            'models':[{'name':'gpt-9.2-sol'},{'name':'gemini-8.1-pro'}]}]}
        target=batch.build_plan([account(kind='openai')],document,{},tier='previous')[0]
        self.assertEqual(target.reason,'previous_configured_tier_unavailable')
        self.assertEqual(target.model,'')

    def test_custom_reference_is_selected_without_rewriting_wire_name(self):
        model=SimpleNamespace(ref='gpt-12.1-pro')
        with patch.object(batch.core,'declared_model_specs',return_value={'tenant-ultra':model}):
            plan=self.plan(configuration('tenant-ultra'))
        self.assertEqual(plan[0].model,'tenant-ultra')

    def test_gemini_family_name_is_not_mistaken_for_mini_tier(self):
        document={'gemini-api-key':[{'base-url':'https://safe.example','api-key':'synthetic-private-key',
                 'native-gemini':True,'models':[{'name':'gemini-9.1-pro'},{'name':'gemini-10-flash'}]}]}
        self.assertEqual(self.plan(document,[account(kind='gemini')])[0].model,'gemini-9.1-pro')

    def test_gemini_unique_alias_uses_wire_direct_and_alias_local_url_same_body(self):
        document={'gemini-api-key':[{'base-url':'https://safe.example','api-key':'synthetic-private-key',
                 'native-gemini':True,'models':[{'name':'gemini-9.1-pro','alias':'tenant-pro'}]}]}
        target=self.plan(document,[account(kind='gemini')])[0]
        self.assertEqual(target.model,'gemini-9.1-pro')
        self.assertEqual(target.local_model,'tenant-pro')
        self.assertIn('/models/gemini-9.1-pro:generateContent',batch.endpoint(target))
        self.assertIn('/models/tenant-pro:generateContent',batch.endpoint(target,local_base='http://127.0.0.1:34567'))
        self.assertNotIn(b'tenant-pro',batch.payload_bytes(target))
        self.assertTrue(target.public()['declared_model_alias_mapping'])

    def test_non_json_http_error_has_fixed_content_kind_and_api_failure(self):
        parsed=batch.semantic_response('codex',503,'text/html; charset=utf-8',b'<html>private-message</html>')
        self.assertEqual(parsed['category'],'api_failure')
        self.assertEqual(parsed['content_kind'],'html')
        self.assertNotIn('private-message',json.dumps(parsed))

    def test_safe_error_hints_known_request_constraints(self):
        samples=[('stream must be true','stream','stream_must_true'),
                 ('Missing required parameter: instructions','instructions','instructions_required'),
                 ('input must be an array','input','input_array_required'),
                 ('Unsupported parameter: max_output_tokens','max_output_tokens','unsupported_max_output_tokens'),
                 ('The store parameter is not supported','store','unsupported_store')]
        for message,param,hint in samples:
            with self.subTest(hint=hint):
                body=json.dumps({'error':{'type':'invalid_request_error','code':'unsupported_parameter','param':param,'message':message}}).encode()
                result=batch.safe_error_hints(400,'application/json',body)
                self.assertIn(hint,result['hints'])
                self.assertEqual(result['parameter'],param)
                self.assertEqual(result['error_type'],'invalid_request_error')

    def test_prompt_cache_key_required_hint_is_allowlisted(self):
        body=json.dumps({'error':{'type':'invalid_request_error','param':'prompt_cache_key',
                                'message':'prompt_cache_key is required'}}).encode()
        result=batch.safe_error_hints(400,'application/json',body)
        self.assertEqual(result['parameter'],'prompt_cache_key')
        self.assertIn('prompt_cache_key_required',result['hints'])

    def test_codex_native_cli_profile_source_shape_keeps_budget_and_serializes_once(self):
        calls=[]
        @contextmanager
        def service(target,contract):yield ('http://127.0.0.1:34567/v1/responses','synthetic-local-key')
        def caller(*args):calls.append(args);return result()
        with tempfile.TemporaryDirectory() as tmp:
            report=batch.run_batch(self.plan(),runtime_contract=None,report_path=Path(tmp)/'r.json',caller=caller,
                    cpa_factory=service,sleeper=lambda _:None,request_profile='codex-native-cli')
        self.assertIs(calls[0][2],calls[1][2])
        body=json.loads(calls[0][2])
        self.assertEqual(body['input'],[{'type':'message','role':'developer','content':[{'type':'input_text','text':batch.PROMPT}]},
                                        {'type':'message','role':'user','content':[{'type':'input_text','text':batch.PROMPT}]}])
        self.assertNotIn('instructions',body)
        self.assertEqual(body['max_output_tokens'],256)
        self.assertIs(body['store'],False);self.assertIs(body['stream'],True)
        self.assertTrue(body['prompt_cache_key'])
        self.assertEqual(report['request_profile'],'codex-native-cli')
        self.assertEqual(report['explicit_non_cli_budget_fields'],['max_output_tokens'])

    def test_explicit_reference_fields_omit_non_cli_budget_and_report_observed_only(self):
        calls=[]
        @contextmanager
        def service(target,contract):yield ('http://127.0.0.1:34567/v1/responses','synthetic-local-key')
        def caller(*args):calls.append(args);return result()
        with tempfile.TemporaryDirectory() as tmp:
            report=batch.run_batch(self.plan(),runtime_contract=None,report_path=Path(tmp)/'r.json',caller=caller,
                     cpa_factory=service,sleeper=lambda _:None,request_profile='codex-reference-fields')
        self.assertIs(calls[0][2],calls[1][2])
        body=json.loads(calls[0][2]);expected=json.loads(batch.payload_bytes(self.plan()[0],'codex-native-cli'))
        expected.pop('max_output_tokens');expected['prompt_cache_key']=body['prompt_cache_key']
        self.assertEqual(body,expected)
        self.assertIsNone(report['server_output_token_limit_sent'])
        self.assertEqual(report['output_token_acceptance_limit'],256)
        self.assertEqual(report['token_budget_kind'],'observed_completion_only')
        self.assertEqual(report['explicit_non_cli_budget_fields'],[])

    def test_reference_fields_profile_is_codex_only(self):
        target=self.plan()[0];target.kind='gemini'
        with self.assertRaises(ValueError):batch.payload_bytes(target,'codex-reference-fields')

    def test_known_capacity_error_enum_still_stops_host_with_non429_status(self):
        parsed=batch.semantic_response('codex',400,'application/json',b'{"error":{"type":"rate_limit_exceeded","message":"provider unavailable"}}')
        self.assertTrue(parsed['capacity_stop'])
        self.assertEqual(parsed['category'],'capacity_stop')

    def test_input_required_and_generic_known_missing_field_are_safe(self):
        for field in ('input','instructions','stream','prompt_cache_key'):
            hints=batch.safe_error_hints(400,'application/json',json.dumps({'error':{'message':field+' is required'}}).encode())
            self.assertIn('missing_field',hints['hints'])
            self.assertEqual(hints['parameter'],field)
        hints=batch.safe_error_hints(400,'application/json',b'{"error":{"message":"input is required"}}')
        self.assertIn('input_required',hints['hints'])

    def test_explicit_cache_key_profile_stable_within_pair_unique_between_tests(self):
        calls=[]
        @contextmanager
        def service(target,contract):yield ('http://127.0.0.1:34567/v1/responses','synthetic-local-key')
        def caller(*args):calls.append(args);return result()
        with tempfile.TemporaryDirectory() as tmp:
            first=batch.run_batch(self.plan(),runtime_contract=None,report_path=Path(tmp)/'one.json',caller=caller,
                 cpa_factory=service,sleeper=lambda _:None,request_profile='codex-cache-key')
            second=batch.run_batch(self.plan(),runtime_contract=None,report_path=Path(tmp)/'two.json',caller=caller,
                 cpa_factory=service,sleeper=lambda _:None,request_profile='codex-cache-key')
        self.assertIs(calls[0][2],calls[1][2])
        first_body=json.loads(calls[0][2]);second_body=json.loads(calls[2][2])
        self.assertIn('prompt_cache_key',first_body)
        self.assertNotEqual(first_body['prompt_cache_key'],second_body['prompt_cache_key'])
        self.assertEqual(first['request_profile'],'codex-cache-key')
        self.assertTrue(first['cases'][0]['prompt_cache_key_present'])
        self.assertNotIn(first_body['prompt_cache_key'],json.dumps(first))

    def test_default_profile_never_adds_or_auto_falls_back_to_cache_key(self):
        self.assertNotIn('prompt_cache_key',json.loads(batch.payload_bytes(self.plan()[0])))
        calls=[]
        def caller(*args):
            calls.append(args)
            return {'status':400,'content_type':'application/json',
                    'body':b'{"error":{"message":"prompt_cache_key is required"}}','transport':'response'}
        with tempfile.TemporaryDirectory() as tmp:
            report=batch.run_batch(self.plan(),runtime_contract=None,report_path=Path(tmp)/'r.json',caller=caller,sleeper=lambda _:None)
        self.assertEqual(len(calls),1)
        self.assertEqual(report['request_profile'],'default')
        self.assertEqual(report['cases'][0]['attempts'],{'direct':1,'cpa':0})
        self.assertNotIn('prompt_cache_key',json.loads(calls[0][2]))

    def test_safe_error_hints_never_echo_secret_url_unknown_enum_or_parameter(self):
        secret='synthetic-private-secret-123';url='https://private.example/'+secret
        body=json.dumps({'error':{'type':secret,'code':url,'param':secret,'message':'stream must be true; '+url}}).encode()
        result=batch.safe_error_hints(400,'application/json',body)
        encoded=json.dumps(result)
        self.assertNotIn(secret,encoded);self.assertNotIn(url,encoded)
        self.assertIsNone(result['error_type']);self.assertIsNone(result['error_code']);self.assertIsNone(result['parameter'])
        self.assertIn('stream_must_true',result['hints'])

    def test_safe_error_hints_model_channel_quota_auth_taxonomy(self):
        for message,hint in [('model not found','model_not_found'),('model is unavailable','model_unavailable'),
                             ('no available channel','channel_unavailable'),('invalid api key','invalid_authentication'),
                             ('insufficient quota','quota'),('only supported for Claude Code client','client_restricted')]:
            with self.subTest(hint=hint):
                result=batch.safe_error_hints(400,'application/json',json.dumps({'error':{'message':message}}).encode())
                self.assertIn(hint,result['hints'])

    def test_safe_error_hints_do_not_guess_from_html_or_huge_or_nonerror_success(self):
        for status,ctype,body in [(400,'text/html',b'<html>stream must be true</html>'),
                                  (400,'application/json',b' '* (batch.MAX_BYTES+1)),
                                  (200,'application/json',b'{"message":"stream must be true"}')]:
            self.assertEqual(batch.safe_error_hints(status,ctype,body)['hints'],[])

    def test_safe_sse_error_hints_for_400_and_http200_error_frame(self):
        for status in (400,200):
            body=b'event: error\ndata: {"type":"error","error":{"type":"invalid_request_error","param":"stream","message":"stream must be true; synthetic-private-secret"}}\n\n'
            hints=batch.safe_error_hints(status,'text/event-stream',body)
            self.assertIn('stream_must_true',hints['hints'])
            self.assertEqual(hints['parameter'],'stream')
            self.assertNotIn('synthetic-private-secret',json.dumps(hints))
            semantic=batch.semantic_response('codex',status,'text/event-stream',body)
            self.assertFalse(semantic['complete'])
            self.assertEqual(semantic['category'],'api_failure')

    def test_sse_nonerror_messages_and_partial_frames_do_not_create_hints(self):
        for body in (b'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","message":"input is required","delta":"private-output"}\n\n',
                     b'event: error\ndata: {"error":{"message":"input is required"}',
                     b'event: response.completed\ndata: {"type":"response.completed","response":{"message":"input is required"}}\n\n'):
            hints=batch.safe_error_hints(400,'text/event-stream',body)
            self.assertEqual(hints['hints'],[])
            self.assertNotIn('private-output',json.dumps(hints))

    def test_sse_data_error_dict_is_recognized_without_event_name(self):
        body=b'data: {"error":{"code":"unsupported_parameter","param":"max_output_tokens","message":"Unsupported parameter max_output_tokens"}}\n\n'
        hints=batch.safe_error_hints(400,'text/event-stream',body)
        self.assertIn('unsupported_max_output_tokens',hints['hints'])
        self.assertEqual(hints['error_code'],'unsupported_parameter')

    def test_permanent_denied_subdomains_and_extra_skipped_before_lookup(self):
        for host in ('jianzhile.vip','x.jianzhile.vip','api.facai.cloudns.org','x.motomoto.lol','extra.example'):
            with self.subTest(host=host):
                plan=batch.build_plan([account(host)],{}, {},denied_hosts=('extra.example',))
                self.assertEqual(plan[0].reason,'permanently_denied')

    def test_dedupe_type_url_key_and_private_repr(self):
        plan=self.plan(accounts=[account(),account(row=2)])
        self.assertEqual(len(plan),1)
        self.assertNotIn('synthetic-private-key',repr(plan))
        self.assertNotIn('synthetic-private-key',json.dumps(batch.public_plan(plan)))

    def test_openai_child_exact_key_and_effective_proxy(self):
        document={'proxy-url':'http://global:80','openai-compatibility':[{'base-url':'https://safe.example/v1','native-openai-chat':True,
              'models':[{'name':'gpt-9.2-pro'}],'proxy-url':'http://entry:81','api-key-entries':[{'api-key':'other'},
              {'api-key':'synthetic-private-key','proxy-url':'socks5h://proxy:1080'}]}]}
        target=self.plan(document,[account(kind='openai')])[0]
        self.assertEqual(target.proxy,'socks5h://proxy:1080')
        private=batch.isolated_config(target,34567,'local-key',Path('C:/synthetic'))
        self.assertEqual(len(private['openai-compatibility'][0]['api-key-entries']),1)
        self.assertEqual(private['openai-compatibility'][0]['api-key-entries'][0]['api-key'],'synthetic-private-key')

    def test_isolated_settings_preserve_policy_and_disable_other_integrations(self):
        target=self.plan()[0]
        private=batch.isolated_config(target,34567,'local-key',Path('C:/synthetic'))
        entry=private['codex-api-key'][0]
        self.assertEqual((entry['weight'],entry['priority'],entry['headers']),(7,11,{'X-Constraint':'retained'}))
        self.assertEqual(entry['proxy-url'],target.proxy)
        self.assertEqual(private['request-retry'],0)
        self.assertEqual(entry['request-retry'],0)
        self.assertFalse(private['plugins']['enabled'])
        self.assertNotIn('claude-api-key',private)

    def test_payload_transform_is_not_claimed_equivalent(self):
        document=configuration();document['payload']={'override':[{'params':{'stream':True}}]}
        self.assertEqual(self.plan(document)[0].reason,'unreproduced_policy_transform')

    def test_alternate_explicit_authentication_is_rejected(self):
        document=configuration();document['codex-api-key'][0]['headers']['Authorization']='Bearer other-private-key'
        self.assertEqual(self.plan(document)[0].reason,'alternate_credential_header')

    def test_declared_same_credential_auth_is_preserved_on_direct_only(self):
        document=configuration();document['codex-api-key'][0]['headers']['x-api-key']='synthetic-private-key'
        target=self.plan(document)[0]
        direct=batch.direct_headers(target,batch.business_headers(target))
        self.assertEqual(direct['x-api-key'],'synthetic-private-key')
        self.assertNotIn('x-api-key',batch.business_headers(target))

    def test_no_cpa_on_semantic_failure_or_redirect(self):
        for response in (result(success=False),{'status':302,'content_type':'text/html','body':b'','transport':'response'}):
            with self.subTest(status=response['status']):
                with tempfile.TemporaryDirectory() as tmp:
                    calls=[]
                    def caller(*args):calls.append(args);return response
                    with patch.object(batch,'native_service',side_effect=AssertionError('CPA forbidden')):
                        report=batch.run_batch(self.plan(),runtime_contract=None,report_path=Path(tmp)/'r.json',caller=caller,sleeper=lambda _:None)
                    self.assertEqual(len(calls),1)
                    self.assertEqual(report['cases'][0]['attempts'],{'direct':1,'cpa':0})

    def test_exact_body_business_headers_and_original_proxy_reused(self):
        calls=[];seen=[]
        @contextmanager
        def service(target,contract):
            seen.append(target)
            yield ('http://127.0.0.1:34567/v1/responses','synthetic-local-key')
        def caller(*args):calls.append(args);return result()
        with tempfile.TemporaryDirectory() as tmp:
            report=batch.run_batch(self.plan(),runtime_contract=None,report_path=Path(tmp)/'r.json',caller=caller,
                 cpa_factory=service,sleeper=lambda _:None)
        self.assertEqual(len(calls),2)
        self.assertIs(calls[0][2],calls[1][2])
        self.assertEqual(calls[0][1]['x-constraint'],calls[1][1]['x-constraint'])
        self.assertEqual(calls[0][3],'http://proxy.example:8080')
        self.assertEqual(calls[1][3],'direct')
        self.assertEqual(calls[1][1]['authorization'],'Bearer synthetic-local-key')
        self.assertNotIn('synthetic-private-key',json.dumps(report))

    def test_quota_or_429_stops_other_credentials_same_host(self):
        accounts=[account(),account(key='second-private-key',row=2)]
        document=configuration();entry=dict(document['codex-api-key'][0]);entry['api-key']='second-private-key';document['codex-api-key'].append(entry)
        calls=[]
        def caller(*args):calls.append(args);return {'status':429,'content_type':'application/json','body':b'{"error":{"type":"quota_exceeded"}}','transport':'response'}
        with tempfile.TemporaryDirectory() as tmp:
            report=batch.run_batch(self.plan(document,accounts),runtime_contract=None,report_path=Path(tmp)/'r.json',caller=caller,sleeper=lambda _:None)
        self.assertEqual(len(calls),1)
        self.assertEqual(report['cases'][1]['reason'],'host_capacity_stopped')

    def test_three_protocol_semantics_and_bad_outputs(self):
        for provider in ('codex','gemini','openai'):
            self.assertTrue(batch.semantic_response(provider,**result(provider))['complete'])
        for raw,content in ((b'<html>200</html>','text/html'),(b'{','application/json')):
            self.assertFalse(batch.semantic_response('codex',status=200,content_type=content,body=raw,transport='response')['complete'])
        data=json.loads(result()['body']);data['status']='incomplete'
        self.assertFalse(batch.semantic_response('codex',status=200,content_type='application/json',body=json.dumps(data).encode())['complete'])

    def test_dispatch_permanent_deny_is_rechecked_even_for_injected_target(self):
        target=self.plan()[0];target.host='x.motomoto.lol';target.base='https://x.motomoto.lol/v1'
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(batch,'call',side_effect=AssertionError('network forbidden')):
                report=batch.run_batch([target],runtime_contract=None,report_path=Path(tmp)/'r.json',
                   caller=lambda *args:self.fail('dispatch forbidden'),sleeper=lambda _:None)
        self.assertEqual(report['cases'][0]['attempts']['direct'],0)

    def test_sse_requires_completed_event_not_partial_delta(self):
        response=json.loads(result()['body'])
        good=('event: response.completed\ndata: '+json.dumps({'type':'response.completed','response':response})+'\n\n').encode()
        self.assertTrue(batch.semantic_response('codex',200,'text/event-stream',good)['complete'])
        self.assertFalse(batch.semantic_response('codex',200,'text/event-stream',b'data: {"type":"response.output_text.delta","delta":"CLI_LOOPBACK_OK"}\n\n')['complete'])


if __name__=='__main__':unittest.main()
