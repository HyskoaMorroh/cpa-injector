"""Explicit generator ownership of source-qualified caller headers; no network."""
import copy
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
spec=importlib.util.spec_from_file_location('caller_identity_core',ROOT/'cpa_account_injector.py')
core=importlib.util.module_from_spec(spec);sys.modules[spec.name]=core;spec.loader.exec_module(core)
import cpa_gui as gui
FLAG='preserve-client-identity'


class CallerIdentityPolicyTests(unittest.TestCase):
    def setUp(self):
        sections=list(core.TYPE_TO_SECTION.values())
        self.maps={sec:(('user-agent','source-default'),('version','source-version'),
                        ('accept','application/json'),('anthropic-beta','source-features')) for sec in sections}
        self.fields={sec:set(core.SECTION_FIELDS[sec])|{'headers','native-header-defaults',core._NATIVE_FLAGS[sec]}
                     for sec in sections}
        self.state=patch.multiple(core,SECTION_HEADERS=self.maps,SECTION_FIELDS=self.fields,SITE_SECTIONS={})
        self.state.start();self.addCleanup(self.state.stop)
        self.source=patch.object(core,'_SOURCE_CLIENT_HEADER_DEFAULTS',{},create=True)
        self.source.start();self.addCleanup(self.source.stop)

    def current(self,sec=None):
        sec=sec or core.SECTION_CODEX
        return {core._NATIVE_FLAGS[sec]:True,'headers':{'User-Agent':'custom old client',
               'VERSION':'old-build','Accept':'application/json','X-Tenant-Policy':'keep exact',
               'Authorization':'Bearer synthetic-selected-key','Session-Id':'fixed-session'}}

    def test_absent_false_preserve_legacy_policy_and_never_emit_generator_flag(self):
        for props in ({},{FLAG:False}):
            old=self.current();out=core._generation_props(core.SECTION_CODEX,props,old)
            # 2026-11-05 起 force 默认补全：既有具名值原样保留，条目里**缺**的官方
            # 身份头按本段基线补齐（不再维持"缺头保持缺"）。两条不变式仍守住：
            # 不引入 $ 透传模板、不写出生成器专用键。
            expected={k.lower():v for k,v in old['headers'].items()}
            for name,value in dict(core.SECTION_HEADERS[core.SECTION_CODEX]).items():
                expected.setdefault(name,value)
            self.assertEqual({k.lower():v for k,v in out['headers'].items()},expected)
            self.assertFalse(any(str(v).startswith('$') for v in out['headers'].values()))
            self.assertNotIn(FLAG,out)

    def test_explicit_opt_in_follows_source_qualified_names_even_old_values_and_keeps_custom_auth(self):
        for sec in core.TYPE_TO_SECTION.values():
            with self.subTest(section=sec):
                old=self.current(sec);out=core._generation_props(sec,{FLAG:True},old)
                self.assertEqual(out['headers']['User-Agent'],'$User-Agent')
                self.assertEqual(out['headers']['VERSION'],'$VERSION')
                self.assertEqual(out['headers']['Accept'],'$Accept')
                for key in ('X-Tenant-Policy','Authorization','Session-Id'):
                    self.assertEqual(out['headers'][key],old['headers'][key])
                self.assertNotIn(FLAG,out)
                self.assertEqual(old,self.current(sec))

    def test_partial_explicit_mixed_case_override_wins_without_losing_custom_headers(self):
        props={FLAG:True,'headers':{'USER-agent':'explicit operator pin','x-New':'declared'}}
        out=core._generation_props(core.SECTION_CODEX,props,self.current())
        self.assertEqual(out['headers']['USER-agent'],'explicit operator pin')
        self.assertNotIn('User-Agent',out['headers'])
        self.assertEqual(out['headers']['X-Tenant-Policy'],'keep exact')
        self.assertEqual(out['headers']['x-New'],'declared')
        self.assertEqual(out['headers']['VERSION'],'$VERSION')

    def test_empty_explicit_map_retains_clear_semantics(self):
        out=core._generation_props(core.SECTION_CODEX,{FLAG:True,'headers':{}},self.current())
        self.assertEqual(out['headers'],{})

    def test_fallback_moves_to_expression_and_unknown_defaults_or_existing_templates_survive(self):
        old=self.current();old['native-header-defaults']={'version':'source-version','X-Private-Default':'private-default'}
        old['headers']['VERSION']='$X-Explicit-Version'
        out=core._generation_props(core.SECTION_CODEX,{FLAG:True},old)
        self.assertEqual(out['headers']['VERSION'],'$X-Explicit-Version')
        self.assertNotIn('version',out['native-header-defaults'])
        self.assertEqual(out['native-header-defaults']['X-Private-Default'],'private-default')

    def test_explicit_default_is_protected_and_does_not_create_conflicting_template(self):
        old=self.current();old['headers'].pop('VERSION')
        out=core._generation_props(core.SECTION_CODEX,{FLAG:True,'native-header-defaults':{'version':'explicit fallback'}},old)
        self.assertEqual(out['native-header-defaults']['version'],'explicit fallback')
        self.assertFalse(any(k.lower()=='version' for k in out['headers']))

    def test_source_update_qualifies_existing_new_header_without_synthesizing_absent_names(self):
        core.apply_contracts({'claude_identity_defaults':{'x-new-client-build':'published','x-not-present':'published'}})
        old=self.current(core.SECTION_CLAUDE);old['headers']['X-New-Client-Build']='old operator identity'
        out=core._generation_props(core.SECTION_CLAUDE,{FLAG:True},old)
        self.assertEqual(out['headers']['X-New-Client-Build'],'$X-New-Client-Build')
        self.assertFalse(any(k.lower()=='x-not-present' for k in out['headers']))

    def test_native_false_never_flipped_or_silently_claimed(self):
        old=self.current();old['native-responses']=False
        with self.assertRaises(core.InjectorError):core._generation_props(core.SECTION_CODEX,{FLAG:True},old)
        self.assertIs(old['native-responses'],False)

    def test_strict_boolean_and_openai_child_policy_scope(self):
        for value in ('true','false',1,0,None,[],{}):
            with self.subTest(value=value):
                with self.assertRaises(core.InjectorError):core._parse_props({FLAG:value},core.SECTION_CODEX,'synthetic')
        self.assertEqual(core._parse_props({FLAG:False},core.SECTION_CODEX,'synthetic'),{FLAG:False})
        with self.assertRaises(core.InjectorError):core._parse_props({FLAG:True},core.SECTION_OPENAI,'synthetic',key_entry=True)

    def test_key_props_keep_existing_whole_map_precedence_and_false_override(self):
        site=core.SectionSpec(mode='append',props={FLAG:True,'headers':{'User-Agent':'site pin'}},
             key_props={'synthetic-key':{'headers':{'VERSION':'key pin'}},'false-key':{FLAG:False}})
        core.SITE_SECTIONS={('safe.example',core.SECTION_CODEX):site}
        props=core.credential_props('safe.example',core.SECTION_CODEX,'synthetic-key')
        self.assertEqual(props['headers'],{'VERSION':'key pin'})
        out=core._generation_props(core.SECTION_CODEX,props,self.current())
        self.assertEqual(out['headers']['VERSION'],'key pin')
        self.assertEqual(out['headers']['User-Agent'],'$User-Agent')
        self.assertIs(core.credential_props('safe.example',core.SECTION_CODEX,'false-key')[FLAG],False)

    def test_second_generation_is_idempotent(self):
        first=core._generation_props(core.SECTION_CODEX,{FLAG:True},self.current())
        second=core._generation_props(core.SECTION_CODEX,{FLAG:True},first)
        self.assertEqual(first,second)


class CallerIdentityGUITests(unittest.TestCase):
    def test_openai_child_does_not_offer_shared_generator_policy(self):
        section = gui.core.SECTION_OPENAI
        self.assertIn(FLAG, gui._property_schema_snapshot([section])['fields'][section])
        self.assertNotIn(FLAG, gui._property_schema_snapshot([section], key_entry=True)['fields'][section])
        section = gui.core.SECTION_CODEX
        self.assertIn(FLAG, gui._property_schema_snapshot([section], key_entry=True)['fields'][section])

    def test_generator_control_labeled_and_serializes_true_false_inherit(self):
        sec=gui.core.SECTION_CODEX
        snapshot=gui._property_schema_snapshot([sec])
        self.assertIn(FLAG,snapshot['fields'][sec])
        rows={row[0]:row for row in gui.PropertyDialog._field_specs([sec],snapshot)}
        self.assertIn('生成器',rows[FLAG][1])
        class Var:
            def __init__(self,value):self.value=value
            def get(self):return self.value
        for text,expected in [('true',True),('false',False),(gui.PropertyDialog.INHERIT_DEFAULT,None)]:
            dialog=SimpleNamespace(_original_props={FLAG:True},_property_schema=snapshot,
                 sections=[sec],multi=False,vars={FLAG:('default-bool',Var(text))},result=None,destroy=lambda:None)
            with patch.object(gui,'_property_schema_snapshot',return_value=snapshot):gui.PropertyDialog._ok(dialog)
            self.assertIs(dialog.result.get(FLAG),expected)


if __name__=='__main__':unittest.main()
