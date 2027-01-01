"""Generator-only mandatory model declarations retain explicit minimum sets."""
import copy
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
spec=importlib.util.spec_from_file_location('required_models_core',ROOT/'cpa_account_injector.py')
core=importlib.util.module_from_spec(spec);sys.modules[spec.name]=core;spec.loader.exec_module(core)
import cpa_gui as gui


class Var:
    def __init__(self,value):self.value=value
    def get(self):return self.value


class RequiredModelTests(unittest.TestCase):
    def setUp(self):
        self.state=patch.multiple(core,ACTIVE_CATALOG={},VENDOR_FACTS={},SITE_SECTIONS={},
                                  PROBE_REACHABLE_BY_HOST={},ACTIVE_ALIAS_SUFFIXES={})
        self.state.start();self.addCleanup(self.state.stop)
        self.network=patch('urllib.request.urlopen',side_effect=AssertionError('network forbidden'))
        self.network.start();self.addCleanup(self.network.stop)

    def parse(self,raw,section=None):
        return core._parse_model_entry(raw,'synthetic.models[0]',section or core.SECTION_CODEX,
                                       core.catalog_index(core.ACTIVE_CATALOG))

    def test_required_old_variant_survives_successful_latest_probe_and_keeps_variants(self):
        cat={'codex-pro':[{'id':name} for name in ['gpt-9.2-sol','gpt-9.2-astra','gpt-9-sol','gpt-8.6-sol']]}
        core.ACTIVE_CATALOG=cat
        model=self.parse({'name':'gpt-8.6-sol','required':True})
        core.SITE_SECTIONS={('safe.example',core.SECTION_CODEX):core.SectionSpec(mode='append',models=(model,))}
        core.PROBE_REACHABLE_BY_HOST={'safe.example':{'codex':{'gpt-9.2-sol'}}}
        plan={'codex':core.select_models_with_reachability(cat,'codex',{'gpt-9.2-sol'})}
        names=core.models_for(plan,core.SECTION_CODEX,'safe.example')
        self.assertTrue({'gpt-9.2-sol','gpt-9.2-astra','gpt-8.6-sol'}<=set(names))
        self.assertTrue(model.required)

    def test_false_required_preserves_normal_age_filter(self):
        model=self.parse({'name':'gpt-7-sol','required':False})
        self.assertFalse(core.declared_model_is_current(model,core.SECTION_CODEX,{'codex':['gpt-9-sol','gpt-8-sol']}))

    def test_required_obeys_low_tier_and_protocol_guards_but_keeps_modalities(self):
        core.ACTIVE_CATALOG={'claude':[{'id':'claude-opus-7'}]}
        for name in ('gpt-7-mini','claude-opus-7'):
            with self.subTest(name=name):
                model=self.parse({'name':name,'required':True})
                self.assertFalse(core.declared_model_is_current(model,core.SECTION_CODEX,{'codex':['gpt-9-sol']}))
        image_model=self.parse({'name':'gpt-image-7','required':True})
        self.assertTrue(core.declared_model_is_current(image_model,core.SECTION_CODEX,{'codex':['gpt-9-sol']}))

    def test_required_canonical_name_does_not_duplicate_equivalent_existing_model(self):
        cat={'claude':[{'id':'claude-opus-9'},{'id':'claude-opus-8'},{'id':'claude-fable-8-1'}]}
        core.ACTIVE_CATALOG=cat
        model=self.parse({'name':'claude-fable-8.1','required':True},core.SECTION_CLAUDE)
        core.SITE_SECTIONS={('safe.example',core.SECTION_CLAUDE):core.SectionSpec(mode='append',models=(model,))}
        names=core.models_for({'claude':core.select_models(cat,'claude')},core.SECTION_CLAUDE,'safe.example')
        self.assertEqual(sum(core.model_key(n)==core.model_key(model.name) for n in names),1)

    def test_required_custom_ref_can_retain_older_declared_wire_without_emitting_flag(self):
        core.ACTIVE_CATALOG={'codex-pro':[{'id':'gpt-9-sol'},{'id':'gpt-7-astra'}]}
        model=self.parse({'name':'tenant-older-cc-format','ref':'gpt-7-astra','required':True})
        self.assertTrue(core.declared_model_is_current(model,core.SECTION_CLAUDE,{'codex':['gpt-9-sol']}))
        rendered=yaml.safe_load('\n'.join(core.render_models([model])))
        self.assertEqual(rendered['models'][0]['name'],'tenant-older-cc-format')
        self.assertNotIn('required',rendered['models'][0])
        self.assertNotIn('ref',rendered['models'][0])

    def test_required_boolean_is_strict(self):
        for value in ('true','false',1,0,None,[],{}):
            with self.subTest(value=value):
                with self.assertRaises(core.InjectorError):self.parse({'name':'gpt-9-sol','required':value})

    def test_existing_entry_update_and_preview_keep_required_old_model_without_schema_leak(self):
        core.ACTIVE_CATALOG={'codex-pro':[{'id':name} for name in ('gpt-9-sol','gpt-8-sol','gpt-7-sol')]}
        required=self.parse({'name':'gpt-7-sol','required':True})
        core.SITE_SECTIONS={('safe.example',core.SECTION_CODEX):core.SectionSpec(mode='append',models=(required,))}
        desired=core.models_for({'codex':['gpt-9-sol']},core.SECTION_CODEX,'safe.example')
        blocks=[('api-key',['  - api-key: "synthetic-key"']),
                ('base-url',['    base-url: "https://safe.example/v1"']),
                ('models',core.render_models(['gpt-8-sol']))]
        updated=core.compute_entry_update(core.SECTION_CODEX,'safe.example',blocks,1,desired)
        rendered='\n'.join(updated[0])
        self.assertIn('gpt-7-sol',rendered)
        self.assertNotIn('required:',rendered)
        preview=core.preview_write(core.SECTION_CODEX,'safe.example',{'codex':['gpt-9-sol']},['gpt-8-sol'])
        self.assertIn('gpt-7-sol',preview.models)

    def test_required_does_not_override_hidden_vendor_or_low_tier_reference(self):
        core.VENDOR_FACTS={'codex_models':{'gpt-7-hidden':{'visibility':'hide'}}}
        for raw in ({'name':'gpt-7-hidden','required':True},
                    {'name':'tenant-expensive','ref':'gpt-7-mini','required':True}):
            model=self.parse(raw)
            self.assertFalse(core.declared_model_is_current(model,core.SECTION_CODEX,{'codex':['gpt-9-sol']}))


class RequiredModelGUITests(unittest.TestCase):
    def dialog(self,original,value):
        return SimpleNamespace(_original_model=copy.deepcopy(original),name_var=Var(original['name']),
            disp_var=Var(''),ctx_var=Var(''),ref_var=Var(original.get('ref','')),think_var=Var(''),
            compat_var=Var(False),fmap_var=Var(False),required_var=Var(value),extra_vars={},mod_var=None,
            result=None,destroy=lambda:None)

    def test_model_edit_preserves_true_false_and_can_clear_required(self):
        for original,value in (({'name':'gpt-7-sol','required':True},True),
                               ({'name':'gpt-7-sol','required':True},False),
                               ({'name':'gpt-7-sol'},True)):
            with self.subTest(original=original,value=value):
                dialog=self.dialog(original,value);gui.ModelDialog._ok(dialog)
                self.assertIs(dialog.result.get('required'),value)


if __name__=='__main__':unittest.main()
