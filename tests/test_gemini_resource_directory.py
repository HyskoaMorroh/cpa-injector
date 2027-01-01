import unittest
from unittest.mock import patch
import cpa_account_injector as core
import model_audit
import probe


class GeminiDirectory(unittest.TestCase):
    def test_render_native_resource_without_changing_raw_receipt(self):
        names = ['models/gemini-4-carbon','gemini-4-carbon','models/gemini-4-neon']
        actual = core.model_specs_for('gemini.invalid',core.SECTION_GEMINI,names)
        self.assertEqual([s.name for s in actual], ['gemini-4-carbon','gemini-4-neon'])
        self.assertEqual(names[0], 'models/gemini-4-carbon')

    def test_preserve_compatible_namespace(self):
        names = ['models/gemini-4-carbon','vendor/gemini-4-carbon']
        self.assertEqual([s.name for s in core.model_specs_for('gemini.invalid',core.SECTION_OPENAI,names)],names)

    def test_no_shadow_headers(self):
        self.assertEqual(dict(core._catalog_route_headers(core.SECTION_GEMINI,None,None)),
                         {k.lower():v for k,v in core.SECTION_HEADERS[core.SECTION_GEMINI]})
        self.assertEqual(core._catalog_route_headers(core.SECTION_GEMINI,{},None), ())
        self.assertEqual(dict(core._catalog_route_headers(core.SECTION_OPENAI,{'headers':{'Accept':'a'}},
            {'headers':{'accept':'b'}})),{'accept':'b'})

    def test_gemini_audit_from_matching_batch(self):
        sec=core.SECTION_GEMINI
        url='https://gemini.invalid'
        names=['models/gemini-4-carbon']
        target=dict(section=sec,origin=url,api_key='synthetic',headers=core._catalog_route_headers(sec,None,None))
        row=probe.ProbeResult(host='gemini.invalid',section=sec,origin=url,api_key='synthetic',attempted=True,
                              models_source=url+'/v1beta/models',http_status=200,models=names)
        cache=model_audit.seed_catalog_cache([target],[row],core.normalize_base_url)
        document={sec:[{'api-key':'synthetic','base-url':url,'headers':dict(core.SECTION_HEADERS[sec]),
                       'models':[{'name':m.name} for m in core.model_specs_for('gemini.invalid',sec,names)]}]}
        with patch.object(model_audit,'_fetch',side_effect=AssertionError('unexpected request')):
            self.assertEqual(model_audit.audit_document(document,2,cache=cache)['summary']['ok'],1)
