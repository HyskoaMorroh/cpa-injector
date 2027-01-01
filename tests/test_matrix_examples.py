"""Offline end-to-end checks for the current evidence matrix."""
import datetime
import json
import unittest
from unittest.mock import patch

import yaml
import test_public_inventory_selection as public
import test_openai_group_model_scope as groups
import test_site_inventory_docs as docs
import cpa_account_injector as core
import site_inventory


class MatrixExamples(unittest.TestCase):
    def fixture(self, kind):
        case = kind()
        case.setUp()
        self.addCleanup(case.doCleanups)
        return case

    def test_current_visible_and_directory_union(self):
        case = self.fixture(public.SelectionTests)
        store = public.json
        dumps = store.dumps
        def stamp(obj, *args, **kwargs):
            site = obj.get(public.lossless.OLD_HOST, {}) if isinstance(obj, dict) else {}
            if 'public_listing' in site.get('site', {}):
                now = datetime.datetime.now().astimezone().isoformat()
                site['site']['public_listing']['fetched_at'] = now
                if core.SECTION_CODEX in site:
                    site[core.SECTION_CODEX]['fetched_at'] = now
            return dumps(obj, *args, **kwargs)
        with patch.object(store, 'dumps', side_effect=stamp):
            for api, visible, typed, expected in [
                (['gpt-7.2-sol','gpt-7.0-sol'], ['gpt-7.1-sol'], None, ['gpt-7.2-sol','gpt-7.1-sol']),
                (False, ['gpt-7.2-sol'], None, ['gpt-7.2-sol']),
                (False, ['gpt-7.3-sol'], ['gpt-7.2-sol'], ['gpt-7.3-sol','gpt-7.2-sol']),
                (False, ['claude-opus-19.1'], None, [core.DISABLED_MODEL_NAME]),
            ]:
                with self.subTest(api=api, visible=visible):
                    row = case.generate({'sample':api}, visible, section_list=typed)['sample']
                    self.assertEqual([m['name'] for m in row['models']], expected)

    def test_site_base_exact_and_other_history(self):
        case = self.fixture(docs.InventoryInGenerationTests)
        section = core.SECTION_CODEX
        base = 'https://'+docs.OLD_HOST+'/v1'
        config = yaml.safe_load(docs.SOURCE)
        config[section].append({'api-key':'synthetic-second','base-url':'https://'+docs.OLD_HOST+'/other/v1',
                                'models':[{'name':'gpt-8.0-legacy','alias':''}]})
        case.source(yaml.safe_dump(config))
        case.inventory({docs.OLD_HOST:{section:docs.listed(**{'base-url':base})}})
        self.assertEqual(case.run_main('--update-site', docs.OLD_HOST), 0)
        rows = case.entries()
        self.assertEqual([m['name'] for m in rows['synthetic-old-key']['models']], docs.LISTED[:3])
        self.assertEqual([m['name'] for m in rows['synthetic-second']['models']], ['gpt-8.0-legacy'])

    def test_final_report_matches_inactive_placeholder(self):
        case = self.fixture(docs.ReopenListAndScopeTests)
        case.source(case.CLOSED)
        case.declare_site(section={'mode':'append','props':{'excluded-models':['gpt-nope']}})
        self.assertEqual(case.run_main('--unsuppress', sites=True), 0)
        self.assertEqual(case.old()['excluded-models'], ['gpt-nope','*'])
        self.assertEqual(case.old()['weight'], 0)
        closed = case.summary()['closed_upstreams']
        for field in ['kept_by_declaration','opened_by_declaration','reopened_final']:
            self.assertEqual(closed[field], [])
        self.assertEqual(closed['inactive_after_declaration'],
                         [{'section':core.SECTION_CODEX, 'host':docs.OLD_HOST, 'entries':1}])

    def test_new_group_requires_directory_not_shared_config(self):
        case = self.fixture(groups.SharedEndpointTests)
        case.prepare(['synthetic-new'])
        first = case.read_success(case.generate())
        self.assertTrue(first[-1]['disabled'])
        self.assertEqual([m['name'] for m in first[-1]['models']], [core.DISABLED_MODEL_NAME])
        case.record_catalogues({f'synthetic-{i}': ({groups.COMMON,groups.PRIVATE} if i==0 else {groups.COMMON})
                                for i in range(4)})
        historical = case.read_success(case.generate())
        self.assertTrue(historical[-1]['disabled'])
        self.assertEqual([m['name'] for m in historical[-1]['models']], [core.DISABLED_MODEL_NAME])
        case.attach_batch()
        with_receipts = case.read_success(case.generate())
        self.assertEqual([m['name'] for m in with_receipts[-1]['models']], [groups.COMMON])
        self.assertNotIn(groups.PRIVATE, [m['name'] for m in with_receipts[-1]['models']])

    def test_zero_weight_and_permission_or_quota(self):
        case = self.fixture(groups.SharedEndpointTests)
        case.groups[1]['api-key-entries'][0]['weight'] = 0
        case.prepare()
        case.record_catalogues({'synthetic-0': {groups.PRIVATE}})
        case.attach_batch()
        path = case.directory/'inventory.json'
        records = json.loads(path.read_text(encoding='utf8'))
        site = records[groups.HOST]['site']
        binding = site_inventory.credential_model_binding(case.groups[0]['base-url'], 'synthetic-1', groups.SECTION)
        for reason, expected in [('quota',groups.PRIVATE), ('permission',core.DISABLED_MODEL_NAME)]:
            site['credential_failures'] = {binding: {'section':groups.SECTION, 'http_status':403, 'reason':reason,
                                                     'operator_confirmed':True, 'fetched_at':'2026-12-04'}}
            path.write_text(json.dumps(records), encoding='utf8')
            rows = case.read_success(case.generate())
            self.assertEqual([m['name'] for m in rows[1]['models']], [expected])
            self.assertEqual(rows[1]['api-key-entries'][0]['weight'],0)
            self.assertEqual([m['name'] for m in rows[0]['models']], [groups.PRIVATE])
