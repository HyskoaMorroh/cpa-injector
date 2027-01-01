"""Offline CLI coverage for separately configured providers at one URL."""

import os
import json
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
SECTION = 'openai-compatibility'
HOST = 'group-scope.invalid'
COMMON = 'gpt-99.1-sol'
PRIVATE = 'gpt-99.1-astra'


class SharedEndpointTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.groups = []
        for i in range(4):
            self.groups.append({
                'name': f'group-{i}', 'base-url': f'https://{HOST}/v1', 'priority': 13,
                'api-key-entries': [{'api-key': f'synthetic-{i}', 'weight': i+1}],
                'models': [{'name': name, 'alias': ''} for name in ([COMMON, PRIVATE] if i == 0 else [COMMON])],
            })
        (self.directory/'sites.yaml').write_text(yaml.safe_dump({'sites': [{'host': HOST, 'sections': {
            SECTION: {'mode': 'defaults', 'models': [COMMON, PRIVATE]}}}]}), encoding='utf8')
        (self.directory/'inventory.json').write_text('{}', encoding='utf8')

    def prepare(self, keys=(), flow_keys=False):
        serialized = yaml.safe_dump({SECTION: self.groups}, sort_keys=False)
        if flow_keys:
            for group in self.groups:
                key = group['api-key-entries'][0]
                block = f"  api-key-entries:\n  - api-key: {key['api-key']}\n    weight: {key['weight']}"
                self.assertIn(block,serialized)
                serialized = serialized.replace(block,'  api-key-entries: '+json.dumps([key]),1)
        (self.directory/'input.yaml').write_text('# operator group note\n'+serialized, encoding='utf8')
        originals = [key['api-key'] for entry in self.groups for key in entry['api-key-entries']]
        (self.directory/'accounts.txt').write_text(''.join(f'https://{HOST}/v1,{key},openai\n' for key in [*originals, *keys]), encoding='utf8')

    def attach_batch(self):
        """Turn each synthetic representative observation into a distinct batch receipt."""
        path = self.directory / 'inventory.json'
        data = json.loads(path.read_text(encoding='utf8'))
        rows = []
        for i, record in enumerate(data[HOST]['site']['credential_model_lists'].values()):
            record.update(fetched_at=f'2026-12-12T00:00:{i:02d}Z', source=f'https://{HOST}/v1/models')
            rows.append(dict(host=HOST, source=record['source'], checked_at=record['fetched_at'],
                             status=200, attempted=True, section=SECTION, evidence_status='complete_directory',
                             models=record['models']))
        path.write_text(json.dumps(data), encoding='utf8')
        batch = dict(source_config_sha256=hashlib.sha256((self.directory/'input.yaml').read_bytes()).hexdigest(),
                     started_at='2026-12-12T00:00:00Z', captured_at='2026-12-12T00:01:00Z', directory=rows)
        (self.directory/'batch.json').write_text(json.dumps(batch), encoding='utf8')

    def generate(self, src='input.yaml', dst='output.yaml', *, formal=False, current_page=False):
        runner = ROOT/'cpa_account_injector.py' if formal else ROOT/'tests'/'fixture_generation.py'
        return subprocess.run([sys.executable, '-B', str(runner), '--offline', '--target', 'official',
                               *(['--fixture-current-web-page'] if current_page else []),
                               '--no-contracts', '--no-vendor-sources', '--update-site', HOST, '--config', src,
                               '--out', dst, '--sites', 'sites.yaml', '--accounts', 'accounts.txt', '--site-inventory', 'inventory.json',
                               *(['--batch-directory-evidence', 'batch.json'] if (self.directory/'batch.json').exists() else [])],
                              cwd=self.directory, capture_output=True, env=dict(os.environ, PYTHONIOENCODING='utf-8'),timeout=45)

    def record_catalogues(self, expected):
        base = f'https://{HOST}/v1'
        receipts = {}
        for key, names in expected.items():
            binding = hashlib.sha256(('\0'.join((SECTION, base, key))).encode()).hexdigest()
            receipts[binding] = {'complete': True, 'source': base+'/models', 'section': SECTION,
                                 'fetched_at': '2026-12-12T00:00:00Z', 'models': sorted(names)}
        (self.directory/'inventory.json').write_text(json.dumps({HOST: {'site': {'credential_model_lists': receipts}}}), encoding='utf8')

    def read_success(self, proc, out='output.yaml'):
        self.assertEqual(proc.returncode,0,(proc.stderr or proc.stdout).decode('utf8','replace')[-1500:])
        content = (self.directory/out).read_text('utf-8-sig')
        self.assertIn('# operator group note', content)
        return yaml.safe_load(content)[SECTION]

    def test_two_updates_keep_each_groups_models_keys_and_priority(self):
        self.groups[0]['models'][1]['display-name']='Operator label'
        self.prepare()
        for src,dst in [('input.yaml','output.yaml'),('output.yaml','repeat.yaml')]:
            groups = self.read_success(self.generate(src,dst), dst)
            self.assertEqual([g['name'] for g in groups],[g['name'] for g in self.groups])
            for old,new in zip(self.groups,groups):
                self.assertEqual({m['name'] for m in new['models']},{m['name'] for m in old['models']})
                self.assertEqual(new['api-key-entries'],old['api-key-entries'])
                self.assertEqual(new['priority'], old['priority'])
            self.assertEqual(next(m['display-name'] for m in groups[0]['models'] if m['name']==PRIVATE),'Operator label')

    def test_complete_key_directories_are_preserved_on_repeated_generation(self):
        expected = {g['api-key-entries'][0]['api-key']: {m['name'] for m in g['models']} for g in self.groups}
        self.record_catalogues(expected)
        for shared_provider in (False, True):
            with self.subTest(shared_provider=shared_provider):
                if shared_provider:
                    keys = [g['api-key-entries'][0] for g in self.groups]
                    self.groups = [dict(self.groups[0], **{'api-key-entries': keys})]
                self.prepare()
                for src, dst in [('input.yaml', 'output.yaml'), ('output.yaml', 'repeat.yaml')]:
                    groups = self.read_success(self.generate(src, dst), dst)
                    actual = {k['api-key']: {m['name'] for m in g['models']} for g in groups for k in g['api-key-entries']}
                    self.assertEqual(actual, expected)
                    self.assertEqual(sum(len(g['api-key-entries']) for g in groups), len(expected))
                    weights = {k['api-key']: k['weight'] for g in groups for k in g['api-key-entries']}
                    self.assertEqual(weights, {key: i for i, key in enumerate(expected, 1)})

    def test_new_keys_with_different_complete_directories_are_grouped_by_models(self):
        self.groups = self.groups[:1]
        self.prepare(['synthetic-new-1','synthetic-new-2'])
        expected = {'synthetic-0': {COMMON, PRIVATE}, 'synthetic-new-1': {COMMON}, 'synthetic-new-2': {PRIVATE}}
        self.record_catalogues(expected)
        historical = self.read_success(self.generate())
        retained = {e['api-key']: (g['models'], e['weight']) for g in historical for e in g['api-key-entries']}
        self.assertEqual(set(retained), set(expected))
        self.assertEqual({m['name'] for m in retained['synthetic-0'][0]}, expected['synthetic-0'])
        for key in ('synthetic-new-1', 'synthetic-new-2'):
            self.assertEqual(retained[key], ([{'name': 'cpa-disabled-placeholder', 'alias': ''}], 0))
        self.assertEqual(len(historical), 2)
        self.assertTrue(historical[-1]['disabled'])
        # The former arrival is now in the input file. Old, different directories
        # must neither split this disabled group nor restore its stale model lists.
        again = self.read_success(self.generate('output.yaml', 'dormant.yaml'), 'dormant.yaml')
        self.assertEqual(again, historical)
        self.attach_batch()
        for src, dst in [('input.yaml', 'output.yaml'), ('output.yaml', 'repeat.yaml')]:
            groups = self.read_success(self.generate(src, dst), dst)
            self.assertEqual({k['api-key']: {m['name'] for m in g['models']} for g in groups for k in g['api-key-entries']}, expected)

    def test_no_fresh_scope_preserves_only_its_own_fallback(self):
        self.groups[-1]['models'] = [{'name': 'gpt-88.1-luna', 'alias': ''}]
        self.prepare()
        for src, dst in [('input.yaml', 'output.yaml'), ('output.yaml', 'repeat.yaml')]:
            groups = self.read_success(self.generate(src, dst), dst)
            self.assertEqual([g['models'] for g in groups], [g['models'] for g in self.groups])
            self.assertEqual([g['api-key-entries'] for g in groups], [g['api-key-entries'] for g in self.groups])

    def test_no_eligible_models_disable_only_the_verified_credential(self):
        records = {g['api-key-entries'][0]['api-key']: [m['name'] for m in g['models']]
                   for g in self.groups}
        records['synthetic-3'] = ['unrelated-service']
        self.record_catalogues(records)
        self.groups[-1]['models'] = [{'name':'gpt-88.1-luna','alias':''}]
        self.prepare()
        for src,dst in [('input.yaml','output.yaml'),('output.yaml','repeat.yaml')]:
            groups = self.read_success(self.generate(src,dst),dst)
            self.assertEqual([m['name'] for m in groups[-1]['models']], ['cpa-disabled-placeholder'])
            self.assertEqual(groups[-1]['api-key-entries'], [{'api-key': 'synthetic-3', 'weight': 0}])
            self.assertEqual([g['api-key-entries'] for g in groups[:3]], [g['api-key-entries'] for g in self.groups[:3]])
            self.assertEqual([{m['name'] for m in g['models']} for g in groups[:3]], [{COMMON, PRIVATE}, {COMMON}, {COMMON}])
            self.assertFalse(groups[0].get('disabled',False))

    def test_single_provider_keeps_site_selection(self):
        self.groups=self.groups[1:2]
        self.prepare()
        group = self.read_success(self.generate())[0]
        self.assertEqual({m['name'] for m in group['models']}, {COMMON})
        self.record_catalogues({'synthetic-1': [COMMON, PRIVATE]})
        group = self.read_success(self.generate())[0]
        self.assertEqual({m['name'] for m in group['models']},{COMMON,PRIVATE})

    def test_no_directory_cannot_grant_new_keys_the_operator_list(self):
        self.prepare(['synthetic-new-1', 'synthetic-new-2'])
        groups = self.read_success(self.generate())
        self.assertEqual(len(groups), 5)
        self.assertEqual(groups[-1]['models'], [{'name': 'cpa-disabled-placeholder', 'alias': ''}])
        self.assertTrue(groups[-1]['disabled'])
        self.assertEqual({k['api-key']: k['weight'] for k in groups[-1]['api-key-entries']},
                         {'synthetic-new-1': 0, 'synthetic-new-2': 0})
        self.assertEqual([g['api-key-entries'] for g in groups[:4]], [g['api-key-entries'] for g in self.groups])

    def test_new_keys_share_only_the_substantiated_common_models(self):
        self.record_catalogues({g['api-key-entries'][0]['api-key']: [m['name'] for m in g['models']]
                                for g in self.groups})
        self.prepare(['synthetic-new-1','synthetic-new-2'])
        # Historical peers alone must not supply the common range.
        prior = self.read_success(self.generate())
        self.assertTrue(prior[-1]['disabled'])
        self.assertEqual([m['name'] for m in prior[-1]['models']], ['cpa-disabled-placeholder'])
        self.attach_batch()
        for src,dst in [('input.yaml','output.yaml'),('output.yaml','repeat.yaml')]:
            groups = self.read_success(self.generate(src,dst),dst)
            self.assertEqual(len(groups),5)
            self.assertEqual([g['api-key-entries'] for g in groups[:4]],[g['api-key-entries'] for g in self.groups])
            self.assertEqual([m['name'] for m in groups[-1]['models']],[COMMON])
            self.assertEqual({k['api-key'] for k in groups[-1]['api-key-entries']},{'synthetic-new-1','synthetic-new-2'})
            self.assertEqual(groups[-1]['priority'], self.groups[-1]['priority'])
            self.assertTrue(all(k['weight'] == 1 for k in groups[-1]['api-key-entries']))

    def test_empty_intersection_preserves_only_active_history(self):
        self.groups[2]['models'] = [{'name': PRIVATE, 'alias': ''}]
        self.groups[3]['api-key-entries'][0]['weight'] = 0
        self.prepare(['synthetic-new'])
        self.record_catalogues({'synthetic-0': [COMMON], 'synthetic-1': ['grok-9']})
        for src, dst in [('input.yaml', 'output.yaml'), ('output.yaml', 'repeat.yaml')]:
            rows = self.read_success(self.generate(src, dst), dst)
            keyed = {k['api-key']: (r, k) for r in rows for k in r['api-key-entries']}
            self.assertEqual(len(keyed), 5)
            for key, (row, entry) in keyed.items():
                expected = {'synthetic-0': COMMON, 'synthetic-2': PRIVATE}.get(key)
                self.assertEqual([m['name'] for m in row['models']], [expected or 'cpa-disabled-placeholder'], key)
                if not expected:
                    self.assertTrue(row.get('disabled') or entry.get('weight') == 0, key)
                if key == 'synthetic-2':
                    self.assertEqual(entry['weight'], 3)
                    self.assertFalse(row.get('disabled'))

    def test_source_history_is_scoped_by_complete_address(self):
        import cpa_account_injector as core
        from unittest.mock import patch
        base = self.groups[0]['base-url']
        self.groups[1]['disabled'] = True
        with patch.multiple(core, SOURCE_KEY_MODELS={}, SOURCE_MODEL_SETS={}, SITE_SECTIONS={}):
            core._remember_source_models({SECTION: self.groups})
            def lookup(addr, key='synthetic-0'):
                return core._source_model_fallback(SECTION, HOST, addr, (key,))
            self.assertEqual(lookup(base), [COMMON, PRIVATE])
            self.assertEqual(lookup(base, 'synthetic-1'), [])
            self.assertEqual(lookup(base.replace('/v1', '/other/v1')), [])

    def test_new_key_without_common_model_uses_disabled_group(self):
        self.groups[0]['models']=[{'name':PRIVATE,'alias':''}]
        self.prepare(['synthetic-new'])
        groups=self.read_success(self.generate())
        self.assertEqual(len(groups),5)
        self.assertEqual(groups[-1]['models'],[{'name':'cpa-disabled-placeholder','alias':''}])
        self.assertTrue(groups[-1]['disabled'])

    def test_append_to_equal_groups_keeps_each_flow_style_key(self):
        self.groups[0]['models']=[{'name':COMMON,'alias':''}]
        self.prepare(['synthetic-new'],flow_keys=True)
        # Matching operator lists alone give the new credential no coverage.
        unverified = self.read_success(self.generate())
        self.assertEqual(len(unverified), 5)
        self.assertEqual([g['api-key-entries'] for g in unverified[:4]], [g['api-key-entries'] for g in self.groups])
        self.assertEqual(unverified[-1]['api-key-entries'], [{'api-key':'synthetic-new', 'weight':0}])
        self.assertTrue(unverified[-1]['disabled'])
        # A complete common catalogue still permits an in-place append.
        entry = {'source': f'https://{HOST}/pricing', 'complete': True, 'fetched_at': '2026-12-04T00:00:01Z', 'models': [COMMON]}
        (self.directory/'inventory.json').write_text(json.dumps({HOST: {SECTION: entry}}),encoding='utf8')
        stale = self.read_success(self.generate())
        self.assertTrue(stale[-1]['disabled'])
        self.assertEqual(stale[-1]['api-key-entries'], [{'api-key': 'synthetic-new', 'weight': 0}])
        groups=self.read_success(self.generate(current_page=True))
        self.assertEqual(len(groups),4)
        self.assertEqual([g['api-key-entries'] for g in groups[:3]],[g['api-key-entries'] for g in self.groups[:3]])
        self.assertEqual([k['api-key'] for k in groups[-1]['api-key-entries']],['synthetic-3','synthetic-new'])

    def test_block_and_multiline_flow_append_preserve_existing_key_and_notes(self):
        self.groups = self.groups[1:2]
        existing = self.groups[0]['api-key-entries'][0]
        existing['proxy-url'] = 'http://example.invalid:9000'
        original = ('  api-key-entries:\n  - api-key: synthetic-1\n    weight: 2\n'
                    '    proxy-url: http://example.invalid:9000')
        variants = {
            'indentless': original + ' # keep per-key note',
            'nested': ('  api-key-entries:\n    - api-key: synthetic-1\n      weight: 2\n'
                       '      proxy-url: http://example.invalid:9000 # keep per-key note'),
            'multiline': ('  api-key-entries: [\n    {api-key: synthetic-1, weight: 2,\n'
                          '     proxy-url: "http://example.invalid:9000"}\n  ] # keep per-key note'),
        }
        for layout, keys in variants.items():
            for verified in (False, True):
                with self.subTest(layout=layout, verified=verified):
                    self.prepare(['synthetic-new'])
                    src = self.directory/'input.yaml'
                    original_text = src.read_text('utf8')
                    self.assertIn(original, original_text)
                    modified = original_text.replace(original, keys).replace('priority: 13', 'priority: 13 # keep priority')
                    src.write_text(modified, 'utf8')
                    self.assertEqual(yaml.safe_load(modified)[SECTION], self.groups)
                    receipt = {'source': f'https://{HOST}/pricing', 'complete': True, 'fetched_at': '2026-12-04T00:00:01Z', 'models': [COMMON]}
                    inventory = {HOST: {SECTION: receipt}} if verified else {}
                    (self.directory/'inventory.json').write_text(json.dumps(inventory), 'utf8')
                    for start, end in [('input.yaml', 'output.yaml'), ('output.yaml', 'again.yaml')]:
                        groups = self.read_success(self.generate(start, end, current_page=verified), end)
                        text = (self.directory/end).read_text('utf-8-sig')
                        self.assertEqual(text.count('# keep per-key note'), 1)
                        self.assertEqual(text.count('# keep priority'), 1)
                        self.assertEqual(groups[0]['priority'], 13)
                        self.assertEqual(groups[0]['api-key-entries'][0], existing)
                        self.assertEqual([m['name'] for m in groups[0]['models']], [COMMON])
                        self.assertFalse(groups[0].get('disabled'))
                        self.assertEqual(len(groups), 1 if verified else 2)
                        self.assertEqual(sum(len(g['api-key-entries']) for g in groups), 2)
                        new = groups[-1]['api-key-entries'][-1]
                        self.assertEqual(new['api-key'], 'synthetic-new')
                        self.assertEqual(new['weight'], int(verified))
                        self.assertNotIn('proxy-url', new)
                        if not verified:
                            self.assertTrue(groups[-1]['disabled'])
                            self.assertEqual(groups[-1]['models'], [{'name': 'cpa-disabled-placeholder', 'alias': ''}])
                    self.assertEqual(src.read_text('utf8'), modified)

    def test_missing_and_commented_empty_sections_stay_lists_after_two_writes(self):
        self.prepare()
        path = self.directory/'input.yaml'
        path.write_text('codex-api-key: [] # keep empty list note\n'+path.read_text('utf8'),encoding='utf8')
        for src,dst in [('input.yaml','output.yaml'),('output.yaml','repeat.yaml')]:
            self.read_success(self.generate(src,dst),dst)
            text=(self.directory/dst).read_text('utf-8-sig')
            document=yaml.safe_load(text)
            for section in ('claude-api-key','gemini-api-key','codex-api-key'):
                self.assertEqual(document[section],[])
            self.assertEqual(len(document[SECTION]),4)
            self.assertIn('# keep empty list note',text)

    def test_different_directories_keep_own_scope_and_do_not_replace_unverified_formal_output(self):
        extra='claude-sonnet-99-1'
        self.groups[0]['models'].append({'name':extra,'alias':''})
        self.prepare(['synthetic-new'])
        lists={}
        for g in self.groups:
            key=g['api-key-entries'][0]['api-key']
            binding=hashlib.sha256((SECTION+'\0'+g['base-url']+'\0'+key).encode()).hexdigest()
            lists[binding]={'complete':True,'source':'offline fixture', 'fetched_at':'2026-12-01',
                            'section':SECTION, 'models':[m['name'] for m in g['models']]}
        (self.directory/'inventory.json').write_text(json.dumps({HOST:{'site':{'credential_model_lists':lists}}}),encoding='utf8')
        self.attach_batch()
        output=self.directory/'config.official.yaml'
        output.write_bytes(b'previous formal output')
        process = self.generate('input.yaml', output.name, formal=True)
        diagnostic=(process.stdout+process.stderr).decode('utf8')
        self.assertNotEqual(process.returncode,0)
        self.assertEqual(output.read_bytes(),b'previous formal output')
        self.assertNotIn('synthetic-', diagnostic)
        process = self.generate()
        diagnostic = (process.stdout + process.stderr).decode('utf8')
        groups = self.read_success(process)
        self.assertEqual(output.read_bytes(), b'previous formal output')
        self.assertEqual({k['api-key']: {m['name'] for m in g['models']} for g in groups for k in g['api-key-entries']},
                         {'synthetic-0': {COMMON, PRIVATE, extra}, 'synthetic-1': {COMMON}, 'synthetic-2': {COMMON},
                          'synthetic-3': {COMMON}, 'synthetic-new': {COMMON}})
        self.assertIn('only_a',diagnostic)
        self.assertIn(extra,diagnostic)
        for index in range(4):
            self.assertNotIn(f'synthetic-{index}',diagnostic)
        for index,record in enumerate(lists.values()):
            record.update(permission_group_verified=True,permission_group='special' if index==0 else 'common')
        (self.directory/'inventory.json').write_text(json.dumps({HOST:{'site':{'credential_model_lists':lists}}}),encoding='utf8')
        self.attach_batch()
        for src,dst in [('input.yaml','output.yaml'),('output.yaml','repeat.yaml')]:
            groups=self.read_success(self.generate(src,dst),dst)
            self.assertEqual([{m['name'] for m in g['models']} for g in groups],
                             [{COMMON,PRIVATE,extra},{COMMON},{COMMON},{COMMON},{'cpa-disabled-placeholder'}])
            # A shared model in two known groups does not establish membership of a new key.
            self.assertTrue(groups[-1]['disabled'])
            self.assertEqual(groups[-1]['api-key-entries'], [{'api-key': 'synthetic-new', 'weight': 0}])
            self.assertEqual(groups[-1]['models'], [{'name': 'cpa-disabled-placeholder', 'alias': ''}])
            self.assertEqual(output.read_bytes(), b'previous formal output')

    def test_quota_denial_and_missing_receipts_share_completed_range_without_reactivating(self):
        self.groups[1]['api-key-entries'][0]['weight'] = 0
        self.prepare()
        binding=lambda key: hashlib.sha256((SECTION+'\0'+self.groups[0]['base-url']+'\0'+key).encode()).hexdigest()
        confirmed = {binding('synthetic-0'): {'complete':True,'source':f'https://{HOST}/v1/models',
                                              'fetched_at':'2026-12-04','section':SECTION,'models':[PRIVATE]}}
        rejected = {'section':SECTION,'http_status':403,'reason':'quota','fetched_at':'2026-12-04',
                    'operator_confirmed':True}
        failures = {binding('synthetic-1'): rejected}
        meta = {HOST:{'site':{'credential_model_lists':confirmed,'credential_failures':failures}}}
        (self.directory/'inventory.json').write_text(json.dumps(meta),encoding='utf8')
        historical = self.read_success(self.generate())
        self.assertEqual([{m['name'] for m in g['models']} for g in historical],
                         [{PRIVATE}, {'cpa-disabled-placeholder'}, {COMMON}, {COMMON}])
        self.attach_batch()
        confirmed[binding('synthetic-0')]['fetched_at'] = '2026-12-12T00:00:00Z'
        groups=self.read_success(self.generate())
        self.assertEqual([{m['name'] for m in g['models']} for g in groups], [{PRIVATE}]*4)
        self.assertEqual(groups[1]['api-key-entries'][0]['weight'],0)
        rejected["reason"]="permission"
        (self.directory/'inventory.json').write_text(json.dumps(meta),encoding='utf8')
        output=self.directory/'output.yaml'
        prior=output.read_bytes()
        result=self.generate()
        denied = self.read_success(result)
        self.assertEqual([{m['name'] for m in g['models']} for g in denied],
                         [{PRIVATE}, {'cpa-disabled-placeholder'}, {PRIVATE}, {PRIVATE}])
        self.assertEqual(denied[1]['api-key-entries'], [{'api-key': 'synthetic-1', 'weight': 0}])
        self.assertEqual([g['api-key-entries'] for g in denied], [g['api-key-entries'] for g in self.groups])
        self.assertNotIn(b'synthetic-', result.stderr + result.stdout)
        self.assertIn(b'permission_denied_key',result.stderr+result.stdout)
        self.assertNotEqual(output.read_bytes(), prior)
        protected = output.read_bytes()
        rejected_write = self.generate(formal=True)
        self.assertNotEqual(rejected_write.returncode, 0)
        self.assertEqual(output.read_bytes(), protected)

        rejected["last_observed"] = {"reason": "quota", "fetched_at": "2026-12-05"}
        (self.directory/'inventory.json').write_text(json.dumps(meta), encoding='utf8')
        recovered = self.read_success(self.generate())
        self.assertEqual([{m['name'] for m in g['models']} for g in recovered], [{PRIVATE}]*4)
        self.assertEqual(recovered[1]['api-key-entries'][0]['weight'], 0)
        rejected.pop("last_observed")

        legacy = hashlib.sha256((self.groups[0]['base-url']+'\0synthetic-1').encode()).hexdigest()
        confirmed[legacy] = dict(next(iter(confirmed.values())), fetched_at="2026-12-04T00:30:00Z")
        rejected["fetched_at"] = "2026-12-04T08:15:00+08:00"
        (self.directory/'inventory.json').write_text(json.dumps(meta), encoding='utf8')
        self.read_success(self.generate())
