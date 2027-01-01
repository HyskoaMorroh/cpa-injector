"""No implicit promotion from retained directories to a current representative."""
import hashlib
import json
import unittest
from unittest.mock import patch

import cpa_account_injector as core
import site_inventory
import test_openai_group_model_scope as groups


class ReconciledBatchTests(unittest.TestCase):
    def setUp(self):
        fixture = groups.SharedEndpointTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.prepare(['synthetic-extra'])
        fixture.record_catalogues({'synthetic-0': {groups.PRIVATE}})
        fixture.attach_batch()
        self.fixture = fixture
        self.path = fixture.directory / 'batch.json'
        self.config = fixture.directory / 'input.yaml'
        self.inv = json.loads((fixture.directory / 'inventory.json').read_text(encoding='utf8'))
        self.batch = json.loads(self.path.read_text(encoding='utf8'))
        self.record = self.batch['directory'][0]
        self.records = self.inv[groups.HOST]['site']['credential_model_lists']
        self.bound = next(iter(self.records))
        self.site = next(iter(self.records.values()))
        self.doc = {groups.SECTION: fixture.groups}
        self.assertEqual(self.batch['source_config_sha256'], hashlib.sha256(self.config.read_bytes()).hexdigest())

    def collect(self, *, digest=None, offline=True, paths=None):
        self.path.write_text(json.dumps(self.batch), encoding='utf8')
        with patch.object(core, 'SITE_MODEL_INVENTORY', self.inv):
            return core._batch_directory_bindings(paths or [self.path], self.config,
                digest or hashlib.sha256(self.config.read_bytes()).hexdigest(), offline=offline,
                scopes=core._configured_credential_scopes(self.doc, ()))

    def use_gemini_receipt(self, suffix='/v1/models'):
        base = f'https://{groups.HOST}'
        section = core.SECTION_GEMINI
        self.doc = {section: [{'base-url': base, 'api-key': 'synthetic-0'}]}
        binding = site_inventory.credential_model_binding(base, 'synthetic-0', section)
        self.records[binding] = self.records.pop(self.bound)
        for rec in (self.site, self.record):
            rec.update(section=section, source=base + suffix, models=['models/gemini-4-carbon'])
        self.record['origin'] = base
        return (groups.HOST, section, binding)

    def test_same_origin_gemini_fallback_matches_own_receipt(self):
        identity = self.use_gemini_receipt()
        bound, report = self.collect()
        self.assertEqual(bound, {identity})
        self.assertEqual(report['live_requests'], 0)
        self.assertEqual(report['matched_directories'], 1)

    def test_gemini_primary_still_matches(self):
        identity = self.use_gemini_receipt('/v1beta/models')
        self.assertEqual(self.collect()[0], {identity})

    def test_gemini_fallback_requires_bound_origin_and_exact_path(self):
        self.use_gemini_receipt()
        base = self.record['origin']
        for origin, suffix in [(None, '/v1/models'), ('https://other.invalid', '/v1/models'),
                               (base + '/other', '/v1/models'), (base, '/other/v1/models'),
                               (base, '/models'), (base, '/v1/models?x=1')]:
            with self.subTest(origin=origin, suffix=suffix):
                self.site['source'] = self.record['source'] = base + suffix
                if origin is None:
                    self.record.pop('origin', None)
                else:
                    self.record['origin'] = origin
                with self.assertRaises(core.InjectorError):
                    self.collect()

    def test_reconcile_without_live_request(self):
        bound, report = self.collect()
        self.assertEqual(bound, {(groups.HOST, groups.SECTION, self.bound)})
        self.assertEqual(report['live_requests'], 0)
        self.assertEqual(report['matched_directories'], 1)
        self.assertEqual(report['sha256'], [hashlib.sha256(self.path.read_bytes()).hexdigest()])

    def test_input_and_mode_checks(self):
        with self.assertRaises(core.InjectorError):
            self.collect(offline=False)
        with self.assertRaises(core.InjectorError):
            self.collect(digest='8' * 64)
        with self.assertRaises(core.InjectorError):
            self.collect(paths=[self.path, self.path])

    def test_time_type_model_and_source_checks(self):
        original = dict(self.record)
        for key, value in [('checked_at', '2026-12-11T23:00:00Z'), ('checked_at', '2026-12-13T00:00:00Z'),
                           ('section', core.SECTION_CODEX), ('host', 'other.invalid'),
                           ('source', 'https://other.invalid/v1/models'), ('models', ['gpt-88.0']),
                           ('models', []), ('evidence_status', 'empty_directory')]:
            with self.subTest(key=key, value=value):
                self.record.update(original)
                self.record[key] = value
                with self.assertRaises(core.InjectorError):
                    self.collect()

    def test_changed_path_even_if_copied_into_inventory(self):
        self.site['source'] = self.record['source'] = f'https://{groups.HOST}/other/v1/models'
        with self.assertRaises(core.InjectorError):
            self.collect()

    def test_correct_url_but_conflicting_origin(self):
        self.record['origin'] = f'https://{groups.HOST}/other'
        with self.assertRaises(core.InjectorError):
            self.collect()

    def test_unique_complete_record_belongs_to_a_configured_key(self):
        self.site['complete'] = False
        with self.assertRaises(core.InjectorError):
            self.collect()
        self.site['complete'] = True
        self.records['8' * 64] = self.site.copy()
        with self.assertRaises(core.InjectorError):
            self.collect()
        self.records.pop(self.bound)
        with self.assertRaises(core.InjectorError):
            self.collect()

    def test_incomplete_and_failed_rows_never_qualify(self):
        original = dict(self.record)
        for key, value in [('evidence_status', 'partial_directory'), ('attempted', False), ('status', 503)]:
            with self.subTest(field=key):
                self.record.update(original)
                self.record[key] = value
                self.assertEqual(self.collect()[0], frozenset())

    def test_empty_complete_directory_is_distinct(self):
        self.site['models'] = self.record['models'] = []
        self.record['evidence_status'] = 'empty_directory'
        self.assertEqual(self.collect()[1]['matched_directories'], 1)

    def test_previous_output_has_to_match_the_same_receipts(self):
        bound, report = self.collect()
        self.config.write_bytes(b'fixture second pass')
        digest = hashlib.sha256(self.config.read_bytes()).hexdigest()
        path = self.config.with_suffix('.summary.json')
        previous = {'output_sha256': digest, 'batch_directory_evidence': report}
        path.write_text(json.dumps(previous), encoding='utf8')
        self.assertEqual(self.collect()[0], bound)
        previous['output_sha256'] = '0' * 64
        path.write_text(json.dumps(previous), encoding='utf8')
        with self.assertRaises(core.InjectorError):
            self.collect()
        previous['output_sha256'] = digest
        path.write_text(json.dumps(previous), encoding='utf8')
        self.batch['changed'] = True
        with self.assertRaises(core.InjectorError):
            self.collect()

    def selection(self):
        selected = {}
        with patch.multiple(core, SITE_MODEL_INVENTORY=self.inv, SCOPE_MODEL_SELECTION={}, SITE_SECTIONS={},
                            PROBE_RESULTS=[], PROBE_REACHABLE_BY_HOST={}, PROBE_SUCCESS_BY_HOST={},
                            PROBE_EMPTY_SECTIONS=set(), ACTIVE_CATALOG={}, SOURCE_KEY_MODELS={},
                            _MODEL_EVIDENCE_CACHE={}, SITE_MODEL_CROSSCHECK={}, RECOVERY_PROBE_MODELS={}):
            core.credential_scope_conflicts(self.doc, scope_selection=selected, batch_bindings=self.collect()[0])
        return {key: models for (_, _, key), models in selected.items()}

    def test_noncanonical_input_keeps_the_original_receipt_binding(self):
        base = 'https://' + groups.HOST
        for group in self.fixture.groups:
            group['base-url'] = base
        other = site_inventory.credential_model_binding(base, 'synthetic-0', groups.SECTION)
        self.records[other] = self.records.pop(self.bound)
        selected = self.selection()
        self.assertEqual(selected['synthetic-1'], (groups.PRIVATE,))

    def test_different_verified_permission_groups_never_share_private_models(self):
        self.site.update(permission_group='one', permission_group_verified=True)
        other = site_inventory.credential_model_binding('https://' + groups.HOST + '/v1', 'synthetic-1', groups.SECTION)
        self.records[other] = dict(self.site, permission_group='two', models=[groups.COMMON])
        selected = self.selection()
        self.assertEqual(selected['synthetic-0'], (groups.PRIVATE,))
        self.assertEqual(selected['synthetic-1'], (groups.COMMON,))
        self.assertEqual(selected['synthetic-2'], (core.DISABLED_MODEL_NAME,))
