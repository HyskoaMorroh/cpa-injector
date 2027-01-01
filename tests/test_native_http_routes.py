"""Claude account routes preserve business policy and publish no credentials."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import config_integrity as integrity
import native_http_routes as routes


def entry(key='synthetic-upstream-one', **changes):
    value = {'api-key': key, 'base-url': 'https://fixture.invalid/tenant', 'native-messages': True,
             'priority': 3, 'weight': 7, 'prefix': 'team', 'models': [
                 {'name': 'claude-private', 'alias': 'claude-visible'}, {'name': 'claude-denied'}],
             'excluded-models': ['claude-denied'], 'headers': {'x-custom': 'keep'}}
    value.update(changes)
    return value


def document(*entries):
    return {'port': 8317, 'api-keys': [' synthetic-local-key '], 'claude-api-key': list(entries),
            'codex-api-key': [{'api-key': 'synthetic-codex-secret', 'base-url': 'https://other.invalid/v1'}]}


def apply(value):
    text = yaml.safe_dump(value, sort_keys=False).splitlines()
    return routes.apply_native_http_routes(core, text, enabled=True)


class NativeHTTPRoutesTests(unittest.TestCase):
    def test_empty_wrong_section_types_are_rejected(self):
        for section in ('claude-api-key', 'codex-api-key'):
            for bad in ({}, '', False, 0, [False]):
                with self.subTest(section=section, kind=type(bad).__name__):
                    source = document(entry())
                    source[section] = bad
                    with self.assertRaises(integrity.ConfigError):
                        routes.validate_native_http_routes(source)

    def test_generation_keeps_every_business_field_and_distinguishes_keys(self):
        source = document(entry(), entry('synthetic-upstream-two'))
        untouched = copy.deepcopy(source)
        lines, count = apply(source)
        actual = yaml.safe_load('\n'.join(lines))
        self.assertEqual(source, untouched)
        self.assertEqual(count, 2)
        ids = []
        for original, generated in zip(source['claude-api-key'], actual['claude-api-key']):
            route = generated.pop('native-http-route')
            ids.append(route['id'])
            self.assertEqual(generated, original)
            self.assertEqual(set(route), {'id', 'grants'})
            self.assertEqual(route['grants'], [{'provider': 'config-inline', 'principal-sha256':
                hashlib.sha256(b'synthetic-local-key').hexdigest()}])
        self.assertEqual(actual, source)
        self.assertNotEqual(ids[0], ids[1])
        self.assertNotIn('synthetic-upstream', json.dumps(ids))

    def test_route_identity_ignores_frontend_rotation_and_unrelated_insertion(self):
        original = document(entry())
        first = routes.plan_native_http_routes(original, enabled=True)[0]['route']['id']
        changed = document(entry('unrelated-synthetic-key'), entry())
        changed['api-keys'] = ['different-synthetic-local-key']
        second = routes.plan_native_http_routes(changed, enabled=True)[1]['route']['id']
        self.assertEqual(first, second)

    def test_owned_refresh_preserves_id_and_comments(self):
        lines, _ = apply(document(entry()))
        first = yaml.safe_load('\n'.join(lines))['claude-api-key'][0]['native-http-route']['id']
        lines.insert(0, '# preserve outside comment')
        lines = [line.replace(' synthetic-local-key ', 'replacement-local-key') for line in lines]
        refreshed, count = routes.apply_native_http_routes(core, lines, enabled=True)
        self.assertEqual(count, 1)
        result = yaml.safe_load('\n'.join(refreshed))
        self.assertEqual(result['claude-api-key'][0]['native-http-route']['id'], first)
        self.assertIn('# preserve outside comment', refreshed)
        self.assertEqual(result['claude-api-key'][0]['native-http-route']['grants'][0]['principal-sha256'],
                         hashlib.sha256(b'replacement-local-key').hexdigest())
        again, count = routes.apply_native_http_routes(core, refreshed, enabled=True)
        self.assertEqual(count, 0)
        self.assertEqual(again, refreshed)

    def test_manual_null_disabled_weight_zero_and_native_false_are_not_enabled(self):
        manual = {'id': 'manual_route_identifier_123', 'grants': []}
        source = document(entry(**{'native-http-route': manual}), entry('second', **{'native-http-route': None}),
                          entry('third', disabled=True), entry('fourth', weight=0),
                          entry('fifth', **{'native-messages': False}))
        lines, count = apply(source)
        self.assertEqual(count, 0)
        self.assertEqual(yaml.safe_load('\n'.join(lines)), source)

    def test_no_frontend_grants_and_ineligible_entries_create_no_route(self):
        source = document(entry())
        source['api-keys'] = []
        self.assertEqual(routes.plan_native_http_routes(source, enabled=True), [])
        source['api-keys'] = ['local-test-key']
        self.assertEqual(routes.plan_native_http_routes(source, enabled=True, eligible_indices=set()), [])

    def test_duplicate_accounts_have_distinct_stable_ids(self):
        source = document(entry(), entry())
        ids = [item['route']['id'] for item in routes.plan_native_http_routes(source, enabled=True)]
        self.assertEqual(len(set(ids)), 2)
        self.assertEqual(ids, [item['route']['id'] for item in routes.plan_native_http_routes(source, enabled=True)])

    def test_cross_protocol_id_conflicts_are_rejected(self):
        route_id = 'cross_protocol_identifier_123'
        source = document(entry(**{'native-http-route': {'id': route_id, 'grants': []}}))
        source['codex-api-key'][0].update({'native-websockets': True, 'native-websocket-route':
            {'id': route_id, 'mode': 'auto', 'grants': []}})
        with self.assertRaises(integrity.ConfigError):
            routes.validate_native_http_routes(source)

    def test_generator_collision_does_not_overwrite_manual_id(self):
        source = document(entry(**{'native-http-route': {'id': 'manual_route_identifier_123', 'grants': []}}),
                          entry('second-key'))
        with self.assertRaises(integrity.ConfigError):
            routes.plan_native_http_routes(source, enabled=True, route_id_factory=lambda: 'manual_route_identifier_123')

    def test_invalid_policy_is_rejected_without_printing_it(self):
        bad_values = ({'id': 'private-secret', 'grants': []},
                      {'id': 'manual_route_identifier_123', 'mode': 'auto', 'grants': []},
                      {'id': 'manual_route_identifier_123', 'grants': [{'provider': 'config-inline',
                        'principal-sha256': 'private-secret'}]})
        for value in bad_values:
            with self.subTest(value=list(value)):
                with self.assertRaises(integrity.ConfigError) as caught:
                    routes.validate_native_http_routes(document(entry(**{'native-http-route': value})))
                self.assertNotIn('private-secret', str(caught.exception))

    def test_manifest_keeps_alias_prefix_exclusions_and_hides_all_keys(self):
        source = document(entry())
        lines, _ = apply(source)
        configured = yaml.safe_load('\n'.join(lines))
        manifest = routes.native_http_route_manifest(configured)
        self.assertEqual(manifest['schema-version'], 1)
        self.assertEqual(len(manifest['routes']), 1)
        exported = manifest['routes'][0]
        self.assertEqual(exported['protocol'], 'claude-messages')
        self.assertEqual(exported['base-path'], '/native/' + exported['id'])
        self.assertEqual(exported['api-base-path'], exported['base-path'] + '/v1')
        self.assertEqual(exported['model-ids'], ['claude-visible', 'team/claude-visible'])
        self.assertNotIn('synthetic-local-key', json.dumps(manifest))
        self.assertNotIn('synthetic-upstream-one', json.dumps(manifest))
        self.assertNotIn('fixture.invalid', json.dumps(manifest))
        configured['claude-api-key'][0]['models'][0]['alias'] = 'synthetic-codex-secret'
        with self.assertRaises(integrity.ConfigError):
            routes.native_http_route_manifest(configured)


if __name__ == '__main__':
    unittest.main()
