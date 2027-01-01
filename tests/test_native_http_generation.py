"""Offline CLI integration using synthetic inputs and a never-executed runtime."""
import hashlib
import json
from unittest.mock import patch
from fixture_directories import current_directory, write_directories
import unittest

import yaml

import test_native_generation_defaults as common
import test_native_http_contract as contract

core = common.core


class NativeHTTPGenerationTests(unittest.TestCase):
    run_main = common.NativeGenerationDefaultsTests.run_main

    def setUp(self):
        common.NativeGenerationDefaultsTests.setUp(self)
        self.stack.enter_context(patch.object(core, '_NATIVE_MESSAGES_DEFAULT', False))
        description = json.loads(self.descriptor.read_text(encoding='utf-8'))
        description['server_schema'] = contract.schema()
        description['capabilities'].update({
            'native-messages': {'section': core.SECTION_CLAUDE, 'type': 'bool'},
            'native-http-route': {'section': core.SECTION_CLAUDE, 'type': '*NativeHTTPRouteConfig'}})
        self.descriptor.write_text(json.dumps(description), encoding='utf-8')
        self.config.write_text('port: 8317\n# keep source comment\napi-keys:\n  - synthetic-local-key\n', encoding='utf-8')
        self.accounts.write_text('https://fixture.invalid/team,synthetic-new-key,claude\n', encoding='utf-8')
        write_directories(self.config, (core.SECTION_CLAUDE, 'https://fixture.invalid/team',
                                        'synthetic-new-key', ['claude-opus-9-1']))
        self.manifest = self.output.parent / 'native-http-routes.json'

    def snapshot(self):
        return {str(path.relative_to(self.base)): path.read_bytes() for path in self.base.rglob('*') if path.is_file()}

    def generated(self):
        return yaml.safe_load(self.output.read_text(encoding='utf-8'))

    def test_verified_runtime_generates_account_route_and_correct_claude_base(self):
        with patch('subprocess.Popen', side_effect=AssertionError('runtime must never execute')):
            with current_directory(core.SECTION_CLAUDE, 'https://fixture.invalid/team', 'synthetic-new-key', ['claude-opus-9-1']):
                self.assertEqual(self.run_main(), 0)
        document = self.generated()
        entry = document[core.SECTION_CLAUDE][0]
        self.assertTrue(entry['native-messages'])
        route = entry['native-http-route']
        self.assertEqual(set(route), {'id', 'grants'})
        self.assertEqual(route['grants'][0]['principal-sha256'], hashlib.sha256(b'synthetic-local-key').hexdigest())
        manifest = json.loads(self.manifest.read_bytes())
        self.assertEqual(manifest['routes'][0]['base-path'], '/native/' + route['id'])
        self.assertEqual(manifest['routes'][0]['api-base-path'], '/native/' + route['id'] + '/v1')
        self.assertNotIn('synthetic-new-key', self.manifest.read_text(encoding='utf-8'))
        self.assertNotIn('fixture.invalid', self.manifest.read_text(encoding='utf-8'))
        self.assertIn('# keep source comment', self.output.read_text(encoding='utf-8'))

    def test_missing_directory_leaves_unknown_key_disabled_without_route(self):
        (self.base / 'site_model_inventory.json').write_text('{}', encoding='utf8')
        self.assertEqual(self.run_main(), 0)
        entry = self.generated()[core.SECTION_CLAUDE][0]
        self.assertEqual(entry['weight'], 0)
        self.assertEqual([m['name'] for m in entry['models']], [core.DISABLED_MODEL_NAME])
        self.assertNotIn('native-http-route', entry)

    def test_no_frontend_identity_means_no_implicit_route_or_inventory(self):
        self.config.write_text('port: 8317\n', encoding='utf-8')
        with current_directory(core.SECTION_CLAUDE, 'https://fixture.invalid/team', 'synthetic-new-key', ['claude-opus-9-1']):
            self.assertEqual(self.run_main(), 0)
        self.assertNotIn('native-http-route', self.generated()[core.SECTION_CLAUDE][0])
        self.assertFalse(self.manifest.exists())

    def test_older_native_messages_runtime_never_emits_new_route(self):
        description = json.loads(self.descriptor.read_text(encoding='utf-8'))
        description['capabilities'].pop('native-http-route')
        self.descriptor.write_text(json.dumps(description), encoding='utf-8')
        with current_directory(core.SECTION_CLAUDE, 'https://fixture.invalid/team', 'synthetic-new-key', ['claude-opus-9-1']):
            self.assertEqual(self.run_main(), 0)
        self.assertTrue(self.generated()[core.SECTION_CLAUDE][0]['native-messages'])
        self.assertNotIn('native-http-route', self.generated()[core.SECTION_CLAUDE][0])
        self.assertFalse(self.manifest.exists())

    def test_custom_manifest_path_cannot_replace_account_input(self):
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main('--native-http-routes', str(self.accounts))
        self.assertEqual(self.snapshot(), before)

    def test_unowned_inventory_preflight_precedes_runtime_or_config_delivery(self):
        self.manifest.parent.mkdir(parents=True)
        self.manifest.write_text('{"private":"synthetic-private-user-file"}', encoding='utf-8')
        before = self.snapshot()
        with self.assertRaises(core.InjectorError) as caught:
            self.run_main()
        self.assertNotIn('synthetic-private-user-file', str(caught.exception))
        self.assertEqual(self.snapshot(), before)

    def test_dry_run_performs_no_writes(self):
        before = self.snapshot()
        self.assertEqual(self.run_main('--dry-run'), 0)
        self.assertEqual(self.snapshot(), before)

    def test_owned_routes_keep_identity_and_refresh_frontend_grant(self):
        with current_directory(core.SECTION_CLAUDE, 'https://fixture.invalid/team', 'synthetic-new-key', ['claude-opus-9-1']):
            self.assertEqual(self.run_main(), 0)
        first = self.generated()[core.SECTION_CLAUDE][0]['native-http-route']['id']
        self.config.write_text(self.output.read_text(encoding='utf-8').replace('synthetic-local-key', 'replacement-local-key'),
                               encoding='utf-8')
        self.assertEqual(self.run_main(), 0)
        route = self.generated()[core.SECTION_CLAUDE][0]['native-http-route']
        self.assertEqual(route['id'], first)
        self.assertEqual(route['grants'][0]['principal-sha256'], hashlib.sha256(b'replacement-local-key').hexdigest())


if __name__ == '__main__':
    unittest.main()
