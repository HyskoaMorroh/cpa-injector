"""End-to-end generator tests use only synthetic files in a temporary tree."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import textwrap
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config_integrity as integrity
import runtime_contracts as runtime
import test_native_generation_defaults as common
import test_native_websockets_contract as ws_contract

core = common.core
FLAG = 'native-websockets'
FIELD = 'native-websocket-route'
MARKER = '# cpa-injector-native-websocket-route v1 sha256='
LOCAL = 'synthetic-existing-local-auth'
USER_ID = 'synthetic_manual_route_001'


class NativeWebsocketGenerationTests(unittest.TestCase):
    run_main = common.NativeGenerationDefaultsTests.run_main

    def setUp(self):
        common.NativeGenerationDefaultsTests.setUp(self)
        self.description = json.loads(self.descriptor.read_text(encoding='utf-8'))
        self.description['server_schema'] = ws_contract.websocket_schema()
        self.description['capabilities'][FLAG] = {'section': core.SECTION_CODEX, 'type': 'bool'}
        self.descriptor.write_text(json.dumps(self.description), encoding='utf-8')
        self.config.write_text('port: 8317\napi-keys:\n  - ' + LOCAL + '\n', encoding='utf-8')
        self.manifest = self.output.parent / 'native-websocket-routes.json'

    def entries(self):
        return yaml.safe_load(self.output.read_text(encoding='utf-8'))[core.SECTION_CODEX]

    def snapshot(self):
        return {str(path.relative_to(self.base)): path.read_bytes() for path in self.base.rglob('*') if path.is_file()}

    def existing(self, **fields):
        entry = {'api-key': 'synthetic-new-key', 'base-url': 'https://fixture.invalid/team/v1',
                 'prefix': 'team', 'models': [{'name': 'gpt-9.1', 'alias': 'gpt-private',
                                               'display-name': 'keep display metadata'}],
                 'excluded-models': ['gpt-denied*'], 'headers': {'x-custom': 'keep header'}}
        entry.update(fields)
        self.config.write_text(yaml.safe_dump({'port': 8317, 'api-keys': [LOCAL],
                                               core.SECTION_CODEX: [entry]}, sort_keys=False), encoding='utf-8')

    def test_actual_ws_runtime_generates_owned_route_and_secret_free_manifest(self):
        self.assertEqual(self.run_main(), 0)
        entry = self.entries()[0]
        self.assertTrue(entry[FLAG])
        route = entry[FIELD]
        self.assertEqual(route['mode'], 'auto')
        self.assertRegex(route['id'], r'^[A-Za-z0-9_-]{22,128}$')
        self.assertEqual(route['grants'], [{'provider': 'config-inline', 'principal-sha256':
                          hashlib.sha256(LOCAL.encode()).hexdigest()}])
        self.assertIn(MARKER, self.output.read_text(encoding='utf-8'))
        inventory = json.loads(self.manifest.read_text(encoding='utf-8'))
        self.assertEqual(inventory['routes'][0]['base-path'], '/native/' + route['id'] + '/v1')
        for hidden in (LOCAL, 'synthetic-new-key', 'fixture.invalid'):
            self.assertNotIn(hidden, self.manifest.read_text(encoding='utf-8'))

    def test_old_capability_with_future_public_schema_and_no_local_keys_never_inject(self):
        old = copy.deepcopy(self.description)
        old['capabilities'].pop(FLAG)
        self.descriptor.write_text(json.dumps(old), encoding='utf-8')
        self.assertEqual(self.run_main(), 0)
        self.assertNotIn(FLAG, self.entries()[0])
        self.assertNotIn(FIELD, self.entries()[0])
        self.assertFalse(self.manifest.exists())
        self.descriptor.write_text(json.dumps(self.description), encoding='utf-8')
        self.config.write_text('port: 8317\n', encoding='utf-8')
        self.assertEqual(self.run_main(), 0)
        self.assertNotIn(FLAG, self.entries()[0])
        self.assertFalse(self.manifest.exists())

    def test_explicit_false_and_unowned_manual_route_are_preserved(self):
        for fields in ({FLAG: False}, {FLAG: True, FIELD: {'id': USER_ID, 'mode': 'framed', 'grants': []}},
                       {FIELD: {'id': USER_ID, 'mode': 'auto', 'grants': []}}):
            with self.subTest(fields=list(fields)):
                self.existing(**fields)
                self.assertEqual(self.run_main(), 0)
                entry = self.entries()[0]
                for name, value in fields.items():
                    self.assertEqual(entry[name], value)
                if FLAG not in fields:
                    self.assertNotIn(FLAG, entry)
                self.assertNotIn(MARKER, self.output.read_text(encoding='utf-8'))

    def test_route_provenance_refreshes_revoked_auth_preserving_id_and_all_other_policy(self):
        self.existing()
        self.assertEqual(self.run_main(), 0)
        initial = self.entries()[0]
        generated = self.output.read_text(encoding='utf-8')
        self.config.write_text(generated.replace(LOCAL, 'synthetic-replacement-local'), encoding='utf-8')
        self.assertEqual(self.run_main('--no-update-existing'), 0)
        self.assertEqual(self.entries()[0][FIELD], initial[FIELD])
        self.assertEqual(self.run_main(), 0)
        refreshed = self.entries()[0]
        self.assertEqual(refreshed[FIELD]['id'], initial[FIELD]['id'])
        self.assertEqual(refreshed[FIELD]['grants'], [{'provider': 'config-inline', 'principal-sha256':
            hashlib.sha256(b'synthetic-replacement-local').hexdigest()}])
        self.assertEqual({k: v for k, v in initial.items() if k != FIELD},
                         {k: v for k, v in refreshed.items() if k != FIELD})

    def test_modified_route_or_marker_removal_withdraws_automatic_ownership(self):
        self.assertEqual(self.run_main(), 0)
        generated = self.output.read_text(encoding='utf-8')
        for text in (generated.replace('mode: "auto"', 'mode: "framed"'),
                     '\n'.join(line for line in generated.splitlines() if MARKER not in line) + '\n'):
            self.config.write_text(text.replace(LOCAL, 'synthetic-new-local'), encoding='utf-8')
            prior = yaml.safe_load(self.config.read_text(encoding='utf-8'))[core.SECTION_CODEX][0][FIELD]
            self.assertEqual(self.run_main(), 0)
            self.assertEqual(self.entries()[0][FIELD], prior)

    def test_owned_generation_is_byte_idempotent(self):
        self.assertEqual(self.run_main(), 0)
        first, inventory = self.output.read_bytes(), self.manifest.read_bytes()
        self.config.write_bytes(first)
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.output.read_bytes(), first)
        self.assertEqual(self.manifest.read_bytes(), inventory)

    def test_immutable_source_repeat_generation_keeps_config_manifest_and_client_path(self):
        source = self.config.read_bytes()
        self.assertEqual(self.run_main(), 0)
        first = {'config': hashlib.sha256(self.output.read_bytes()).hexdigest(),
                 'manifest': hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
                 'route': self.entries()[0][FIELD]['id']}
        self.assertEqual(self.config.read_bytes(), source)
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.config.read_bytes(), source)
        self.assertEqual({'config': hashlib.sha256(self.output.read_bytes()).hexdigest(),
                          'manifest': hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
                          'route': self.entries()[0][FIELD]['id']}, first)

    def test_independent_python_processes_generate_identical_bytes_from_immutable_source(self):
        script = textwrap.dedent(r'''
            import hashlib, json, os, sys
            from pathlib import Path
            from unittest.mock import patch
            stage = Path(sys.argv[1])
            sys.path[:0] = [str(stage), str(stage / 'tests')]
            import test_native_websockets_generation as checks
            case = checks.NativeWebsocketGenerationTests('test_actual_ws_runtime_generates_owned_route_and_secret_free_manifest')
            case.setUp()
            try:
                source = case.config.read_bytes()
                with patch.object(checks.core._dt, 'date') as date:
                    date.today.return_value.isoformat.return_value = '2040-01-02'
                    case.run_main()
                result = {'config': hashlib.sha256(case.output.read_bytes()).hexdigest(),
                          'manifest': hashlib.sha256(case.manifest.read_bytes()).hexdigest(),
                          'source': hashlib.sha256(source).hexdigest(),
                          'source_unchanged': case.config.read_bytes() == source,
                          'route': case.entries()[0][checks.FIELD]['id'], 'pid': os.getpid(),
                          'workspace': hashlib.sha256(str(case.base).encode()).hexdigest()}
                print(json.dumps(result, sort_keys=True))
            finally:
                case.doCleanups()
        ''')
        stage = Path(__file__).resolve().parents[1]
        runs = [subprocess.run([sys.executable, '-I', '-B', '-c', script, str(stage)],
                    cwd=self.base, check=True, capture_output=True, text=True,
                    encoding='utf-8', timeout=30) for _ in range(2)]
        first, second = (json.loads(run.stdout) for run in runs)
        self.assertNotEqual(first.pop('pid'), second.pop('pid'))
        self.assertNotEqual(first.pop('workspace'), second.pop('workspace'))
        self.assertTrue(first['source_unchanged'] and second['source_unchanged'])
        self.assertEqual(first, second)

    def test_dry_run_checks_complete_plan_and_has_zero_writes(self):
        before = self.snapshot()
        self.assertEqual(self.run_main('--dry-run'), 0)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(getattr(core, '_NATIVE_WEBSOCKETS_DEFAULT', True))

    def test_manifest_all_collisions_fail_before_any_runtime_config_or_backup_write(self):
        for target in (self.config, self.accounts, self.descriptor, self.binary,
                       self.base / 'models-cache.json', self.output):
            with self.subTest(target=target.name):
                before = self.snapshot()
                with self.assertRaises(core.InjectorError):
                    self.run_main('--native-websocket-routes', str(target))
                self.assertEqual(self.snapshot(), before)
        conflict = self.output.parent / 'operator.json'
        conflict.parent.mkdir()
        conflict.write_text('{"operator":"owned"}', encoding='utf-8')
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main('--native-websocket-routes', str(conflict), '--dry-run')
        self.assertEqual(self.snapshot(), before)

    def test_runtime_or_launcher_collision_is_also_caught_in_dry_run_before_writes(self):
        self.output.parent.mkdir()
        destination = self.output.parent / ('CPA-native-' + hashlib.sha256(common.BINARY).hexdigest()[:12] + '.exe')
        destination.write_bytes(b'synthetic operator binary')
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main('--dry-run')
        self.assertEqual(self.snapshot(), before)

    def test_schema_failure_and_failure_path_reset_ws_default_without_files(self):
        original = runtime.validate_output_schema
        def reject_ws(_core, contract, document):
            self.assertTrue(document[core.SECTION_CODEX][0][FLAG])
            self.assertTrue(core._NATIVE_WEBSOCKETS_DEFAULT)
            raise runtime.RuntimeContractError('synthetic gate rejection')
        before = self.snapshot()
        with patch.object(runtime, 'validate_output_schema', side_effect=reject_ws):
            with self.assertRaises(core.InjectorError):
                self.run_main()
        self.assertEqual(self.snapshot(), before)
        self.assertIs(core._NATIVE_WEBSOCKETS_DEFAULT, False)
        self.assertIs(runtime.validate_output_schema, original)

    def test_manifest_cli_requires_actual_ws_capability(self):
        description = copy.deepcopy(self.description)
        description['capabilities'].pop(FLAG)
        self.descriptor.write_text(json.dumps(description), encoding='utf-8')
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main('--native-websocket-routes', str(self.manifest))
        self.assertEqual(self.snapshot(), before)

    def test_all_revoked_auth_refreshes_owned_route_to_no_grants_and_empty_inventory(self):
        self.assertEqual(self.run_main(), 0)
        route_id = self.entries()[0][FIELD]['id']
        self.config.write_text(self.output.read_text(encoding='utf-8').replace('  - ' + LOCAL, '  # local key revoked'),
                               encoding='utf-8')
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.entries()[0][FIELD]['id'], route_id)
        self.assertEqual(self.entries()[0][FIELD]['grants'], [])
        self.assertEqual(json.loads(self.manifest.read_text(encoding='utf-8'))['routes'], [])

    def test_disabled_routes_clear_owned_inventory_instead_of_leaving_stale_paths(self):
        self.assertEqual(self.run_main(), 0)
        self.config.write_text(self.output.read_text(encoding='utf-8').replace('native-websockets: true',
                                                                               'native-websockets: false'), encoding='utf-8')
        self.assertEqual(self.run_main(), 0)
        self.assertFalse(self.entries()[0][FLAG])
        self.assertEqual(json.loads(self.manifest.read_text(encoding='utf-8'))['routes'], [])

    def test_manifest_collisions_with_launcher_runtime_directory_and_hardlinks_are_preflighted(self):
        self.output.parent.mkdir()
        binary_hash = hashlib.sha256(common.BINARY).hexdigest()[:12]
        config_hash = hashlib.sha256(self.output.name.encode()).hexdigest()[:12]
        targets = [self.output.parent / ('CPA-native-' + binary_hash + '.exe'),
                   self.output.parent / ('start-CPA-' + binary_hash + '-' + config_hash + '.cmd'),
                   self.output.parent]
        for target in targets:
            with self.subTest(target=target.name):
                before = self.snapshot()
                with self.assertRaises(core.InjectorError):
                    self.run_main('--native-websocket-routes', str(target), '--dry-run')
                self.assertEqual(self.snapshot(), before)
        hardlink = self.base / 'synthetic-account-hardlink.json'
        try:
            hardlink.hardlink_to(self.accounts)
        except OSError:
            self.skipTest('File-system hard links are unavailable')
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main('--native-websocket-routes', str(hardlink), '--dry-run')
        self.assertEqual(self.snapshot(), before)

    def test_custom_manifest_target_is_written_and_source_account_permissions_remain_unchanged(self):
        custom = self.base / 'client' / 'routes.json'
        self.existing()
        source = yaml.safe_load(self.config.read_text(encoding='utf-8'))
        self.assertEqual(self.run_main('--native-websocket-routes', str(custom)), 0)
        generated = yaml.safe_load(self.output.read_text(encoding='utf-8'))
        self.assertEqual(generated['api-keys'], source['api-keys'])
        # 2.9.2：生成配置不写模型名前缀，源配置的 prefix 不进入输出。
        self.assertNotIn('prefix', generated[core.SECTION_CODEX][0])
        self.assertEqual(generated[core.SECTION_CODEX][0]['excluded-models'], ['gpt-denied*'])
        self.assertEqual(generated[core.SECTION_CODEX][0]['models'][0]['alias'], 'gpt-private')
        self.assertEqual(generated[core.SECTION_CODEX][0]['models'][0]['display-name'], 'keep display metadata')
        # 去掉 prefix 后，路由清单也只剩不带前缀的模型 ID。
        self.assertEqual(json.loads(custom.read_text(encoding='utf-8'))['routes'][0]['model-ids'],
                         ['gpt-private'])
        self.assertFalse(self.manifest.exists())

    def test_backup_manifest_collisions_and_existing_different_backup_fail_before_deployment(self):
        with patch.object(core._dt, 'datetime') as clock:
            clock.now.return_value.strftime.return_value = 'synthetic-fixed-stamp'
            backup = Path(str(self.config) + '.bak-synthetic-fixed-stamp')
            before = self.snapshot()
            with self.assertRaises(core.InjectorError):
                self.run_main('--in-place', '--native-websocket-routes', str(backup), '--dry-run')
            self.assertEqual(self.snapshot(), before)
            backup.write_bytes(b'synthetic operator backup')
            before = self.snapshot()
            with self.assertRaises(core.InjectorError):
                self.run_main('--in-place', '--dry-run')
            self.assertEqual(self.snapshot(), before)

    def test_config_output_directory_and_account_hardlink_fail_before_deployment(self):
        self.output.mkdir(parents=True)
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main('--dry-run')
        self.assertEqual(self.snapshot(), before)
        self.output.rmdir()
        try:
            self.output.hardlink_to(self.accounts)
        except OSError:
            self.skipTest('File-system hard links are unavailable')
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main('--dry-run')
        self.assertEqual(self.snapshot(), before)

    def test_explicit_site_true_without_route_is_completed_after_normal_merger_validation(self):
        common.NativeGenerationDefaultsTests.write_sites(self, props={FLAG: True})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertTrue(self.entries()[0][FLAG])
        self.assertIn(FIELD, self.entries()[0])
        self.assertIn(MARKER, self.output.read_text(encoding='utf-8'))

    def test_explicit_site_true_overrides_false_without_route_with_no_update_existing(self):
        self.existing(**{FLAG: False})
        common.NativeGenerationDefaultsTests.write_sites(self, props={FLAG: True})
        self.assertEqual(self.run_main('--no-update-existing', sites=True), 0)
        self.assertTrue(self.entries()[0][FLAG])
        self.assertIn(FIELD, self.entries()[0])

    def test_source_true_without_route_and_manual_null_are_not_repaired(self):
        self.existing(**{FLAG: True})
        common.NativeGenerationDefaultsTests.write_sites(self, props={FLAG: True})
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main(sites=True)
        self.assertEqual(self.snapshot(), before)
        self.existing(**{FLAG: False})
        common.NativeGenerationDefaultsTests.write_sites(self, props={FLAG: True, FIELD: None})
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main(sites=True)
        self.assertEqual(self.snapshot(), before)

    def test_pending_site_true_still_fails_final_schema_without_existing_local_auth(self):
        self.config.write_text('port: 8317\n', encoding='utf-8')
        common.NativeGenerationDefaultsTests.write_sites(self, props={FLAG: True})
        before = self.snapshot()
        with patch.object(runtime, 'validate_output_schema', wraps=runtime.validate_output_schema) as final_gate:
            with self.assertRaises(core.InjectorError):
                self.run_main(sites=True)
            self.assertTrue(final_gate.called)
            self.assertTrue(final_gate.call_args.args[2][core.SECTION_CODEX][0][FLAG])
            self.assertNotIn(FIELD, final_gate.call_args.args[2][core.SECTION_CODEX][0])
        self.assertEqual(self.snapshot(), before)

    def test_explicit_site_manual_route_is_preserved_without_automatic_marker(self):
        route = {'id': USER_ID, 'mode': 'framed', 'grants': []}
        common.NativeGenerationDefaultsTests.write_sites(self, props={FLAG: True, FIELD: route})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(self.entries()[0][FIELD], route)
        self.assertNotIn(MARKER, self.output.read_text(encoding='utf-8'))

    def test_native_ws_is_independent_and_never_enables_legacy_shared_websocket_flag(self):
        self.assertEqual(self.run_main(), 0)
        self.assertTrue(self.entries()[0][FLAG])
        self.assertNotIn('websockets', self.entries()[0])
        self.existing(websockets=False)
        self.assertEqual(self.run_main(), 0)
        self.assertTrue(self.entries()[0][FLAG])
        self.assertFalse(self.entries()[0]['websockets'])
        self.assertEqual(len(json.loads(self.manifest.read_bytes())['routes']), 1)

    def test_unadmittable_manual_opaque_route_fails_inventory_before_any_deployment(self):
        route = {'id': USER_ID, 'mode': 'opaque', 'grants': [{'provider': 'config-inline',
                 'principal-sha256': hashlib.sha256(LOCAL.encode()).hexdigest(), 'allow-opaque': True}]}
        self.existing(**{FLAG: True, FIELD: route})
        before = self.snapshot()
        with self.assertRaises(core.InjectorError):
            self.run_main()
        self.assertEqual(self.snapshot(), before)

    def test_opaque_section_and_key_error_rules_are_rejected_from_complete_final_document(self):
        route = {'id': USER_ID, 'mode': 'opaque', 'grants': [{'provider': 'config-inline',
                 'principal-sha256': hashlib.sha256(LOCAL.encode()).hexdigest(), 'allow-opaque': True}]}
        rules = [{'status': 429, 'match': ['synthetic policy match'], 'action': 'stop-and-cooldown'}]
        for scope in ('section', 'key'):
            with self.subTest(scope=scope):
                self.existing(**{FLAG: True, FIELD: route})
                common.NativeGenerationDefaultsTests.write_sites(self,
                    props={'request-scoped-errors': rules} if scope == 'section' else {},
                    key_props={'synthetic-new-key': {'request-scoped-errors': rules}} if scope == 'key' else {})
                before = self.snapshot()
                with patch.object(integrity, 'native_websocket_route_manifest', wraps=integrity.native_websocket_route_manifest) as inventory:
                    with self.assertRaises(core.InjectorError) as error:
                        self.run_main('--no-update-existing', sites=True)
                    self.assertTrue(inventory.called)
                    self.assertEqual(inventory.call_args.args[0][core.SECTION_CODEX][0]['request-scoped-errors'], rules)
                    self.assertIn('request-scoped', str(error.exception))
                self.assertEqual(self.snapshot(), before)


class NativeWebsocketProvenanceScopeTests(unittest.TestCase):
    def test_marker_shaped_scalar_wrong_level_and_duplicate_markers_do_not_grant_ownership(self):
        route = {'id': USER_ID, 'mode': 'auto', 'grants': []}
        digest = integrity.native_websocket_route_digest(route)
        text = ('api-keys: [synthetic-new-local]\ncodex-api-key:\n'
                '  - api-key: synthetic-upstream\n    base-url: https://fixture.invalid/v1\n'
                '    native-websockets: true\n    native-websocket-route:\n'
                '      # cpa-injector-native-websocket-route v1 sha256=' + digest + '\n'
                '      id: ' + USER_ID + '\n      mode: auto\n      grants: []\n')
        self.assertEqual(integrity.native_websocket_route_owners(core, text.splitlines()), {0: digest})
        for changed in (text.replace('      # cpa-', '        # cpa-'),
                        text.replace('      id: ', '      # cpa-injector-native-websocket-route v1 sha256=' + digest + '\n      id: '),
                        text.replace('      # cpa-', '      note: |\n        # cpa-')):
            self.assertEqual(integrity.native_websocket_route_owners(core, changed.splitlines()), {})

    def test_credential_header_tokens_are_never_exported_as_model_aliases(self):
        for name in ('Authorization', 'x-api-key', 'X-Goog-Api-Key', 'Proxy-Authorization'):
            for value in ('synthetic-header-secret', 'Bearer synthetic-header-secret'):
                document = {'codex-api-key': [{'native-websockets': True,
                    'native-websocket-route': {'id': USER_ID, 'grants': []},
                    'headers': {name: value}, 'models': [{'name': 'gpt-9.1', 'alias': 'synthetic-header-secret'}]}]}
                with self.assertRaises(integrity.ConfigError) as error:
                    integrity.native_websocket_route_manifest(document)
                self.assertNotIn('synthetic-header-secret', str(error.exception))

    def test_manifest_rejects_wrong_model_prefix_alias_and_name_types_without_values(self):
        source = {'codex-api-key': [{'native-websockets': True,
                  'native-websocket-route': {'id': USER_ID, 'mode': 'auto', 'grants': []},
                  'models': [{'name': 'gpt-9.1'}]}]}
        for field, bad in (('prefix', ['synthetic-sensitive']), ('excluded-models', [123]),
                           ('models', [{'name': ['synthetic-sensitive']}]),
                           ('models', [{'name': 'gpt-9.1', 'alias': {'synthetic-sensitive': True}}])):
            document = copy.deepcopy(source)
            document['codex-api-key'][0][field] = bad
            with self.assertRaises(integrity.ConfigError) as error:
                integrity.native_websocket_route_manifest(document)
            self.assertNotIn('synthetic-sensitive', str(error.exception))

    def test_empty_wrong_type_local_auth_and_prefix_policy_are_not_coerced(self):
        for bad in ({}, '', False, [123]):
            document = {'api-keys': bad, 'codex-api-key': []}
            with self.assertRaises(integrity.ConfigError):
                integrity.plan_native_websocket_routes(document, enabled=True)
            with self.assertRaises(integrity.ConfigError):
                integrity.native_websocket_route_manifest(document)
        with self.assertRaises(integrity.ConfigError):
            integrity.native_websocket_route_manifest({'force-model-prefix': 'true', 'codex-api-key': []})

    def test_opaque_manifest_rejects_known_unadmittable_policy_without_changing_manual_route(self):
        principal = hashlib.sha256(LOCAL.encode()).hexdigest()
        document = {'api-keys': [LOCAL], 'codex-api-key': [{FLAG: True, FIELD: {
            'id': USER_ID, 'mode': 'opaque', 'grants': [{'provider': 'config-inline',
            'principal-sha256': principal, 'allow-opaque': True}]}, 'models': []}]}
        self.assertEqual(integrity.native_websocket_route_manifest(document)['routes'][0]['mode'], 'opaque')
        for mutate in (lambda d: d['codex-api-key'][0].update(models=[{'name': 'gpt-finite'}]),
                       lambda d: d['codex-api-key'][0].update(**{'excluded-models': ['gpt-denied']}),
                       lambda d: d.update(payload={'override': [{'params': {'store': False}}]}),
                       lambda d: d['codex-api-key'][0][FIELD]['grants'][0].update(**{'allow-opaque': False}),
                       lambda d: d['codex-api-key'][0][FIELD]['grants'][0].update(provider='custom-provider')):
            bad = copy.deepcopy(document)
            mutate(bad)
            before = copy.deepcopy(bad)
            with self.assertRaises(integrity.ConfigError):
                integrity.native_websocket_route_manifest(bad)
            self.assertEqual(bad, before)

    def test_opaque_error_rule_scope_matches_actual_api_key_go_source(self):
        rules = [{'status': 429, 'match': ['synthetic error'], 'action': 'stop-and-cooldown'}]
        document = {'api-keys': [LOCAL], 'codex-api-key': [{FLAG: True, FIELD: {
            'id': USER_ID, 'mode': 'opaque', 'grants': [{'provider': 'config-inline',
            'principal-sha256': hashlib.sha256(LOCAL.encode()).hexdigest(), 'allow-opaque': True}]}, 'models': []}]}
        oauth_only = copy.deepcopy(document)
        oauth_only['oauth-request-scoped-errors'] = {'codex': rules}
        self.assertEqual(len(integrity.native_websocket_route_manifest(oauth_only)['routes']), 1)
        document['codex-api-key'][0]['request-scoped-errors'] = rules
        before = copy.deepcopy(document)
        with self.assertRaises(integrity.ConfigError) as error:
            integrity.native_websocket_route_manifest(document)
        self.assertIn('request-scoped', str(error.exception))
        self.assertEqual(document, before)


class NativeWebsocketDeterministicIdentityTests(unittest.TestCase):
    def document(self):
        return {'api-keys': [LOCAL], 'codex-api-key': [{'api-key': 'synthetic-upstream-key',
            'base-url': 'https://fixture.invalid/tenant/v1', 'prefix': 'team',
            'models': [{'name': 'gpt-9.1'}]}]}

    def plans(self, document, **kwargs):
        return integrity.plan_native_websocket_routes(document, enabled=True, **kwargs)

    def route_id(self, document):
        return self.plans(document)[0]['route']['id']

    def test_default_id_is_stable_private_and_independent_of_local_grants_and_nonidentity_policy(self):
        source = self.document()
        before = copy.deepcopy(source)
        first = self.plans(source)
        self.assertEqual(self.plans(copy.deepcopy(source)), first)
        self.assertRegex(first[0]['route']['id'], r'^[A-Za-z0-9_-]{43}$')
        for modify in (lambda d: d.update(**{'api-keys': ['synthetic-rotated-local-auth']}),
                       lambda d: d['codex-api-key'][0].update(models=[{'name': 'gpt-other'}]),
                       lambda d: d['codex-api-key'][0].update(headers={'x-custom': 'changed'}),
                       lambda d: d['codex-api-key'][0].update(**{'proxy-url': 'https://proxy.invalid:8080'})):
            changed = copy.deepcopy(source)
            modify(changed)
            self.assertEqual(self.route_id(changed), first[0]['route']['id'])
        self.assertNotIn(LOCAL, first[0]['route']['id'])
        self.assertNotIn('fixture.invalid', first[0]['route']['id'])
        rotated = copy.deepcopy(source)
        rotated['api-keys'] = ['synthetic-rotated-local-auth']
        self.assertNotEqual(self.plans(rotated)[0]['route']['grants'], first[0]['route']['grants'])
        self.assertNotEqual(self.plans(rotated)[0]['digest'], first[0]['digest'])
        self.assertEqual(source, before)

    def test_key_full_tenant_url_and_prefix_are_distinct_and_url_spelling_is_canonical(self):
        source = self.document()
        first = self.route_id(source)
        for field, value in (('api-key', 'synthetic-other-upstream-key'),
                             ('base-url', 'https://fixture.invalid/other-tenant/v1'), ('prefix', 'other-team')):
            changed = copy.deepcopy(source)
            changed['codex-api-key'][0][field] = value
            self.assertNotEqual(self.route_id(changed), first)
        equivalent = copy.deepcopy(source)
        equivalent['codex-api-key'][0].update({'base-url': 'HTTPS://FIXTURE.INVALID.:443/tenant/v1/', 'prefix': '\u2000team\u3000'})
        self.assertEqual(self.route_id(equivalent), first)
        case_sensitive = copy.deepcopy(source)
        case_sensitive['codex-api-key'][0]['base-url'] = 'https://fixture.invalid/Tenant/v1'
        self.assertNotEqual(self.route_id(case_sensitive), first)

    def test_duplicate_ordinals_are_unique_stable_and_do_not_depend_on_unrelated_entry_index(self):
        source = self.document()
        same = copy.deepcopy(source['codex-api-key'][0])
        other = {**copy.deepcopy(same), 'api-key': 'synthetic-other-key', 'base-url': 'https://other.invalid/v1'}
        source['codex-api-key'] = [copy.deepcopy(same), copy.deepcopy(other), copy.deepcopy(same), copy.deepcopy(same)]
        first = self.plans(source)
        self.assertEqual(len({item['route']['id'] for item in first}), 4)
        expected = [item['route']['id'] for item in first if item['index'] != 1]
        reordered = copy.deepcopy(source)
        reordered['codex-api-key'] = [copy.deepcopy(other), copy.deepcopy(same), copy.deepcopy(same), copy.deepcopy(same)]
        self.assertEqual([item['route']['id'] for item in self.plans(reordered) if item['index'] != 0], expected)
        mixed = copy.deepcopy(reordered)
        mixed['codex-api-key'][1].update({FLAG: True, FIELD: {'id': expected[0], 'mode': 'auto', 'grants': []}})
        mixed['codex-api-key'][2][FLAG] = False
        result = self.plans(mixed, eligible_indices={3}, owned_routes={1: integrity.native_websocket_route_digest(mixed['codex-api-key'][1][FIELD])})
        self.assertEqual(result[0]['route']['id'], expected[2])
        all_same = copy.deepcopy(source)
        all_same['codex-api-key'] = [copy.deepcopy(same) for _ in range(5)]
        expected_last = self.plans(all_same)[4]['route']['id']
        old = {'id': 'legacy_owned_route_000001', 'mode': 'auto', 'grants': []}
        manual = {'id': USER_ID, 'mode': 'framed', 'grants': []}
        all_same['codex-api-key'][0].update({FLAG: True, FIELD: old})
        all_same['codex-api-key'][1][FIELD] = manual
        all_same['codex-api-key'][2][FLAG] = False
        before = copy.deepcopy(all_same)
        result = self.plans(all_same, eligible_indices={4}, owned_routes={0: integrity.native_websocket_route_digest(old)})
        self.assertEqual(result[0]['route']['id'], expected_last)
        self.assertEqual(all_same, before)

    def test_owned_legacy_random_id_is_preserved_when_local_grants_change(self):
        source = self.document()
        route = {'id': 'legacy_random_route_000001', 'mode': 'auto', 'grants': []}
        source['codex-api-key'][0].update({FLAG: True, FIELD: route})
        source['api-keys'] = ['synthetic-new-local-auth']
        result = self.plans(source, owned_routes={0: integrity.native_websocket_route_digest(route)})
        self.assertEqual(result[0]['route']['id'], route['id'])
        self.assertTrue(result[0]['route']['grants'])

    def test_versioned_hmac_utf8_vector_uses_full_sha256_base64url_without_padding(self):
        source = self.document()
        source['codex-api-key'][0].update({'api-key': 'synthetic-upstream-key-\u03b1', 'prefix': '\u56e2\u961f'})
        self.assertEqual(self.route_id(source), 'Ut10B9Rrn8b1LDfR0A425eHvD50lVVP0l-BlHWwWDpQ')

    def test_custom_zero_argument_factory_remains_supported_and_default_collisions_fail_closed(self):
        source = self.document()
        supplied = unittest.mock.Mock(side_effect=['short', 'X' * 43])
        self.assertEqual(self.plans(source, route_id_factory=supplied)[0]['route']['id'], 'X' * 43)
        self.assertEqual(supplied.call_args_list, [unittest.mock.call(), unittest.mock.call()])
        with self.assertRaises(integrity.ConfigError):
            self.plans(source, route_id_factory=lambda: 'short')
        candidate = self.route_id(source)
        manual = {'api-key': 'synthetic-manual-key', 'base-url': 'https://manual.invalid/v1',
                  FLAG: False, FIELD: {'id': candidate, 'mode': 'framed', 'grants': []}}
        source['codex-api-key'].append(manual)
        before = copy.deepcopy(source)
        with self.assertRaises(integrity.ConfigError) as error:
            self.plans(source)
        self.assertNotIn('synthetic-upstream-key', str(error.exception))
        self.assertEqual(source, before)
        with self.assertRaises(integrity.ConfigError):
            self.plans(source, route_id_factory=lambda: candidate)

    def test_missing_malformed_and_non_utf8_identity_fails_without_secret_values_or_mutation(self):
        for field, value in (('api-key', None), ('api-key', ''), ('api-key', '\ud800'),
                             ('base-url', ''), ('base-url', 'https://./v1'),
                             ('base-url', 'https://user:synthetic-secret@fixture.invalid/v1'),
                             ('base-url', 'https://fixture.invalid/v1?token=synthetic-secret'),
                             ('prefix', 123), ('prefix', '\ud800')):
            document = self.document()
            document['codex-api-key'][0][field] = value
            before = copy.deepcopy(document)
            with self.assertRaises(integrity.ConfigError) as error:
                self.plans(document)
            self.assertNotIn('synthetic-secret', str(error.exception))
            self.assertEqual(document, before)
            document['codex-api-key'][0][FLAG] = False
            self.assertEqual(self.plans(document), [])


if __name__ == '__main__':
    unittest.main()
