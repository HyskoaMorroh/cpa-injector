"""New HTTP routes require their own verified runtime graph and owned inventory."""
import copy
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import runtime_contracts as runtime
import test_runtime_contracts as fixtures

DEPENDENCIES = {'NativeHTTPRouteConfig': {'id': 'string', 'grants': '[]NativeHTTPGrant'},
                'NativeHTTPGrant': {'provider': 'string', 'principal-sha256': 'string'}}


def schema():
    value = fixtures.synthetic_server_schema()
    value['config_structs'].update(copy.deepcopy(DEPENDENCIES))
    fields = value['config_structs']['ClaudeKey']
    fields.update({'native-messages': 'bool', 'native-header-defaults': 'map[string]string',
                   'native-http-route': '*NativeHTTPRouteConfig'})
    value['section_fields'][core.SECTION_CLAUDE] = sorted(fields)
    value['section_field_types'][core.SECTION_CLAUDE] = dict(fields)
    return value


def inventory():
    identifier = 'synthetic_http_route_identifier'
    return {'schema-version': 1, 'routes': [{'id': identifier, 'protocol': 'claude-messages',
        'base-path': '/native/' + identifier, 'api-base-path': '/native/' + identifier + '/v1',
        'prefix': 'team', 'model-ids': ['team/claude-private']}]}


class NativeHTTPContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.path, _, self.description = fixtures.write_fixture(self.base / 'runtime', server_schema=schema())
        self.description['capabilities'].update({
            'native-messages': {'section': 'claude-api-key', 'type': 'bool'},
            'native-http-route': {'section': 'claude-api-key', 'type': '*NativeHTTPRouteConfig'}})
        stack = ExitStack()
        self.addCleanup(stack.close)
        for name in ('SECTION_FIELDS', 'SECTION_FIELD_TYPES', 'CONFIG_STRUCTS'):
            stack.enter_context(patch.object(core, name, copy.deepcopy(getattr(core, name))))
        stack.enter_context(patch.object(core, '_RUNTIME_SCHEMA_PREVIOUS', None, create=True))
        stack.enter_context(patch.object(runtime.platform, 'system', return_value='Windows'))
        stack.enter_context(patch.object(runtime.platform, 'machine', return_value='AMD64'))

    def load(self, value=None):
        self.path.write_text(json.dumps(self.description if value is None else value), encoding='utf-8')
        return runtime.load_verified_contract(self.path)

    def test_verified_graph_grants_pointer_and_clear_withdraws_every_private_type(self):
        runtime.apply_core_schema(core, self.load())
        self.assertEqual(core.SECTION_FIELD_TYPES[core.SECTION_CLAUDE]['native-http-route'], '*NativeHTTPRouteConfig')
        for name, fields in DEPENDENCIES.items():
            self.assertEqual(core.CONFIG_STRUCTS[name], fields)
        runtime.clear_core_schema(core)
        self.assertNotIn('native-http-route', core.SECTION_FIELDS[core.SECTION_CLAUDE])
        self.assertTrue(all(name not in core.CONFIG_STRUCTS for name in DEPENDENCIES))

    def test_missing_native_messages_or_nested_dependency_cannot_grant_routes(self):
        for kind in ('messages-capability', 'route-id', 'principal-type'):
            value = copy.deepcopy(self.description)
            if kind == 'messages-capability':
                value['capabilities'].pop('native-messages')
            elif kind == 'route-id':
                value['server_schema']['config_structs']['NativeHTTPRouteConfig'].pop('id')
            else:
                value['server_schema']['config_structs']['NativeHTTPGrant']['principal-sha256'] = 'interface{}'
            with self.subTest(kind=kind), self.assertRaises(runtime.RuntimeContractError):
                self.load(value)

    def test_older_native_messages_capability_does_not_require_or_grant_routes(self):
        value = copy.deepcopy(self.description)
        value['capabilities'].pop('native-http-route')
        contract = self.load(value)
        runtime.apply_core_schema(core, contract)
        self.assertIn('native-messages', core.SECTION_FIELDS[core.SECTION_CLAUDE])
        self.assertNotIn('native-http-route', core.SECTION_FIELDS[core.SECTION_CLAUDE])
        self.assertTrue(all(name not in core.CONFIG_STRUCTS for name in DEPENDENCIES))


class NativeHTTPInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'output' / 'native-http-routes.json'

    def prepare(self, value=None):
        return runtime.prepare_route_manifest(self.path, inventory() if value is None else value, kind='http')

    def test_owned_inventory_refreshes_without_creating_files_during_preflight(self):
        prepared = self.prepare()
        self.assertFalse(self.path.parent.exists())
        runtime.write_route_manifest(prepared)
        first = self.path.read_bytes()
        self.assertEqual(json.loads(first)['generator'], 'cpa-injector-native-http-routes/v1')
        runtime.write_route_manifest(self.prepare())
        self.assertEqual(first, self.path.read_bytes())
        value = inventory()
        value['routes'][0]['model-ids'] = ['team/claude-new']
        runtime.write_route_manifest(self.prepare(value))
        self.assertNotEqual(first, self.path.read_bytes())

    def test_unknown_or_changed_data_is_not_replaced(self):
        self.path.parent.mkdir()
        for raw in (b'{"private":"synthetic-secret"}', b'not json'):
            self.path.write_bytes(raw)
            with self.assertRaises(runtime.RuntimeContractError):
                self.prepare()
            self.assertEqual(self.path.read_bytes(), raw)
        self.path.unlink()
        runtime.write_route_manifest(self.prepare())
        prepared = self.prepare()
        value = inventory()
        value['routes'][0]['model-ids'] = ['team/claude-new']
        runtime.write_route_manifest(self.prepare(value))
        latest = self.path.read_bytes()
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.write_route_manifest(prepared)
        self.assertEqual(self.path.read_bytes(), latest)

    def test_http_manifest_has_no_websocket_modes_or_arbitrary_extra_fields(self):
        for mutate in (lambda value: value['routes'][0].update(mode='auto'),
                       lambda value: value['routes'][0].update(protocol='websocket'),
                       lambda value: value['routes'][0].update(**{'api-base-path': '/v1'}),
                       lambda value: value['routes'][0].update(**{'model-ids': ['https://secret.invalid/?key=secret']})):
            value = inventory()
            mutate(value)
            with self.subTest(fields=list(value['routes'][0])), self.assertRaises(runtime.RuntimeContractError):
                self.prepare(value)

    def test_http_and_websocket_ownership_cannot_be_interchanged(self):
        import test_native_websockets_delivery as websocket
        runtime.write_route_manifest(runtime.prepare_route_manifest(self.path, websocket.inventory()))
        before = self.path.read_bytes()
        with self.assertRaises(runtime.RuntimeContractError):
            self.prepare()
        self.assertEqual(self.path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
