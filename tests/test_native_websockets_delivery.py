"""Synthetic sidecar delivery validates complete bytes and never replaces user data."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import runtime_contracts as runtime


def inventory():
    return {'schema-version': 1, 'routes': [{'id': 'synthetic_public_route_001',
        'base-path': '/native/synthetic_public_route_001/v1', 'mode': 'auto',
        'prefix': 'team', 'model-ids': ['team/gpt-9.1']}]}


class NativeWebsocketDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.path = self.base / 'output' / 'routes.json'

    def test_prepare_has_no_writes_and_owned_output_refreshes_byte_idempotently(self):
        prepared = runtime.prepare_route_manifest(self.path, inventory())
        self.assertFalse(self.path.parent.exists())
        self.assertEqual(runtime.write_route_manifest(prepared), self.path)
        first = self.path.read_bytes()
        again = runtime.prepare_route_manifest(self.path, inventory())
        with patch.object(runtime.os, 'replace', side_effect=AssertionError('identical output must not be rewritten')):
            runtime.write_route_manifest(again)
        self.assertEqual(self.path.read_bytes(), first)
        changed = inventory()
        changed['routes'][0]['model-ids'] = ['team/gpt-9.2']
        refreshed = runtime.prepare_route_manifest(self.path, changed)
        runtime.write_route_manifest(refreshed)
        self.assertNotEqual(self.path.read_bytes(), first)
        self.assertEqual(json.loads(self.path.read_bytes())['routes'][0]['model-ids'], ['team/gpt-9.2'])

    def test_unknown_or_modified_existing_data_is_never_replaced(self):
        self.path.parent.mkdir()
        for raw in (b'{"user":"synthetic-secret"}', b'not json', b'{"routes":[],"routes":[]}'):
            self.path.write_bytes(raw)
            with self.assertRaises(runtime.RuntimeContractError) as error:
                runtime.prepare_route_manifest(self.path, inventory())
            self.assertNotIn('synthetic-secret', str(error.exception))
            self.assertEqual(self.path.read_bytes(), raw)
        self.path.unlink()
        runtime.write_route_manifest(runtime.prepare_route_manifest(self.path, inventory()))
        modified = self.path.read_bytes().replace(b'team/gpt-9.1', b'team/gpt-9.2')
        self.path.write_bytes(modified)
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.prepare_route_manifest(self.path, inventory())
        self.assertEqual(self.path.read_bytes(), modified)

    def test_destination_change_after_preflight_even_to_other_owned_output_is_rejected(self):
        runtime.write_route_manifest(runtime.prepare_route_manifest(self.path, inventory()))
        prepared = runtime.prepare_route_manifest(self.path, inventory())
        changed = inventory()
        changed['routes'][0]['mode'] = 'framed'
        runtime.write_route_manifest(runtime.prepare_route_manifest(self.path, changed))
        current = self.path.read_bytes()
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.write_route_manifest(prepared)
        self.assertEqual(self.path.read_bytes(), current)

    def test_complete_schema_wrong_types_unknown_fields_duplicates_and_unsafe_ids_are_rejected(self):
        for mutate in (lambda d: d.update(**{'schema-version': True}),
                       lambda d: d.update(secret='synthetic-sensitive-value'),
                       lambda d: d['routes'][0].update(prefix=['synthetic-sensitive-value']),
                       lambda d: d['routes'][0].update(**{'model-ids': [123]}),
                       lambda d: d['routes'][0].update(**{'model-ids': ['https://user:secret@fixture.invalid/?token=secret']}),
                       lambda d: d['routes'][0].update(**{'model-ids': ['same', 'same']}),
                       lambda d: d['routes'].append(copy.deepcopy(d['routes'][0])),
                       lambda d: d['routes'][0].update(**{'base-path': '/v1'})):
            data = inventory()
            mutate(data)
            with self.assertRaises(runtime.RuntimeContractError) as error:
                runtime.prepare_route_manifest(self.path, data)
            self.assertNotIn('synthetic-sensitive-value', str(error.exception))
            self.assertFalse(self.path.parent.exists())

    def test_forged_prepared_object_cannot_bypass_complete_schema_gate(self):
        forged = runtime.PreparedRouteManifest(self.path, b'{"unowned":"synthetic-sensitive-value"}', None)
        with self.assertRaises(runtime.RuntimeContractError) as error:
            runtime.write_route_manifest(forged)
        self.assertNotIn('synthetic-sensitive-value', str(error.exception))
        self.assertFalse(self.path.parent.exists())

    def test_preflight_and_final_write_both_protect_reserved_paths(self):
        protected = self.base / 'source.yaml'
        protected.write_bytes(b'synthetic operator source')
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.prepare_route_manifest(protected, inventory(), reserved_paths=[protected])
        prepared = runtime.prepare_route_manifest(self.path, inventory())
        with self.assertRaises(runtime.RuntimeContractError):
            runtime.write_route_manifest(prepared, reserved_paths=[self.path])
        self.assertEqual(protected.read_bytes(), b'synthetic operator source')
        self.assertFalse(self.path.parent.exists())

    def test_atomic_write_failure_cleans_temporary_file_and_preserves_prior_owned_output(self):
        runtime.write_route_manifest(runtime.prepare_route_manifest(self.path, inventory()))
        before = self.path.read_bytes()
        changed = inventory()
        changed['routes'][0]['model-ids'] = ['team/gpt-9.2']
        prepared = runtime.prepare_route_manifest(self.path, changed)
        with patch.object(runtime.os, 'replace', side_effect=OSError('synthetic write failure')):
            with self.assertRaises(runtime.RuntimeContractError):
                runtime.write_route_manifest(prepared)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.path.parent.glob('.cpa-native-routes-*.tmp')), [])


if __name__ == '__main__':
    unittest.main()
