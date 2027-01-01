"""Runtime-aware property controls; all artifacts/inputs are synthetic."""
import copy
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import cpa_gui as gui
import runtime_contracts as runtime
import test_runtime_contracts as fixtures
import test_native_websockets_contract as ws_fixture


class Var:
    def __init__(self, value): self.value = value
    def get(self): return self.value
    def set(self, value): self.value = value


class RuntimePropertyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='gui-native-props-synthetic-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(gui.core, 'program_dir', return_value=str(self.base)))
        self.stack.enter_context(patch.object(gui.sys, '_MEIPASS', None, create=True))
        self.stack.enter_context(patch.object(runtime.platform, 'system', return_value='Windows'))
        self.stack.enter_context(patch.object(runtime.platform, 'machine', return_value='AMD64'))
        self.stack.enter_context(patch.object(socket, 'create_connection', side_effect=AssertionError('network forbidden')))
        for name in ('connect', 'connect_ex'):
            self.stack.enter_context(patch.object(socket.socket, name, side_effect=AssertionError('network forbidden')))
        self.stack.enter_context(patch.object(runtime, 'apply_core_schema', side_effect=AssertionError('global mutation forbidden')))
        self.stack.enter_context(patch.object(runtime, 'clear_core_schema', side_effect=AssertionError('global mutation forbidden')))

    def install(self, capabilities=None, *, folder=None, version=2, future_ws_schema=False):
        names = set(runtime.CAPABILITIES if capabilities is None else capabilities)
        schema = ws_fixture.websocket_schema() if ('native-websockets' in names or future_ws_schema) else fixtures.synthetic_server_schema()
        for name in names:
            declaration = runtime.CAPABILITIES[name]
            section = declaration['section']
            provider = runtime._PROVIDER_ROOTS[section][0]
            schema['config_structs'][provider][name] = declaration['type']
            schema['config_structs'][provider].update(runtime.CAPABILITY_FIELDS.get(name, {}))
            schema['config_structs'].update(copy.deepcopy(runtime.CAPABILITY_STRUCTS.get(name, {})))
            schema['section_fields'][section] = sorted(schema['config_structs'][provider])
            schema['section_field_types'][section] = dict(schema['config_structs'][provider])
        schema['config_structs']['CodexKey']['future-toggle'] = 'bool'
        schema['section_fields'][gui.core.SECTION_CODEX] = sorted(schema['config_structs']['CodexKey'])
        schema['section_field_types'][gui.core.SECTION_CODEX] = dict(schema['config_structs']['CodexKey'])
        path, binary, description = fixtures.write_fixture(folder or self.base / 'runtime', schema_version=version,
                                                          server_schema=schema if version == 2 else None)
        description['capabilities'] = {name: dict(runtime.CAPABILITIES[name]) for name in names}
        path.write_text(json.dumps(description), encoding='utf-8')
        return path, binary, description

    def specs(self, sections=None):
        return {row[0]: row for row in gui.PropertyDialog._field_specs(sections or [gui.core.SECTION_CODEX])}

    def dialog(self, name, state, *, original=None, section=None):
        sections = [section or gui.core.SECTION_CODEX]
        return SimpleNamespace(_original_props=copy.deepcopy(original or {}),
                               _property_schema=gui._property_schema_snapshot(sections),
                               sections=sections, multi=False, vars={name: ('default-bool', Var(state))},
                               recs={name: ('default-bool', None)}, result=None, destroy=lambda: None)

    def test_actual_v2_supports_five_native_flags_and_plain_new_boolean(self):
        self.install()
        specs = self.specs(list(gui.core.TYPE_TO_SECTION.values()))
        booleans = {name for name, declaration in runtime.CAPABILITIES.items() if declaration['type'] == 'bool'}
        self.assertTrue(booleans <= set(specs))
        self.assertEqual(specs['future-toggle'][2], 'bool')
        self.assertIn('原生', specs['native-websockets'][1])
        self.assertIn('兼容', specs['websockets'][1])
        self.assertNotEqual(specs['native-websockets'][1], specs['websockets'][1])

    def test_account_http_route_struct_is_automatic_and_not_a_boolean_control(self):
        self.install()
        specs = self.specs([gui.core.SECTION_CLAUDE])
        self.assertIn('native-messages', specs)
        self.assertNotIn('native-http-route', specs)
        self.assertEqual(runtime.CAPABILITIES['native-http-route']['type'], '*NativeHTTPRouteConfig')

    def test_public_core_overlay_cannot_grant_private_websocket(self):
        self.install(set(runtime.CAPABILITIES) - {'native-websockets'}, future_ws_schema=True)
        with patch.dict(gui.core.SECTION_FIELDS, {gui.core.SECTION_CODEX: set(gui.core.SECTION_FIELDS[gui.core.SECTION_CODEX]) | {'native-websockets'}}), \
             patch.dict(gui.core.SECTION_FIELD_TYPES, {gui.core.SECTION_CODEX: {'native-websockets': 'bool'}}):
            self.assertNotIn('native-websockets', self.specs())
        self.assertIn('native-responses', self.specs())

    def test_v1_and_absent_runtime_cannot_grant_private_flags(self):
        self.assertFalse(set(runtime.CAPABILITIES) & set(self.specs()))
        self.install({'native-responses'}, version=1)
        self.assertFalse(set(runtime.CAPABILITIES) & set(self.specs()))

    def test_v2_must_contain_actual_private_bool_not_just_declare_capability(self):
        path, _, description = self.install({'native-responses'})
        fields = description['server_schema']['config_structs']['CodexKey']
        fields.pop('native-responses')
        description['server_schema']['section_fields'][gui.core.SECTION_CODEX] = sorted(fields)
        description['server_schema']['section_field_types'][gui.core.SECTION_CODEX] = dict(fields)
        path.write_text(json.dumps(description), encoding='utf-8')
        self.assertNotIn('native-responses', self.specs())

    def test_adjacent_precedence_and_invalid_adjacent_never_falls_back_to_bundle(self):
        self.install(set(runtime.CAPABILITIES) - {'native-websockets'})
        bundle = self.base / 'bundle'
        self.install(folder=bundle / 'runtime')
        with patch.object(gui.sys, '_MEIPASS', str(bundle)):
            self.assertNotIn('native-websockets', self.specs())
            (self.base / 'runtime/capabilities.json').write_text('{invalid', encoding='utf-8')
            self.assertNotIn('native-websockets', self.specs())
            (self.base / 'runtime/capabilities.json').unlink()
            self.assertIn('native-websockets', self.specs())

    def test_same_size_mtime_binary_tamper_is_not_hidden_by_a_cache(self):
        _, binary, _ = self.install()
        self.assertIn('native-websockets', self.specs())
        before = binary.stat(); data = binary.read_bytes()
        binary.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        os.utime(binary, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertNotIn('native-websockets', self.specs())

    def test_runtime_snapshot_never_reads_or_mutates_generation_schema_globals(self):
        self.install()
        before = {name: copy.deepcopy(getattr(gui.core, name)) for name in
                  ('SECTION_FIELDS', 'SECTION_FIELD_TYPES', 'CONFIG_STRUCTS')}
        with patch.object(gui.core, '_property_types', side_effect=AssertionError('core schema is changing')):
            snapshot = gui._property_schema_snapshot([gui.core.SECTION_CODEX])
            snapshot['fields'][gui.core.SECTION_CODEX].clear()
        self.assertEqual(before, {name: getattr(gui.core, name) for name in before})

    def test_plain_boolean_controls_and_serialization_preserve_three_states(self):
        self.install()
        for original in ({}, {'native-websockets': False}, {'native-websockets': True}):
            for state, wanted in ((gui.PropertyDialog.INHERIT_DEFAULT, None), ('false', False), ('true', True)):
                dialog = self.dialog('native-websockets', state, original={**original, 'unknown': {'enabled': False}})
                gui.PropertyDialog._ok(dialog)
                self.assertEqual(dialog.result.get('native-websockets'), wanted)
                self.assertEqual('native-websockets' in dialog.result, wanted is not None)
                self.assertEqual(dialog.result['unknown'], {'enabled': False})
        self.assertEqual(gui.PropertyDialog._boolean_control_state('bool', None),
                         ('default-bool', gui.PropertyDialog.INHERIT_DEFAULT, gui.PropertyDialog.INHERIT_DEFAULT))
        self.assertEqual(gui.PropertyDialog._boolean_control_state('bool', False)[1], 'false')
        self.assertEqual(gui.PropertyDialog._boolean_control_state('pointer-bool', None)[1], gui.PropertyDialog.INHERIT_BOOL)

    def test_clear_recommended_and_saved_site_roundtrip_keep_explicit_false(self):
        self.install()
        for reset in (gui.PropertyDialog._clear, gui.PropertyDialog._fill_recommended):
            dialog = self.dialog('native-websockets', 'false', original={'native-websockets': True, 'unshown': []})
            with patch.object(gui.messagebox, 'showinfo'):
                reset(dialog)
            gui.PropertyDialog._ok(dialog)
            self.assertEqual(dialog.result, {'unshown': []})
        dialog = self.dialog('native-websockets', 'false')
        gui.PropertyDialog._ok(dialog)
        site_file = self.base / 'synthetic-sites.yaml'
        gui.save_sites_file({}, [{'host': 'fixture.invalid', 'sections': {gui.core.SECTION_CODEX:
                             {'mode': 'append', 'models': [], 'props': dialog.result, 'key_props': {}}}}], str(site_file))
        _, sites = gui.load_sites_file(str(site_file))
        self.assertIs(sites[0]['sections'][gui.core.SECTION_CODEX]['props']['native-websockets'], False)

    def test_changed_runtime_or_field_type_refuses_stale_edits(self):
        path, _, description = self.install()
        dialog = self.dialog('native-websockets', 'false', original={'unshown': {'keep': True}})
        description['capabilities'].pop('native-websockets')
        path.write_text(json.dumps(description), encoding='utf-8')
        with patch.object(gui.messagebox, 'showwarning') as warning:
            gui.PropertyDialog._ok(dialog)
        self.assertIsNone(dialog.result)
        warning.assert_called_once()
        self.assertEqual(dialog._original_props, {'unshown': {'keep': True}})

    def test_same_field_changing_from_bool_to_int_refuses_stale_edits(self):
        path, _, description = self.install()
        dialog = self.dialog('future-toggle', 'false', original={'unshown': {'keep': True}})
        description['server_schema']['config_structs']['CodexKey']['future-toggle'] = 'int'
        description['server_schema']['section_field_types'][gui.core.SECTION_CODEX]['future-toggle'] = 'int'
        path.write_text(json.dumps(description), encoding='utf-8')
        with patch.object(gui.messagebox, 'showwarning') as warning:
            gui.PropertyDialog._ok(dialog)
        self.assertIsNone(dialog.result)
        warning.assert_called_once()
        self.assertEqual(dialog._original_props, {'unshown': {'keep': True}})

    def test_constructor_routes_plain_booleans_to_three_state_comboboxes(self):
        self.install()
        with ExitStack() as stack:
            stack.enter_context(patch.object(gui.tk.Toplevel, '__init__', lambda self, *args, **kwargs: None))
            for name in ('title', 'transient', 'grab_set'):
                stack.enter_context(patch.object(gui.PropertyDialog, name))
            for name in ('Frame', 'Label', 'Button', 'Scrollbar', 'Entry'):
                stack.enter_context(patch.object(gui.ttk, name))
            combo = stack.enter_context(patch.object(gui.ttk, 'Combobox'))
            checkbox = stack.enter_context(patch.object(gui.ttk, 'Checkbutton'))
            stack.enter_context(patch.object(gui.tk, 'Canvas'))
            stack.enter_context(patch.object(gui.tk, 'StringVar', side_effect=lambda **kw: Var(kw['value'])))
            stack.enter_context(patch.object(gui, 'fit_dialog'))
            dialog = gui.PropertyDialog(object(), gui.core.SECTION_CODEX,
                                        props={'native-websockets': False})
        kind, value = dialog.vars['native-websockets']
        self.assertEqual((kind, value.get()), ('default-bool', 'false'))
        self.assertEqual(dialog.vars['future-toggle'][1].get(), gui.PropertyDialog.INHERIT_DEFAULT)
        matching = [call for call in combo.call_args_list
                    if call.kwargs.get('textvariable') is value]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].kwargs['values'], (gui.PropertyDialog.INHERIT_DEFAULT, 'true', 'false'))
        checkbox.assert_not_called()

    def test_batch_field_moving_between_sections_refuses_stale_edits(self):
        self.install()
        sections = [gui.core.SECTION_CODEX, gui.core.SECTION_CLAUDE]
        initial = gui._property_schema_snapshot(sections)
        dialog = self.dialog('future-toggle', 'false')
        dialog.sections = sections
        dialog.multi = True
        dialog._property_schema = initial
        changed = copy.deepcopy(initial)
        changed['fields'][gui.core.SECTION_CODEX].remove('future-toggle')
        changed['types'][gui.core.SECTION_CODEX].pop('future-toggle')
        changed['fields'][gui.core.SECTION_CLAUDE].add('future-toggle')
        changed['types'][gui.core.SECTION_CLAUDE]['future-toggle'] = 'bool'
        with patch.object(gui, '_property_schema_snapshot', return_value=changed), \
             patch.object(gui.messagebox, 'showwarning') as warning:
            gui.PropertyDialog._ok(dialog)
        self.assertIsNone(dialog.result)
        warning.assert_called_once()

    def test_batch_save_uses_verified_local_snapshot_not_global_core_fields(self):
        self.install()
        dialog = self.dialog('native-websockets', 'true', original={'unknown': False})
        dialog.multi = True
        with patch.dict(gui.core.SECTION_FIELDS, {gui.core.SECTION_CODEX: set()}):
            gui.PropertyDialog._ok(dialog)
        self.assertEqual(dialog.result, {'unknown': False, 'native-websockets': True})


if __name__ == '__main__':
    unittest.main()
