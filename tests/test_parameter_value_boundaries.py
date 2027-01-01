"""Synthetic, offline regression checks for parameter values and GUI inheritance."""
import copy
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

import cpa_account_injector as core
import config_integrity as integrity
import cpa_gui as gui


class ValueVar:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class OfflineCase(unittest.TestCase):
    def setUp(self):
        connection = mock.patch.object(socket, 'create_connection',
                                       side_effect=AssertionError('network is forbidden'))
        connection.start()
        self.addCleanup(connection.stop)
        for name in ('connect', 'connect_ex'):
            patcher = mock.patch.object(socket.socket, name,
                                        side_effect=AssertionError('network is forbidden'))
            patcher.start()
            self.addCleanup(patcher.stop)


class PointerBooleanDialogTests(OfflineCase):
    def dialog(self, original, states, *, multi=False, sections=()):
        return SimpleNamespace(
            _original_props=copy.deepcopy(original),
            vars={name: (kind, ValueVar(value)) for name, (kind, value) in states.items()},
            recs={}, multi=multi, sections=list(sections), destroy=lambda: None)

    def test_pointer_boolean_can_save_all_three_states_in_one_edit(self):
        for original in ({}, {'disable-cooling': True}, {'disable-cooling': False}):
            for state, expected in (('继承全局', {}), ('true', {'disable-cooling': True}),
                                    ('false', {'disable-cooling': False})):
                with self.subTest(original=original, state=state):
                    dialog = self.dialog(original, {'disable-cooling': ('pointer-bool', state)})
                    gui.PropertyDialog._ok(dialog)
                    self.assertEqual(dialog.result, expected)

    def test_clear_and_recommended_remove_pointer_override_but_preserve_other_values(self):
        original = {'disable-cooling': True, 'websockets': False,
                    'future-option': {'enabled': False, 'metadata': []}}
        for reset in (gui.PropertyDialog._clear, gui.PropertyDialog._fill_recommended):
            with self.subTest(reset=reset.__name__):
                dialog = self.dialog(original, {'disable-cooling': ('pointer-bool', 'true'),
                                                'websockets': ('bool', False)})
                with mock.patch.object(gui.messagebox, 'showinfo'):
                    reset(dialog)
                gui.PropertyDialog._ok(dialog)
                self.assertNotIn('disable-cooling', dialog.result)
                self.assertIs(dialog.result['websockets'], False)
                self.assertEqual(dialog.result['future-option'], original['future-option'])
                self.assertIs(original['disable-cooling'], True)

    def test_schema_drives_new_pointer_fields_and_overrides_legacy_pointer_names(self):
        section = core.SECTION_CODEX
        legal = set(core.SECTION_FIELDS[section]) | {'future-toggle'}
        schema = {'fields': {section: legal}, 'types': {
            section: {'future-toggle': '*bool', 'disable-cooling': 'bool'}}}
        fields = {field[0]: field[2] for field in gui.PropertyDialog._field_specs([section], schema)}
        self.assertEqual(fields['future-toggle'], 'pointer-bool')
        self.assertEqual(fields['disable-cooling'], 'bool')

    def test_batch_inheritance_and_explicit_false_preserve_unexposed_metadata(self):
        for state, expected in (('继承全局', None), ('false', False), ('true', True)):
            with self.subTest(state=state):
                dialog = self.dialog(
                    {'disable-cooling': True, 'future-option': {'enabled': False}},
                    {'disable-cooling': ('pointer-bool', state)}, multi=True,
                    sections=[core.SECTION_CODEX, core.SECTION_CLAUDE])
                gui.PropertyDialog._ok(dialog)
                if expected is None:
                    self.assertNotIn('disable-cooling', dialog.result)
                else:
                    self.assertIs(dialog.result['disable-cooling'], expected)
                self.assertEqual(dialog.result['future-option'], {'enabled': False})

    def test_batch_filtering_does_not_discard_unexposed_metadata(self):
        dialog = self.dialog({'future-option': {'enabled': False}},
                             {'stale-field': ('bool', True)}, multi=True,
                             sections=[core.SECTION_CODEX])
        with mock.patch.object(gui.messagebox, 'showinfo'), \
                mock.patch.object(gui.messagebox, 'showwarning'):
            gui.PropertyDialog._ok(dialog)
        self.assertEqual(dialog.result, {'future-option': {'enabled': False}})

    def test_pointer_inheritance_survives_saved_declaration_roundtrip(self):
        dialog = self.dialog({'disable-cooling': True, 'websockets': False},
                             {'disable-cooling': ('pointer-bool', '继承全局'),
                              'websockets': ('bool', False)})
        gui.PropertyDialog._ok(dialog)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'synthetic-sites.yaml'
            sites = [{'host': 'fixture.invalid', 'probe': False, 'sections': {
                core.SECTION_CODEX: {'mode': 'append', 'models': [],
                                     'props': dialog.result, 'key_props': {}}}}]
            gui.save_sites_file({}, sites, str(path))
            _, loaded = gui.load_sites_file(str(path))
        props = loaded[0]['sections'][core.SECTION_CODEX]['props']
        self.assertNotIn('disable-cooling', props)
        self.assertIs(props['websockets'], False)


class HeaderValidationTests(OfflineCase):
    def assert_rejected_safely(self, headers):
        with self.assertRaises(core.InjectorError) as error:
            core._parse_props({'headers': headers}, core.SECTION_CODEX, 'fixture.props')
        message = str(error.exception)
        for key, value in headers.items():
            if isinstance(key, str) and key:
                self.assertNotIn(key, message)
            if isinstance(value, str) and value:
                self.assertNotIn(value, message)

    def test_invalid_names_and_control_characters_are_rejected_without_echo(self):
        for name in ('invalid fixture', 'X-Fixture\r\nInjected', ':authority', 'X-路由', ''):
            with self.subTest(name=name):
                self.assert_rejected_safely({name: 'synthetic-sensitive-value'})
        for value in ('synthetic\r\nInjected: value', 'synthetic\nvalue', 'synthetic\0value',
                      'synthetic\x7fvalue'):
            with self.subTest(value_kind=repr(value[-6:])):
                self.assert_rejected_safely({'X-Synthetic-Fixture': value})

    def test_case_insensitive_duplicate_names_are_rejected(self):
        self.assert_rejected_safely({'User-Agent': 'synthetic-first',
                                    'user-agent': 'synthetic-second'})

    def test_runtime_session_and_transport_headers_are_rejected(self):
        names = ('session_id', 'x-codex-turn-state', 'x-claude-code-session-id',
                 'Host', 'Content-Length', 'Transfer-Encoding', 'Connection',
                 'Keep-Alive', 'Proxy-Connection', 'TE', 'Trailer', 'Upgrade',
                 'Sec-WebSocket-Key', 'Sec-WebSocket-Accept')
        for name in names:
            with self.subTest(name=name):
                self.assert_rejected_safely({name: 'synthetic-sensitive-value'})

    def test_valid_custom_and_explicit_authentication_headers_are_preserved(self):
        headers = {'X-Route': 'team-a', 'Authorization': 'Bearer synthetic-explicit',
                   'x-api-key': 'synthetic-second', 'X-Tab': 'one\ttwo',
                   'X-Punctuation_!#$%&\'*+-.^`|~': ''}
        self.assertEqual(core._parse_props({'headers': headers}, core.SECTION_CODEX, 'fixture.props'),
                         {'headers': headers})

    def test_config_and_nested_schema_headers_use_the_same_validation(self):
        headers = {'X-Synthetic': 'synthetic\r\nvalue'}
        text = yaml.safe_dump({core.SECTION_CODEX: [{'headers': headers}]})
        with self.assertRaises(integrity.ConfigError):
            integrity.load_document(text)
        schema = SimpleNamespace(CONFIG_STRUCTS={'Fixture': {'headers': 'map[string]string'}})
        with self.assertRaises(integrity.ConfigError):
            integrity.validate_value(schema, {'headers': headers}, 'Fixture', 'fixture')

    def test_non_header_string_map_is_not_treated_as_http_headers(self):
        integrity.validate_value(core, {'fixture value': 'line\nbreak'},
                                 'map[string]string', 'fixture.parameters')

    def test_openai_refresh_merges_header_names_once_and_keeps_explicit_overrides(self):
        # 模型名用当前选型规则认可的家族前缀（gpt-）：openai-compatibility 段只收
        # 已知家族的模型，旧的 fixture-model 会在选型阶段就被滤空，到不了本用例
        # 真正要验证的请求头合并逻辑。
        source = [
            'openai-compatibility:', '  - name: fixture-site',
            '    base-url: https://fixture.invalid/v1', '    priority: 2',
            '    api-key-entries:', '      - api-key: synthetic-key',
            '    headers:', '      User-Agent: synthetic-old-client',
            '      X-Route: synthetic-team', '    models:', '      - name: gpt-9.1',
        ]
        models = {kind: ['gpt-9.1'] for kind in core.TYPE_TO_SECTION}
        for explicit in (None, {'User-Agent': 'synthetic-explicit-client',
                                'Authorization': 'Bearer synthetic-explicit'}):
            with self.subTest(explicit=bool(explicit)):
                props = {} if explicit is None else {'headers': explicit}
                plan = SimpleNamespace(priority_overrides={}, reactivate=False,
                                       update_existing=True, models=models)
                with mock.patch.object(core, 'declared_priority', return_value=None), \
                        mock.patch.object(core, 'section_props', return_value=props), \
                        mock.patch.object(core, 'model_specs_for', return_value=[core.ModelSpec('gpt-9.1')]):
                    result = integrity.reconcile(core, source, source, plan)
                headers = integrity.load_document(result)[core.SECTION_OPENAI][0]['headers']
                self.assertEqual(len(headers), len({name.lower() for name in headers}))
                if explicit is None:
                    self.assertEqual(headers['user-agent'], dict(core.OPENAI_HEADERS)['user-agent'])
                    self.assertEqual(headers['X-Route'], 'synthetic-team')
                else:
                    self.assertEqual(headers, explicit)


class IntegerBoundaryTests(OfflineCase):
    def test_go_integer_boundaries(self):
        for kind, bits, signed in (
                ('int', 64, True), ('int8', 8, True), ('int16', 16, True),
                ('int32', 32, True), ('int64', 64, True),
                ('uint', 64, False), ('uint8', 8, False), ('uint16', 16, False),
                ('uint32', 32, False), ('uint64', 64, False), ('uintptr', 64, False),
                ('byte', 8, False), ('rune', 32, True)):
            low = -(2 ** (bits - 1)) if signed else 0
            high = 2 ** (bits - (1 if signed else 0)) - 1
            for value in (low, high):
                with self.subTest(kind=kind, boundary='valid', value=value):
                    integrity.validate_value(core, value, kind, 'fixture.number')
            for value in (low - 1, high + 1, True, False):
                with self.subTest(kind=kind, boundary='invalid', value=value):
                    with self.assertRaises(integrity.ConfigError):
                        integrity.validate_value(core, value, kind, 'fixture.number')

    def test_nested_integer_pointer_array_and_map_keep_ranges(self):
        for kind, value in (('*int', 2 ** 100), ('[]int32', [2 ** 31]),
                            ('map[string]uint8', {'fixture': 256})):
            with self.subTest(kind=kind), self.assertRaises(integrity.ConfigError):
                integrity.validate_value(core, value, kind, 'fixture.number')
        integrity.validate_value(core, None, '*int', 'fixture.number')

    def test_declared_and_uncontracted_config_integers_reject_overflow(self):
        with self.assertRaises(core.InjectorError):
            core._parse_props({'priority': 2 ** 100}, core.SECTION_CODEX, 'fixture.props')
        text = yaml.safe_dump({core.SECTION_CODEX: [{'priority': 2 ** 100}]})
        with self.assertRaises(integrity.ConfigError):
            integrity.load_document(text)

    def test_float_infinity_and_any_values_are_not_invented_type_errors(self):
        for kind in ('float32', 'float64'):
            for value in (float('inf'), float('-inf'), float('nan')):
                integrity.validate_value(core, value, kind, 'fixture.number')
        for kind in ('any', 'interface{}'):
            for value in (2 ** 100, {'headers': {'Host': 'allowed-as-arbitrary-data'}}, True):
                integrity.validate_value(core, value, kind, 'fixture.data')


if __name__ == '__main__':
    unittest.main()
