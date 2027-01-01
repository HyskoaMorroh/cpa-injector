from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace

import cpa_gui as gui


class GuiInputSnapshotTests(unittest.TestCase):
    def test_editing_model_preserves_unexposed_metadata_and_explicit_false(self):
        var = lambda value: SimpleNamespace(get=lambda: value)
        dialog = SimpleNamespace(
            _original_model={'name': 'gpt-9-sol', 'alias': 'custom-alias',
                             'future-option': {'enabled': False},
                             'thinking': {'levels': ['high'], 'max': 12345}, 'is-compat': True},
            name_var=var('gpt-9-sol'), disp_var=var(''), ctx_var=var(''),
            ref_var=var(''), think_var=var('high'), compat_var=var(False),
            fmap_var=var(False), extra_vars={}, mod_var=None, destroy=lambda: None)
        gui.ModelDialog._ok(dialog)
        self.assertEqual(dialog.result['alias'], 'custom-alias')
        self.assertEqual(dialog.result['future-option'], {'enabled': False})
        self.assertEqual(dialog.result['thinking']['max'], 12345)
        self.assertIs(dialog.result['is-compat'], False)

    def test_editing_properties_preserves_dynamic_fields_and_false_override(self):
        dialog = SimpleNamespace(_original_props={'future-option': {'enabled': True}, 'websockets': True},
                                 vars={'websockets': ('bool', SimpleNamespace(get=lambda: False))},
                                 multi=False, destroy=lambda: None)
        gui.PropertyDialog._ok(dialog)
        self.assertEqual(dialog.result['future-option'], {'enabled': True})
        self.assertIs(dialog.result['websockets'], False)

    def test_site_file_roundtrip_preserves_false_and_empty_model_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'custom_models.yaml'
            models = [{'name': 'gpt-9-sol', 'is-compat': False, 'thinking': {},
                       'support-configuration-update': False, 'future-option': []}]
            sites = [{'host': 'fixture.invalid', 'probe': False, 'sections': {
                'codex-api-key': {'mode': 'append', 'models': models, 'props': {}, 'key_props': {}}}}]
            gui.save_sites_file({}, sites, str(path))
            _, loaded = gui.load_sites_file(str(path))
            self.assertEqual(loaded[0]['sections']['codex-api-key']['models'], models)

    def test_gui_csv_roundtrip_preserves_comma_in_key(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'accounts.txt'
            path.write_text('https://fixture.invalid,"key,with-comma",codex,claude\n', encoding='utf-8')
            rows = gui.load_accounts_file(str(path))
            self.assertEqual(rows[0]['key'], 'key,with-comma')
            gui.save_accounts_file(rows, str(path))
            self.assertEqual(gui.load_accounts_file(str(path)), rows)

    def test_preview_stages_inputs_without_rewriting_originals(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            accounts = root / 'accounts.txt'
            sites = root / 'custom_models.yaml'
            accounts.write_text('# original account notes\n', encoding='utf-8')
            sites.write_text('version: 1\nglobal: {}\nsites: []\n', encoding='utf-8')
            before = (accounts.read_bytes(), sites.read_bytes())
            rows = [{'url': 'https://fixture.invalid', 'key': 'synthetic-key', 'types': ['codex']}]
            acc_target, site_target, resource = gui.stage_generation_inputs(
                rows, {}, [], str(accounts), str(sites), preview=True)
            try:
                self.assertEqual(before, (accounts.read_bytes(), sites.read_bytes()))
                self.assertNotEqual(Path(acc_target), accounts)
                self.assertTrue(Path(acc_target).is_file())
                self.assertTrue(Path(site_target).is_file())
            finally:
                resource.cleanup()
            self.assertFalse(Path(acc_target).exists())


if __name__ == '__main__':
    unittest.main()
