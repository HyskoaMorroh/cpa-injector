"""Explicit opt-in and report ownership preflight require no network."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

import client_compatibility as binding


class CompatibilityOptionsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.args = SimpleNamespace(verify_client='claude-code', verify_account_row=28,
            verify_model='gpt-9.1-sol', reference_cli=str(self.root / 'cli.exe'),
            compatibility_report=None, offline=False, dry_run=False,
            probe=False, probe_all=False, probe_site=None, probe_identity=False)
        self.out = self.root / 'out' / 'config.yaml'

    def prepare(self, reserved=()):
        return binding.prepare_invocation(self.args, self.out, reserved)

    def test_default_off_has_no_side_effect(self):
        for name in ('verify_client', 'verify_account_row', 'verify_model', 'reference_cli', 'compatibility_report'):
            setattr(self.args, name, None)
        self.assertIsNone(self.prepare())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_orphan_auth_mode_and_reuse_auth_override_are_rejected(self):
        for name in ('verify_client','verify_account_row','verify_model','reference_cli','compatibility_report'):
            setattr(self.args,name,None)
        self.args.reference_auth_mode='bearer'
        with self.assertRaises(binding.CompatibilityError): self.prepare()
        self.args.client_evidence=str(self.root/'saved.json')
        self.args.reference_cli=str(self.root/'cli.exe')
        with self.assertRaises(binding.CompatibilityError): self.prepare()

    def test_partial_and_implicit_invocations_are_rejected(self):
        for name in ('verify_client', 'verify_account_row', 'verify_model', 'reference_cli'):
            saved = getattr(self.args, name)
            setattr(self.args, name, None)
            with self.assertRaises(binding.CompatibilityError):
                self.prepare()
            setattr(self.args, name, saved)
        for name in ('probe', 'probe_all', 'probe_site', 'probe_identity'):
            setattr(self.args, name, ['fixture.invalid'] if name == 'probe_site' else True)
            with self.assertRaises(binding.CompatibilityError):
                self.prepare()
            setattr(self.args, name, None)

    def test_reserved_and_unowned_existing_reports_are_not_overwritten(self):
        protected = self.root / 'accounts.txt'
        protected.write_text('synthetic-private-input', encoding='utf-8')
        self.args.compatibility_report = str(protected)
        with self.assertRaises(binding.CompatibilityError):
            self.prepare([protected])
        with self.assertRaises(binding.CompatibilityError):
            self.prepare([])
        self.assertEqual(protected.read_text(), 'synthetic-private-input')

    def test_owned_report_replace_checks_unchanged_preflight(self):
        prepared = self.prepare()
        binding.write_report(prepared, {'category': 'direct_capacity_failure', 'applied': False})
        saved = json.loads(prepared.path.read_text(encoding='utf-8'))
        self.assertEqual(saved['generator'], binding.REPORT_GENERATOR)
        renewed = self.prepare()
        binding.write_report(renewed, {'category': 'equivalent_basic_task', 'applied': True})
        current = self.prepare()
        current.path.write_text('synthetic-unowned-tamper', encoding='utf-8')
        with self.assertRaises(binding.CompatibilityError):
            binding.write_report(current, {'category': 'unsupported'})
        self.assertEqual(current.path.read_text(), 'synthetic-unowned-tamper')

    def test_hardlink_to_operator_input_is_rejected(self):
        source = self.root / 'input.yaml'
        source.write_text('synthetic-private-input', encoding='utf-8')
        report = self.root / 'report.json'
        report.hardlink_to(source)
        self.args.compatibility_report = str(report)
        with self.assertRaises(binding.CompatibilityError):
            self.prepare([source])
        self.assertEqual(source.read_text(), 'synthetic-private-input')

    def test_preview_request_is_marked_and_report_destination_not_created(self):
        self.args.dry_run = True
        prepared = self.prepare()
        self.assertTrue(prepared.request.dry_run)
        self.assertFalse(prepared.path.parent.exists())


if __name__ == '__main__':
    unittest.main()
