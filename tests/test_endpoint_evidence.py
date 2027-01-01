import unittest
from unittest.mock import patch
import cpa_account_injector as core
from probe import ProbeResult


class EndpointEvidence(unittest.TestCase):
    host = 'isolation.invalid'
    url = 'https://isolation.invalid/first/v1'
    alternate = 'https://isolation.invalid/other/v1'

    def choose(self, section, peer_section, peer_url, *, previous=True, success=True, strict=False):
        key = 'sample'
        other = ProbeResult(host=self.host, section=peer_section, origin=peer_url, api_key='peer',
                            attempted=True, http_status=200 if success else 403,
                            models=['gpt-7.2-sol'], models_source=peer_url+'/models' if success else '')
        history = {(section, core.normalize_base_url(self.url, section), key): {'gpt-5.5-sol'}} if previous else {}
        with patch.multiple(core, PROBE_RESULTS=[other], SITE_MODEL_INVENTORY={}, ACTIVE_CATALOG={},
                            MODEL_GENERATION_STARTED_AT=100, PROBE_EMPTY_SECTIONS=set(),
                            PROBE_REACHABLE_BY_HOST={self.host: {'codex': {'gpt-7.2-sol'}}},
                            PROBE_SUCCESS_BY_HOST={self.host: {core.SECTION_KIND[peer_section]: True}},
                            SOURCE_KEY_MODELS=history, RECOVERY_PROBE_MODELS={}, SITE_SECTIONS={},
                            SCOPE_MODEL_SELECTION={}, _MODEL_EVIDENCE_CACHE={}):
            return core.models_for({'openai':['gpt-9.1'], 'codex':['gpt-9.1']}, section, self.host,
                                   source_url=self.url, source_keys=(key,), require_evidence=strict)

    def test_other_protocol_does_not_replace_history(self):
        self.assertEqual(self.choose(core.SECTION_OPENAI, core.SECTION_CLAUDE, self.url), ['gpt-5.5-sol'])

    def test_other_path_does_not_authorize_new_credential(self):
        for section in (core.SECTION_OPENAI, core.SECTION_CODEX):
            with self.subTest(section=section):
                self.assertEqual(self.choose(section, section, self.alternate, previous=False), [core.DISABLED_MODEL_NAME])

    def test_discovery_needs_same_endpoint(self):
        self.assertEqual(self.choose(core.SECTION_CODEX, core.SECTION_CODEX, self.alternate, strict=True), [])

    def test_same_endpoint_still_supplies_candidates(self):
        self.assertEqual(self.choose(core.SECTION_CODEX, core.SECTION_CODEX, self.url), ['gpt-7.2-sol'])

    def test_failed_peer_is_not_evidence(self):
        self.assertEqual(self.choose(core.SECTION_CODEX, core.SECTION_CODEX, self.url, success=False), ['gpt-5.5-sol'])


class PermissionReview(unittest.TestCase):
    def select(self, section, reason, with_peer=True, recovered=False):
        from site_inventory import credential_model_binding
        host = 'permission.invalid'
        base = 'https://' + host + '/v1'
        address = core.normalize_base_url(base, section)
        key_scope = (section, address, 'review')
        failure = {'section': section, 'operator_confirmed': True, 'http_status': 403,
                   'reason': reason, 'fetched_at': '2026-12-04T01:00:00Z'}
        meta = {'credential_failures': {credential_model_binding(base, 'review', section): failure}}
        def entry(k):
            record = {'base-url': base, 'models': [{'name':'gpt-5.5-sol'}]}
            if section == core.SECTION_OPENAI:
                record['api-key-entries'] = [{'api-key': k}]
            else:
                record['api-key'] = k
            return record
        document = {section: [entry('review'), entry('peer')]}
        probes = []
        for key, active in [('peer', with_peer), ('review', recovered)]:
            if active:
                probes.append(ProbeResult(host=host, origin=base, section=section, api_key=key,
                                          attempted=True, http_status=200, models_source=base+'/models',
                                          models=['gpt-7.2-sol']))
        with patch.multiple(core, MODEL_GENERATION_STARTED_AT=100, SOURCE_KEY_MODELS={key_scope:{'gpt-5.5-sol'}},
                            SITE_MODEL_INVENTORY={host:{'site':meta}}, SCOPE_MODEL_SELECTION={},
                            PROBE_RESULTS=probes, ACTIVE_CATALOG={}, SITE_SECTIONS={}, _MODEL_EVIDENCE_CACHE={},
                            PROBE_REACHABLE_BY_HOST={}, PROBE_SUCCESS_BY_HOST={}, PROBE_EMPTY_SECTIONS=set()):
            core.credential_scope_conflicts(document, scope_selection=core.SCOPE_MODEL_SELECTION)
            return core.models_for({}, section, host, source_url=base, source_keys=('review',))

    def test_denied_never_inherits_peer_or_history(self):
        for section in [core.SECTION_CODEX, core.SECTION_OPENAI]:
            for peer in [True, False]:
                with self.subTest(section=section, peer=peer):
                    self.assertEqual(self.select(section, 'permission', peer), [core.DISABLED_MODEL_NAME])

    def test_new_success_replaces_prior_denial(self):
        self.assertEqual(self.select(core.SECTION_CODEX, 'permission', recovered=True), ['gpt-7.2-sol'])

    def test_quota_is_distinct_from_permission(self):
        self.assertEqual(self.select(core.SECTION_CODEX, 'quota'), ['gpt-7.2-sol'])


class DeclarationReport(unittest.TestCase):
    def test_mixed_declarations_keep_their_own_status(self):
        host, section = 'same.invalid', core.SECTION_CODEX
        rows = [{'base-url':'https://same.invalid/v1', 'api-key':k, 'excluded-models':['*'],
                 'models':[{'name': 'gpt-5.5-sol'}]} for k in ('closed','unknown','open')]
        spec = core.SectionSpec(mode='append', props={'excluded-models':['gpt-other']},
                                key_props={'closed':{'excluded-models':['*']}})
        after = [rows[0], dict(rows[1], weight=0, models=[{'name':core.DISABLED_MODEL_NAME}]),
                 {**rows[2], 'excluded-models':['gpt-other']}]
        with patch.object(core, 'SITE_SECTIONS', {(host,section):spec}):
            actual = core._declared_outcomes({section:rows}, {section:after[::-1]})
        self.assertEqual(actual, ([{'section':section,'host':host,'entries':1}],)*3)

    def test_inconclusive_probe_does_not_clear_denial(self):
        original = core.credential_scope_conflicts
        def guarded(doc, **kwargs):
            core.PROBE_RESULTS.append(ProbeResult(host='permission.invalid', origin='https://permission.invalid/v1',
                section=core.SECTION_CODEX, api_key='review', attempted=True, http_status=503))
            return original(doc, **kwargs)
        with patch.object(core, 'credential_scope_conflicts', side_effect=guarded):
            self.assertEqual(PermissionReview().select(core.SECTION_CODEX, 'permission'), [core.DISABLED_MODEL_NAME])
