import unittest
from unittest.mock import patch

import cpa_account_injector as core
from probe import ProbeResult
from site_inventory import credential_model_binding


class HistoricalDirectoryScope(unittest.TestCase):
    host = 'past.invalid'
    section = core.SECTION_GEMINI
    base = 'https://past.invalid'
    model = 'models/gemini-4-carbon'

    def choose(self, *, owner='retired', peer=False, current=False, old=False,
               discover=False, keys=('new',), cached=True, denied=False, public=None):
        section, base = self.section, self.base
        address = core.normalize_base_url(base, section)
        receipt = {'section': section, 'source': base+'/v1beta/models', 'models': [self.model],
                   'fetched_at': '2026-12-10T00:00:00Z', 'complete': True}
        meta = {'credential_model_lists': {credential_model_binding(base, owner, section): receipt} if cached else {}}
        if public is not None:
            meta['public_listing'] = {
                'models': [self.model], 'complete': True, 'source': base + '/pricing',
                'fetched_at': '2027-01-15T08:00:01Z', 'endpoint_rows': [
                    {'name': self.model, 'endpoint_types': public, 'available': None}]}
        if denied:
            meta['credential_failures'] = {credential_model_binding(base, 'new', section): {
                'section': section, 'operator_confirmed': True, 'http_status': 403,
                'fetched_at': '2026-12-12T00:00:00Z', 'reason': 'permission'}}
        live = [ProbeResult(host=self.host, origin=base, section=section, api_key='peer',
                            attempted=True, http_status=200, models_source=receipt['source'],
                            models=[self.model])] if current else []
        doc = {section: [{'base-url': base, 'api-key': k} for k in ['new', 'peer']]}
        originals = {(section, address, 'new'): {'gemini-4-neon': None}} if old else {}
        with patch.multiple(core, PROBE_RESULTS=live, MODEL_GENERATION_STARTED_AT=1800000000,
                            SITE_MODEL_INVENTORY={self.host: {'site': meta}}, SCOPE_MODEL_SELECTION={},
                            SOURCE_KEY_MODELS=originals, PROBE_REACHABLE_BY_HOST={}, PROBE_SUCCESS_BY_HOST={},
                            PROBE_EMPTY_SECTIONS=set(), ACTIVE_CATALOG={}, SITE_SECTIONS={},
                            RECOVERY_PROBE_MODELS={}, _MODEL_EVIDENCE_CACHE={}, SITE_MODEL_CROSSCHECK={}):
            if peer:
                core.credential_scope_conflicts(doc, scope_selection=core.SCOPE_MODEL_SELECTION)
            return core.models_for({}, section, self.host, source_url=base,
                                   source_keys=keys, require_evidence=discover)

    def test_untyped_public_rows_are_not_an_empty_credential_directory(self):
        self.assertEqual(self.choose(old=True, cached=False, public=[]), ['gemini-4-neon'])
        self.assertEqual(self.choose(cached=False, public=[]), [core.DISABLED_MODEL_NAME])
        self.assertEqual(self.choose(old=True, cached=False, public=[], discover=True), [])

    def test_explicit_other_protocol_is_not_untyped(self):
        self.assertEqual(self.choose(old=True, cached=False, public=['anthropic']),
                         [core.DISABLED_MODEL_NAME])

    def test_untyped_public_rows_cannot_override_denial(self):
        self.assertEqual(self.choose(old=True, cached=False, denied=True, public=[]),
                         [core.DISABLED_MODEL_NAME])

    def test_unrelated_cache_cannot_activate_new_key(self):
        self.assertEqual(self.choose(), [core.DISABLED_MODEL_NAME])

    def test_unrelated_cache_is_not_discovery_evidence(self):
        self.assertEqual(self.choose(discover=True), [])

    def test_configured_peer_cache_cannot_activate_new_key(self):
        self.assertEqual(self.choose(owner='peer', peer=True), [core.DISABLED_MODEL_NAME])

    def test_own_history_still_works(self):
        self.assertEqual(self.choose(owner='new'), [self.model])

    def test_live_representative_still_works(self):
        for scoped in (False, True):
            with self.subTest(scoped=scoped):
                self.assertEqual(self.choose(current=True, peer=scoped), [self.model])

    def test_verified_denial_wins(self):
        self.assertEqual(self.choose(peer=True, current=True, denied=True), [core.DISABLED_MODEL_NAME])

    def test_source_fallback_unchanged(self):
        self.assertEqual(self.choose(old=True, cached=False), ['gemini-4-neon'])

    def test_unrelated_cache_cannot_replace_existing_scope(self):
        self.assertEqual(self.choose(old=True), ['gemini-4-neon'])

    def test_peer_history_does_not_change_an_existing_credential(self):
        self.assertEqual(self.choose(owner='peer', old=True, peer=True), ['gemini-4-neon'])

    def test_history_does_not_prove_new_discovery_even_for_active_source(self):
        self.assertEqual(self.choose(old=True, discover=True), [])

    def test_own_directory_takes_precedence_over_other_history(self):
        self.assertEqual(self.choose(owner='new', old=True, peer=True), [self.model])

    def test_successful_representative_stays_available_to_existing_credential(self):
        self.assertEqual(self.choose(owner='retired', old=True, current=True, peer=True), [self.model])


class CurrentDirectoryPrecedence(unittest.TestCase):
    base = 'https://current.invalid'
    section = core.SECTION_GEMINI
    newer = 'models/gemini-4-carbon'
    prior = 'models/gemini-4-neon'

    def scope(self, *, replay=False, groups=(None, None), own=False, empty=False,
              complete=True, other_base=False, multiple=False, failure=None, suppressed=False, disjoint=False):
        host = 'current.invalid'
        peer_base = self.base + '/private' if other_base else self.base
        entries, receipts, batch, results = [], {}, set(), []
        def add(key, base, names, group, current):
            entries.append({'base-url': base, 'api-key': key})
            identity = credential_model_binding(base, key, self.section)
            rec = {'section': self.section, 'source': base + '/v1beta/models', 'models': names,
                   'fetched_at': '2026-12-28T00:00:00Z' if current else '2026-12-10T00:00:00Z',
                   'complete': True}
            if group:
                rec.update(permission_group_verified=True, permission_group=group)
            receipts[identity] = rec
            if current and replay:
                batch.add((host, self.section, identity))
            elif current:
                result = ProbeResult(host=host, origin=base, section=self.section, api_key=key,
                                     attempted=True, http_status=200, models_source=rec['source'], models=names)
                result.complete = complete
                results.append(result)
        add('owner', self.base, [self.prior], groups[0], own)
        add('peer', peer_base, [] if empty else [self.newer], groups[1], True)
        if multiple:
            add('second', peer_base, [self.prior] if disjoint else [self.newer, self.prior], groups[1], True)
        meta = {'credential_model_lists': receipts}
        if failure:
            reason, date = failure
            meta['credential_failures'] = {credential_model_binding(self.base, 'owner', self.section): {
                'section': self.section, 'operator_confirmed': True, 'http_status': 403,
                'fetched_at': date+'T00:00:00Z', 'reason': reason}}
        if suppressed:
            entries[0].update({'excluded-models': ['*'], 'weight': 0})
        selected = {}
        with patch.multiple(core, PROBE_RESULTS=results, MODEL_GENERATION_STARTED_AT=1800000000,
                            SITE_MODEL_INVENTORY={host: {'site': meta}},
                            SCOPE_MODEL_SELECTION={}, SOURCE_KEY_MODELS={}, PROBE_REACHABLE_BY_HOST={},
                            PROBE_SUCCESS_BY_HOST={}, PROBE_EMPTY_SECTIONS=set(), ACTIVE_CATALOG={},
                            SITE_SECTIONS={}, RECOVERY_PROBE_MODELS={}, _MODEL_EVIDENCE_CACHE={},
                            SITE_MODEL_CROSSCHECK={}):
            core.credential_scope_conflicts({self.section: entries}, scope_selection=selected,
                                            batch_bindings=batch)
            if suppressed:
                with patch.object(core, 'SCOPE_MODEL_SELECTION', selected):
                    self.assertEqual(core.probe_supported_disabled_scopes({self.section: entries}, {}), set())
            return selected[self.section, core.normalize_base_url(self.base, self.section), 'owner']

    def test_verified_batch_overrides_retained_directory(self):
        self.assertEqual(self.scope(replay=True), (self.newer,))

    def test_live_overrides_retained_directory(self):
        self.assertEqual(self.scope(), (self.newer,))

    def test_same_permission_group_uses_complete_common_models(self):
        for replay in (False, True):
            self.assertEqual(self.scope(replay=replay, groups=('one', 'one'), multiple=True), (self.newer,))

    def test_distinct_permission_groups_and_bases_preserve_owner(self):
        for replay in (False, True):
            self.assertEqual(self.scope(replay=replay, groups=('one', 'two')), (self.prior,))
            self.assertEqual(self.scope(replay=replay, other_base=True), (self.prior,))

    def test_current_own_result_never_replaced(self):
        for replay in (False, True):
            self.assertEqual(self.scope(replay=replay, own=True), (self.prior,))

    def test_incomplete_or_empty_peer_cannot_erase_history(self):
        self.assertEqual(self.scope(complete=False), (self.prior,))
        self.assertEqual(self.scope(empty=True), (self.prior,))
        self.assertEqual(self.scope(empty=True, replay=True), (self.prior,))
        for replay in (False, True):
            self.assertEqual(self.scope(replay=replay, multiple=True, disjoint=True), (self.prior,))

    def test_current_permission_denial_blocks_peer_and_old_quota_does_not(self):
        for replay in (False, True):
            self.assertEqual(self.scope(replay=replay, failure=('permission', '2026-12-15')),
                             (core.DISABLED_MODEL_NAME,))
            self.assertEqual(self.scope(replay=replay, failure=('quota', '2026-12-04')), (self.newer,))

    def test_peer_never_reopens_an_excluded_owner(self):
        for replay in (False, True):
            self.scope(replay=replay, suppressed=True)

    def test_unknown_owner_cannot_replace_history_from_one_named_group(self):
        for replay in (False, True):
            self.assertEqual(self.scope(replay=replay, groups=(None, 'one')), (self.prior,))
            self.assertEqual(self.scope(replay=replay, groups=('one', None)), (self.prior,))


class FailedDirectoryFallback(unittest.TestCase):
    prior = 'models/gemini-4-history'
    source = 'gemini-4-source'
    current = 'models/gemini-4-current'
    off = core.DISABLED_MODEL_NAME

    def choose(self, *, status=503, history=True, active=True, groups=(None, None),
               peers='normal', replay=False, denied=False, unverified=False):
        host, section = 'failed.invalid', core.SECTION_GEMINI
        base = 'https://' + host
        url = base + '/v1beta/models'
        records, results, batch = {}, [], set()
        rows = [{'base-url': base, 'api-key': 'owner', 'models': [{'name': self.source}]}]
        if not active:
            rows[0].update({'excluded-models': ['*'], 'weight': 0})
        meta = {'credential_model_lists': records}
        owner = credential_model_binding(base, 'owner', section)
        if history:
            records[owner] = dict(complete=True, source=url, section=section, models=[self.prior],
                                  fetched_at='2026-12-10T00:00:00Z', permission_group=groups[0],
                                  permission_group_verified=not unverified)
        if denied:
            meta['credential_failures'] = {owner: dict(section=section, operator_confirmed=True, http_status=403,
                                                       fetched_at='2026-12-15T00:00:00Z', reason='permission')}
        if status is not None:
            attempt = ProbeResult(host=host, origin=base, section=section, api_key='owner', attempted=True,
                                  http_status=status, models_source=url, models=['models/gemini-4-partial'])
            attempt.complete = False
            results.append(attempt)
        names = {'none': [], 'normal': [[self.current]], 'empty': [[]],
                 'disjoint': [[self.current], ['models/gemini-4-other']],
                 'common': [[self.current], [self.current, self.prior]]}[peers]
        for n, models in enumerate(names):
            key = 'peer' + str(n)
            rows.append({'base-url': base, 'api-key': key})
            identity = credential_model_binding(base, key, section)
            records[identity] = dict(section=section, source=url, complete=True, models=models,
                                     fetched_at='2026-12-28T00:00:00Z', permission_group=groups[1],
                                     permission_group_verified=True)
            if replay:
                batch.add((host, section, identity))
            else:
                results.append(ProbeResult(host=host, origin=base, section=section, api_key=key, attempted=True,
                                           http_status=200, models_source=url, models=models))
        doc = {section: rows}
        with patch.multiple(core, MODEL_GENERATION_STARTED_AT=1800000000, PROBE_RESULTS=results,
                            SITE_MODEL_INVENTORY={host: {'site': meta}}, SCOPE_MODEL_SELECTION={},
                            SOURCE_MODEL_SETS={}, SOURCE_KEY_MODELS={}, PROBE_REACHABLE_BY_HOST={},
                            PROBE_SUCCESS_BY_HOST={}, PROBE_EMPTY_SECTIONS=set(), ACTIVE_CATALOG={},
                            SITE_SECTIONS={}, RECOVERY_PROBE_MODELS={}, _MODEL_EVIDENCE_CACHE={},
                            SITE_MODEL_CROSSCHECK={}):
            core._remember_source_models(doc)
            core.credential_scope_conflicts(doc, scope_selection=core.SCOPE_MODEL_SELECTION, batch_bindings=batch)
            if not active:
                self.assertEqual(core.probe_supported_disabled_scopes(doc, {}), set())
            return core.models_for({}, section, host, source_url=base, source_keys=('owner',))

    def test_failed_owner_retains_history_when_peers_cannot_supply_models(self):
        for peers in ('none', 'empty', 'disjoint'):
            for replay in (True, False):
                with self.subTest(peers=peers, replay=replay):
                    self.assertEqual(self.choose(peers=peers, replay=replay), [self.prior])

    def test_partial_200_cannot_replace_own_history_or_source(self):
        for history in (True, False):
            with self.subTest(history=history):
                self.assertEqual(self.choose(status=200, history=history, peers='none'),
                                 [self.prior if history else self.source])

    def test_current_intersection_precedes_failed_owners_history(self):
        for replay in (True, False):
            for groups in ((None, None), ('one', 'one')):
                self.assertEqual(self.choose(groups=groups, peers='common', replay=replay), [self.current])

    def test_unknown_and_distinct_groups_keep_own_scope(self):
        for replay in (True, False):
            self.assertEqual(self.choose(groups=('one', 'two'), replay=replay), [self.prior])
            self.assertEqual(self.choose(groups=('one', 'one'), unverified=True, replay=replay), [self.prior])
            self.assertEqual(self.choose(groups=(None, 'one'), history=False, replay=replay), [self.source])

    def test_untested_unknown_owner_cannot_fall_through_to_named_site_results(self):
        for replay in (True, False):
            self.assertEqual(self.choose(status=None, groups=(None, 'one'), history=False, replay=replay),
                             [self.source])

    def test_empty_intersection_keeps_only_active_source(self):
        for peers in ('none', 'empty', 'disjoint'):
            for replay in (True, False):
                for active in (True, False):
                    with self.subTest(peers=peers, replay=replay, active=active):
                        self.assertEqual(self.choose(peers=peers, replay=replay, history=False, active=active),
                                         [self.source if active else self.off])

    def test_failed_attempt_cannot_clear_denial_or_reopen_suppressed_owner(self):
        for replay in (True, False):
            for status in (503, 200):
                self.assertEqual(self.choose(status=status, denied=True, replay=replay), [self.off])
            self.choose(active=False, replay=replay)


class SourceAbsentCredential(unittest.TestCase):
    """Only rows in the input YAML qualify for historical fallback."""
    host = 'absent.invalid'
    base = 'https://absent.invalid'
    section = core.SECTION_GEMINI
    past = 'models/gemini-4-neon'
    current = 'models/gemini-4-carbon'
    off = [core.DISABLED_MODEL_NAME]

    def select(self, *, direct=False, existing=False, other_path=False, status=None,
               current_peer=False, batch=False, group=None, public=None, summary=False,
               denied=False, discover=False, browser=False, openai=False):
        section = core.SECTION_OPENAI if openai else self.section
        kind = 'openai' if openai else 'gemini'
        base = core.normalize_base_url(self.base, section)
        url = base + ('/models' if openai else '/v1beta/models')
        key = 'arrival'
        model = 'gpt-9-astra' if openai else self.past
        owner = credential_model_binding(base, key, section)
        old = '2026-12-07T00:00:00Z'
        now = '2026-12-29T00:00:01Z'
        record = dict(section=section, models=[model], fetched_at=old, complete=True, source=url)
        if group:
            record.update(permission_group_verified=True, permission_group=group)
        meta = {'browser_model_lists' if browser else 'credential_model_lists': {owner: record}}
        if public:
            meta['public_listing'] = dict(complete=True, source=self.base+'/pricing', models=[model],
                                          fetched_at=now if public == 'new' else old)
        if denied:
            meta['credential_failures'] = {owner: dict(section=section, operator_confirmed=True,
                http_status=403, fetched_at='2026-12-18T00:00:00Z', reason='permission')}
        def entry(address, value):
            row = {'base-url': address}
            if openai:
                row['api-key-entries'] = [{'api-key': value}]
            else:
                row['api-key'] = value
            return row
        rows = [entry(base, 'peer')]
        identities = {(section, base, 'peer')}
        if existing or other_path:
            original = core.normalize_base_url(self.base + '/different', section) if other_path else base
            rows.append(entry(original, key))
            identities.add((section, original, key))
        doc = {section: rows}
        accounts = [core.Account(1, base, key, (kind,))]
        live = []
        if status is not None:
            names = [self.current] if status == 200 else []
            live.append(ProbeResult(host=self.host, origin=base, section=section, api_key=key,
                attempted=True, http_status=status, models_source=url, models=names))
        if current_peer:
            live.append(ProbeResult(host=self.host, origin=base, section=section, api_key='peer',
                attempted=True, http_status=200, models_source=url, models=[self.current]))
        bindings = {(self.host, section, owner)} if batch else set()
        with patch.object(core, 'SOURCE_CREDENTIAL_SCOPES', frozenset(identities), create=True), patch.multiple(
                core, PROBE_RESULTS=live, SITE_MODEL_INVENTORY={self.host: {'site': meta}},
                MODEL_GENERATION_STARTED_AT=core._iso_timestamp('2026-12-29T00:00:00Z'),
                SCOPE_MODEL_SELECTION={}, SOURCE_KEY_MODELS={}, PROBE_EMPTY_SECTIONS=set(),
                PROBE_REACHABLE_BY_HOST={self.host: {kind: [model]}} if summary else {},
                PROBE_SUCCESS_BY_HOST={self.host: {kind: True}} if summary else {},
                ACTIVE_CATALOG={}, SITE_SECTIONS={}, SITE_MODEL_SOURCE_RECIPES={},
                SITE_SCOPE_BASES={}, SITE_INVENTORY_USED={}, LIVE_WEBSITE_SELECTION={},
                RECOVERY_PROBE_MODELS={}, _MODEL_EVIDENCE_CACHE={}, SITE_MODEL_CROSSCHECK={}):
            if not direct:
                core.credential_scope_conflicts(doc, accounts, scope_selection=core.SCOPE_MODEL_SELECTION,
                                                batch_bindings=bindings)
            return core.models_for({}, section, self.host, source_url=base, source_keys=(key,),
                                   require_evidence=discover)

    def test_new_key_cannot_replay_its_own_saved_directory(self):
        for direct in (False, True):
            with self.subTest(direct=direct):
                self.assertEqual(self.select(direct=direct), self.off)
                self.assertEqual(self.select(direct=direct, discover=True), [])

    def test_no_history_for_a_different_endpoint_or_new_openai_entry(self):
        self.assertEqual(self.select(other_path=True), self.off)
        self.assertEqual(self.select(openai=True), self.off)

    def test_failed_attempt_does_not_revive_an_absent_key(self):
        for status in (401, 503):
            with self.subTest(status=status):
                self.assertEqual(self.select(status=status), self.off)

    def test_legacy_summary_and_stale_pages_are_not_current(self):
        for params in ({'summary': True}, {'public': 'old'}, {'browser': True}):
            with self.subTest(params=params):
                self.assertEqual(self.select(**params), self.off)

    def test_confirmed_current_scope_and_own_live_directory_remain_eligible(self):
        self.assertEqual(self.select(batch=True), [self.past])
        self.assertEqual(self.select(status=200), [self.current])
        self.assertEqual(self.select(current_peer=True), [self.current])
        self.assertEqual(self.select(public='new'), [self.past])

    def test_denial_and_separate_group_cannot_inherit_a_peer(self):
        self.assertEqual(self.select(denied=True, current_peer=True), self.off)
        self.assertEqual(self.select(group='private', current_peer=True), self.off)

    def test_existing_scope_keeps_its_history_even_without_a_models_array(self):
        self.assertEqual(self.select(existing=True), [self.past])
        self.assertEqual(self.select(existing=True, status=503), [self.past])
        self.assertEqual(self.select(existing=True, openai=True), ['gpt-9-astra'])
