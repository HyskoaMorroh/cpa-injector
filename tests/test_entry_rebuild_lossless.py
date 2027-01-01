"""条目重建不丢内容；站点声明与默认重开不互相抵消；对自己的产物再跑一遍不变。

这些用例对应独立审查用合成数据复现出的问题。全部为合成数据，不发任何网络请求。
"""
from pathlib import Path
import sys
import unittest
import unittest.mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import test_preserve_mode_parameters as preserve
from fixture_directories import single_directory_batch

NEW_HOST, OLD_HOST = preserve.NEW_HOST, preserve.OLD_HOST

STALE = '      user-agent: "synthetic-stale-client/0.0.1"\n'      # 过时的受管请求头：触发条目重建
HEAD = ('port: 8317\ncodex-api-key:\n  - api-key: "synthetic-old-key"\n'
        '    base-url: "https://old.invalid/v1"\n    priority: 7\n')
MODELS = '    models:\n      - name: "gpt-8.0-legacy"\n        alias: ""\n'


class Base(unittest.TestCase):
    setUp = preserve.PreserveModeParameterTests.setUp
    run_main = preserve.PreserveModeParameterTests.run_main
    entries = preserve.PreserveModeParameterTests.entries

    def source(self, text):
        self.config.write_text(text, encoding="utf-8")

    def save_old_site_directory(self, base=None):
        return preserve.PreserveModeParameterTests.save_old_site_directory(self, base)

    def old(self):
        return self.entries()["synthetic-old-key"]

    def rerun_on_own_output(self, *extra, sites=False):
        """拿产物当源配置再跑一遍；返回 (字节是否不变, 第二次运行的日志)。"""
        first = self.output.read_bytes()
        self.config.write_bytes(first)
        self.logged.clear()
        self.assertEqual(self.run_main(*extra, sites=sites), 0)
        return self.output.read_bytes() == first, list(self.logged)

    def declare_site(self, host=OLD_HOST, section=None, **site):
        body = {"host": host, "sections": {core.SECTION_CODEX: section} if section else {}}
        body.update(site)
        self.sites.write_text(yaml.safe_dump({"version": 1, "sites": [body]}, allow_unicode=True), encoding="utf-8")


class RebuildKeepsOperatorContentTests(Base):
    def test_custom_headers_rules_and_connection_pool_survive_a_rebuild(self):
        self.source(HEAD + "    headers:\n" + STALE
                    + '      X-Route: "team-a"\n      x_trace_tag: "t1"\n      "X.Dotted": "d1"\n'
                      "      X-Folded: >-\n        team-a\n        team-b\n"
                      "    connection-pool:\n      max-idle-conns-per-host: 4\n"
                      "    request-scoped-errors:\n      - status: 418\n        match:\n          - \"teapot\"\n"
                      '        action: "continue"\n' + MODELS)
        self.assertEqual(self.run_main(), 0)
        old = self.old()
        headers = old["headers"]
        self.assertEqual({name: headers[name] for name in ("X-Route", "x_trace_tag", "X.Dotted", "X-Folded")},
                         {"X-Route": "team-a", "x_trace_tag": "t1", "X.Dotted": "d1", "X-Folded": "team-a team-b"})
        self.assertEqual(headers["user-agent"], dict(core.SECTION_HEADERS[core.SECTION_CODEX])["user-agent"])
        self.assertEqual(old["connection-pool"], {"max-idle-conns-per-host": 4})
        self.assertIn({"status": 418, "match": ["teapot"], "action": "continue"}, old["request-scoped-errors"])
        for rule in core.cooldown_rules_value():
            self.assertIn(rule, old["request-scoped-errors"])
        self.assertEqual(old["models"], [{"name": "gpt-8.0-legacy", "alias": ""}])
        unchanged, logged = self.rerun_on_own_output()
        self.assertTrue(unchanged)
        self.assertFalse(any("更新既有条目" in line for line in logged), logged)

    def test_headers_written_in_other_yaml_styles_survive(self):
        styles = {
            "flow": '    headers: {user-agent: "synthetic-stale-client/0.0.1", X-Route: "team-a"}\n',
            "eight spaces": '    headers:\n        user-agent: "synthetic-stale-client/0.0.1"\n        X-Route: "team-a"\n',
            "single quoted": "    headers:\n      user-agent: 'synthetic-stale-client/0.0.1'\n      'X-Route': 'team-a'\n",
        }
        for label, block in styles.items():
            with self.subTest(style=label):
                self.source(HEAD + block + MODELS)
                self.assertEqual(self.run_main(), 0)
                self.assertEqual(self.old()["headers"]["X-Route"], "team-a")
                self.assertEqual(self.old()["headers"]["user-agent"],
                                 dict(core.SECTION_HEADERS[core.SECTION_CODEX])["user-agent"])

    def test_simple_custom_header_line_keeps_its_exact_text_and_note(self):
        self.source(HEAD + "    headers:\n" + STALE + '      X-Route: "team-a" # 路由备注\n' + MODELS)
        self.assertEqual(self.run_main(), 0)
        self.assertIn('      X-Route: "team-a" # 路由备注\n', self.output.read_text(encoding="utf-8"))

    def test_rule_covered_by_the_authoritative_one_is_dropped_and_custom_ones_stay(self):
        status, keywords, action = core.COOLDOWN_RULES[0]
        self.source(HEAD + "    headers:\n" + STALE
                    + "    request-scoped-errors:\n"
                    + "      - status: %d\n        match:\n          - \"%s\"\n        action: \"%s\"\n" % (status, keywords[0], action)
                    + "      - status: %d\n        match:\n          - \"operator-keyword\"\n        action: \"%s\"\n" % (status, action)
                    + MODELS)
        self.assertEqual(self.run_main(), 0)
        rules = self.old()["request-scoped-errors"]
        self.assertNotIn({"status": status, "match": [keywords[0]], "action": action}, rules)
        self.assertIn({"status": status, "match": ["operator-keyword"], "action": action}, rules)
        self.assertEqual(rules[:len(core.COOLDOWN_RULES)], core.cooldown_rules_value())
        self.assertTrue(self.rerun_on_own_output()[0])

    def test_self_check_would_catch_a_rebuild_that_drops_operator_content(self):
        self.source(HEAD + "    headers:\n" + STALE + '      X-Route: "team-a"\n' + MODELS)
        original = core.compute_entry_update

        def lossy(*args, **kwargs):
            result = original(*args, **kwargs)
            if result is None:
                return None
            body, reasons = result
            return [line for line in body if "X-Route" not in line], reasons

        with unittest.mock.patch.object(core, "compute_entry_update", side_effect=lossy):
            with self.assertRaises(core.InjectorError):
                self.run_main()
        self.assertFalse(self.output.exists())
        self.assertTrue(any("自定义请求头在条目重建时丢失" in line for line in self.logged), self.logged)


class ReopenAndLayoutTests(Base):
    def test_suppressed_entry_that_also_needs_correction_is_reopened_not_rejected(self):
        # 回归：weight<=0 的条目同时需要参数校正时，默认运行自检失败、不写文件。
        self.accounts.write_text(f"https://{OLD_HOST}/v1,synthetic-old-key,codex\n", encoding="utf-8")
        self.save_old_site_directory()
        self.source(HEAD + "    weight: 0 # 2026-09-01 额度用完，先停\n    headers:\n" + STALE + MODELS)
        self.assertEqual(self.run_main("--unsuppress"), 0)
        self.assertEqual(self.old()["weight"], 1)
        self.assertIn("# 2026-09-01 额度用完，先停", self.output.read_text(encoding="utf-8"))
        self.assertTrue(self.rerun_on_own_output()[0])
        for flag in ("--update-all", "--update-site"):
            with self.subTest(flag=flag):
                self.source(HEAD + "    weight: 0\n    headers:\n" + STALE + MODELS)
                extra = (flag, OLD_HOST) if flag == "--update-site" else (flag,)
                self.assertEqual(self.run_main("--unsuppress", *extra), 0)
                self.assertEqual(self.old().get("weight", 1), 1)

    def test_no_unsuppress_keeps_the_entry_suppressed(self):
        self.source(HEAD + "    weight: 0\n    headers:\n" + STALE + MODELS)
        self.assertEqual(self.run_main("--no-unsuppress"), 0)
        self.assertEqual(self.old()["weight"], 0)

    def scattered(self):
        def entry(key, host):
            return "\n".join(core.render_entry(core.SECTION_CODEX, key, f"https://{host}/v1", 0,
                                               ["gpt-9.1"], "fixture-stamp", "fixture")) + "\n"
        return ("port: 8317\ncodex-api-key:\n" + entry("synthetic-a1", "site-a.invalid")
                + entry("synthetic-b1", "site-b.invalid") + entry("synthetic-a2", "site-a.invalid"))

    def test_same_site_entries_that_are_not_adjacent_keep_order_in_preserve_mode(self):
        # 保守模式不合并相邻同站条目，输入顺序和注释仍应保留。
        self.source(self.scattered())
        self.assertEqual(self.run_main("--preserve-unselected"), 0)
        document = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        keys = [entry["api-key"] for entry in document[core.SECTION_CODEX]]
        self.assertEqual(keys[:3], ["synthetic-a1", "synthetic-b1", "synthetic-a2"])
        self.assertTrue(self.rerun_on_own_output("--preserve-unselected")[0])

    def test_adding_a_key_to_a_site_that_is_already_split_is_allowed(self):
        self.source(self.scattered())
        self.accounts.write_text("https://site-a.invalid,synthetic-a3,codex\n", encoding="utf-8")
        self.assertEqual(self.run_main(), 0)
        document = yaml.safe_load(self.output.read_text(encoding="utf-8"))
        self.assertEqual(sorted(entry["api-key"] for entry in document[core.SECTION_CODEX]),
                         ["synthetic-a1", "synthetic-a2", "synthetic-a3", "synthetic-b1"])
        self.assertLessEqual(core.host_block_count(self.output.read_text(encoding="utf-8").split("\n"),
                                                   core.SECTION_CODEX)["site-a.invalid"], 2)

    def test_update_all_still_merges_the_split_site_into_one_block(self):
        self.source(self.scattered())
        self.assertEqual(self.run_main("--update-all"), 0)
        self.assertEqual(core.host_block_count(self.output.read_text(encoding="utf-8").split("\n"),
                                               core.SECTION_CODEX)["site-a.invalid"], 1)


class SourceOrderTests(unittest.TestCase):
    def test_preserve_first_seen_model_order_per_key_across_rows(self):
        url = 'https://synthetic.invalid/v1'
        keys = ('first', 'second')
        names = ['m12', 'm1', 'M1', 'm9', 'm3', 'm7', 'm2', 'm6', 'm0']
        for section in (core.SECTION_CODEX, core.SECTION_OPENAI):
            rows = []
            for key, seen in [('first', names[:5]), ('first', names[3:7]), ('second', names[4:])]:
                row = {'base-url': url, 'models': [{'name': n} for n in seen]}
                if section == core.SECTION_OPENAI:
                    row['api-key-entries'] = [{'api-key': key}]
                else:
                    row['api-key'] = key
                rows.append(row)
            with self.subTest(section=section), unittest.mock.patch.multiple(
                    core, SOURCE_KEY_MODELS={}, SOURCE_MODEL_SETS={}, SITE_SECTIONS={}):
                core._remember_source_models({section: rows})
                fallback = core._source_model_fallback
                self.assertEqual(fallback(section, 'synthetic.invalid', url, keys), names)
                self.assertEqual(fallback(section, 'synthetic.invalid', url, keys[:1]), names[:7])
                self.assertEqual(fallback(section, 'synthetic.invalid', url, keys + ('absent',)), [])

    def test_directory_order_reaches_tier_selection_for_saved_and_live_catalogs(self):
        from probe import ProbeResult
        host = 'synthetic.invalid'
        url = 'https://synthetic.invalid/v1'
        section = core.SECTION_CODEX
        names = ['gpt-image-2.6-sunburst', 'gpt-image-2-1024x1024', 'o3', 'gpt-image-2.5-flare',
                 'gpt-image-2', 'gpt-image-2.6', 'gpt-6.2-sol', 'gpt-6.3-astra']
        for live in (False, True):
            results = [ProbeResult(host=host, section=section, origin=url, api_key='first',
                                   attempted=True, http_status=200, models=names, models_source=url+'/models')]
            with self.subTest(live=live), unittest.mock.patch.multiple(
                    core, PROBE_RESULTS=results if live else [], ACTIVE_CATALOG={},
                    PROBE_SUCCESS_BY_HOST={}, PROBE_REACHABLE_BY_HOST={}, SITE_MODEL_INVENTORY={},
                    SITE_SECTIONS={}, SITE_MODEL_CROSSCHECK={}, LIVE_WEBSITE_SELECTION={},
                    SCOPE_MODEL_SELECTION={}, _MODEL_EVIDENCE_CACHE={}), unittest.mock.patch.object(
                    core, 'select_two_probe_tiers', wraps=core.select_two_probe_tiers) as tiers:
                core.models_for({}, section, host, source_url=url, source_keys=('first',),
                                credential_inventory=None if live else names)
                selected = tiers.call_args_list[0].args[0]
                self.assertGreater(len(selected), 3)
                self.assertEqual(selected, [name for name in names if name in selected])

    def test_special_site_alias_only_applies_to_real_registrations(self):
        disabled = core.ModelSpec(core.DISABLED_MODEL_NAME)
        real = core.ModelSpec('gpt-9.1')
        with unittest.mock.patch.dict(core.SPECIAL_SITE_SLUGS, {'synthetic.invalid': 'syn'}):
            specs = core.apply_special_site_aliases('synthetic.invalid', core.SECTION_CODEX, [disabled, real])
            self.assertEqual([(s.name, s.alias, s.force_mapping) for s in specs], [
                (disabled.name, '', False), (real.name, '', False), (real.name, 'gpt-9.1-syn', True)])


class DeclarationsDoNotFightDefaultsTests(Base):
    def test_disabled_placeholders_receive_an_empty_alias_on_the_first_write(self):
        source = (
            "codex-api-key:\n"
            "  - api-key: synthetic-codex\n"
            "    base-url: https://codex.invalid/v1\n"
            "    models:\n"
            f'      - name: "{core.DISABLED_MODEL_NAME}"\n'
            "openai-compatibility:\n"
            "  - name: site\n"
            "    base-url: https://openai.invalid/v1\n"
            "    models:\n"
            f'      - name: "{core.DISABLED_MODEL_NAME}"\n'
            "    api-key-entries:\n"
            "      - api-key: synthetic-openai\n"
        )
        result = core.disable_placeholder_entries(source.splitlines())
        document = yaml.safe_load("\n".join(result))
        for section, entry in ((core.SECTION_CODEX, document[core.SECTION_CODEX][0]),
                               (core.SECTION_OPENAI, document[core.SECTION_OPENAI][0])):
            with self.subTest(section=section):
                self.assertEqual(entry["models"],
                                 [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])

    def test_protected_placeholder_survives_reconciliation_and_second_pass(self):
        base = 'https://old.invalid'
        self.source(HEAD + MODELS + 'claude-api-key:' + chr(10) + chr(10).join([
            '  - api-key: synthetic-off', '    base-url: ' + base, '    weight: 0',
            '    excluded-models: ["*"]', '    models:', '      - name: ' + core.DISABLED_MODEL_NAME,
            '        alias: ""', '        is-compat: true  # operator note', '']))
        self.accounts.write_text(base + ',synthetic-off,claude' + chr(10), encoding='utf8')
        with unittest.mock.patch.object(core, 'models_for', side_effect=lambda plan, section, *a, **kw:
                ['claude-opus-9-0'] if section == core.SECTION_CLAUDE else ['gpt-8.0-legacy']):
            self.assertEqual(self.run_main('--update-all'), 0)
            text = self.output.read_text(encoding='utf8')
            row = yaml.safe_load(text)[core.SECTION_CLAUDE][0]
            self.assertEqual(row['models'], [{'name': core.DISABLED_MODEL_NAME, 'alias': '', 'is-compat': True}])
            self.assertIn('is-compat: true  # operator note', text)
            self.assertEqual(row['weight'], 0)
            self.assertIn('*', row['excluded-models'])
            self.assertTrue(self.rerun_on_own_output('--update-all')[0])

    def test_protected_claude_placeholder_keeps_its_own_metadata(self):
        for compat in (True, False, None):
            for recover in (False, True):
                with self.subTest(compat=compat, recover=recover):
                    original = {"name": core.DISABLED_MODEL_NAME, "alias": "", "display-name": "operator label"}
                    if compat is not None:
                        original["is-compat"] = compat
                    block = ['  - api-key: synthetic-disabled', '    base-url: https://old.invalid',
                             '    weight: 0', '    excluded-models: ["*"]', '    models:',
                             '      - name: ' + core.DISABLED_MODEL_NAME, '        alias: ""',
                             '        display-name: operator label  # original note']
                    if compat is not None:
                        block.append('        is-compat: ' + str(compat).lower())
                    parsed = core._parse_entry_blocks(block, 0, len(block))[1]
                    updated = core.compute_entry_update(core.SECTION_CLAUDE, 'old.invalid', parsed, 7,
                        [core.ModelSpec('claude-opus-9-0')], reactivate=True, reactivate_exclusions=recover)
                    self.assertIsNotNone(updated)
                    text = chr(10).join(updated[0])
                    row = yaml.safe_load(text)[0]
                    if recover:
                        self.assertEqual([x['name'] for x in row['models']], ['claude-opus-9-0'])
                        self.assertNotIn('is-compat', row['models'][0])
                        self.assertNotIn('*', row.get('excluded-models') or [])
                    else:
                        self.assertEqual(row['models'], [original])
                        self.assertIn('display-name: operator label  # original note', text)
                        self.assertEqual(row['weight'], 0)
                        self.assertIn('*', row['excluded-models'])

    def test_placeholder_recovery_applies_only_to_the_matching_credential_and_url(self):
        section = core.SECTION_CODEX
        def entry(url, key, name):
            return (f'  - api-key: "{key}"\n    base-url: "{url}"\n    weight: 0\n'
                    f'    excluded-models: ["*"]\n    models:\n      - name: "{name}"\n')

        url = "https://old.invalid/tenant-a/v1"
        entries = [(url, "fixture-original"), (url, "fixture-other"),
                   ("https://old.invalid/tenant-b/v1", "fixture-original"),
                   ("https://superold.invalid/tenant-a/v1", "fixture-original")]
        source = section + ":\n" + "".join(entry(base, key, core.DISABLED_MODEL_NAME if i == 0 else "gpt-9.1")
                                            for i, (base, key) in enumerate(entries))
        from probe import ProbeResult
        receipt = ProbeResult(host="old.invalid", section=section, origin=url, api_key="fixture-original",
                              attempted=True, http_status=200, models=["gpt-9.1"], models_source=url+"/models")
        with unittest.mock.patch.multiple(core, SOURCE_PLACEHOLDER_KEYS=set(), PROBE_RESULTS=[],
                PROBE_REACTIVATION_SCOPES=set(), PROBE_SUCCESS_BY_HOST={"old.invalid": {"codex": True}},
                SITE_SECTIONS={}, SCOPE_MODEL_SELECTION={}, SITE_MODEL_INVENTORY={}, _MODEL_EVIDENCE_CACHE={}):
            doc = yaml.safe_load(source)
            core.remember_placeholder_sources(doc)
            observed = source.replace(core.DISABLED_MODEL_NAME, "gpt-9.1").splitlines()
            self.assertEqual(core.recover_placeholder_entries(observed), observed)
            core.PROBE_RESULTS.append(receipt)
            scopes = core.probe_supported_disabled_scopes(doc, {"codex": ["gpt-9.1"]})
            self.assertEqual(scopes, {(section, core.normalize_base_url(url, section), "fixture-original")})
            core.PROBE_REACTIVATION_SCOPES.update(scopes)
            result = core.recover_placeholder_entries(observed)
        parsed = yaml.safe_load("\n".join(result))[section]
        self.assertEqual([item["weight"] for item in parsed], [1, 0, 0, 0])
        self.assertEqual([item.get("excluded-models") or [] for item in parsed], [[], ["*"], ["*"], ["*"]])

    ALIAS = {"mode": "replace", "models": [{"name": "gpt-9.1", "alias": "gpt-nine", "force-mapping": True}]}

    def test_declared_forced_alias_is_written_with_its_plain_registration_and_is_stable(self):
        # 回归：声明的别名第一次只写别名一条，下一次运行又被入口修复补上真实模型名。
        for update in (False, True):
            with self.subTest(update=update):
                self.source("port: 8317\n")
                self.accounts.write_text(f"https://{OLD_HOST},synthetic-old-key,codex\n", encoding="utf-8")
                self.save_old_site_directory()
                # A new credential needs the directory from this batch. On rerun it is in the source.
                batch = single_directory_batch(self.config, core.SECTION_CODEX, f"https://{OLD_HOST}/v1",
                                               "synthetic-old-key")
                self.declare_site(section=self.ALIAS, **({"update": True} if update else {}))
                self.assertEqual(self.run_main("--batch-directory-evidence", str(batch), sites=True), 0)
                self.assertEqual([(m["name"], m.get("alias"), m.get("force-mapping")) for m in self.old()["models"]],
                                 [("gpt-9.1", "", None), ("gpt-9.1", "gpt-nine", True)])
                unchanged, logged = self.rerun_on_own_output(sites=True)
                self.assertTrue(unchanged)
                self.assertFalse(any("更新既有条目" in line for line in logged), logged)
                self.output.unlink()

    def test_declared_exclusion_keeps_the_site_closed_without_claiming_it_was_reopened(self):
        self.source(HEAD + "    headers:\n" + STALE + MODELS)
        self.declare_site(section={"mode": "append", "props": {"excluded-models": ["*"]}})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(self.old()["excluded-models"], ["*"])
        unchanged, logged = self.rerun_on_own_output("--unsuppress", sites=True)
        self.assertTrue(unchanged)
        self.assertEqual(self.old()["excluded-models"], ["*"])
        self.assertFalse(any("更新既有条目" in line for line in logged), logged)
        reopen = [line for line in logged if line.startswith("[恢复]")]
        self.assertEqual(len(reopen), 1)
        self.assertIn("本轮不执行凭据恢复，保持停用", reopen[0])

    def test_offline_unsuppress_cannot_reopen_a_panel_disable(self):
        self.source(HEAD + "    headers:\n" + STALE + MODELS + "    excluded-models:\n      - '*'\n")
        self.declare_site(host="other.invalid", section={"mode": "append", "props": {"excluded-models": ["*"]}})
        self.assertEqual(self.run_main("--unsuppress", sites=True), 0)
        self.assertEqual(self.old()["excluded-models"], ["*"])

    def test_declared_weight_zero_is_respected_on_every_run(self):
        # 显式 weight: 0 始终保留。首次产物之后若没有目录证据，
        # 不能从已停用配置恢复旧模型，应该只迁移一次到安全占位并保持稳定。
        self.source(HEAD + "    headers:\n" + STALE + MODELS)
        self.declare_site(section={"mode": "append", "props": {"weight": 0}})
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(self.old()["weight"], 0)
        self.assertEqual(self.old()["models"],
                         [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(self.old()["excluded-models"], ["*"])
        self.rerun_on_own_output(sites=True)
        self.assertEqual(self.old()["weight"], 0)
        self.assertEqual(self.old()["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(self.old()["excluded-models"], ["*"])
        stable = self.output.read_bytes()
        self.config.write_bytes(stable)
        self.logged.clear()
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(self.output.read_bytes(), stable)
        self.assertEqual(self.old()["weight"], 0)
        self.assertFalse(any("站点属性覆盖" in line for line in self.logged), self.logged)
        # 没有任何 A/A'/B/H 的新凭据也不能凭空启用。
        new_entry = self.entries()["synthetic-new-key"]
        self.assertEqual(new_entry.get("weight"), 0)
        self.assertEqual(new_entry["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(new_entry["excluded-models"], ["*"])


class SelectionByHostTests(Base):
    PORT = HEAD.replace("https://old.invalid/v1", "https://old.invalid:8443/v1") + "    headers:\n" + STALE + MODELS

    def names(self):
        return [model["name"] for model in self.old()["models"]]

    def test_site_selected_without_a_port_matches_its_entries_on_a_custom_port(self):
        # 回归：选中判断带端口、选中项不带端口，这类站点被选中后模型仍然冻结且没有提示。
        base = f"https://{OLD_HOST}:8443/v1"
        self.accounts.write_text(f"{base},synthetic-old-key,codex\n", encoding="utf-8")
        self.save_old_site_directory(base)
        self.source(self.PORT)
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        self.assertEqual(self.names(), ["gpt-9.1"])
        self.source(self.PORT)
        self.declare_site(update=True)
        self.assertEqual(self.run_main(sites=True), 0)
        self.assertEqual(self.names(), ["gpt-9.1"])
        self.assertTrue(any("update: true" in line and OLD_HOST in line for line in self.logged))

    def test_explicit_port_selects_only_that_port(self):
        self.source(self.PORT)
        self.assertEqual(self.run_main("--update-site", OLD_HOST + ":9999"), 0)
        self.assertEqual(self.names(), ["gpt-8.0-legacy"])
        self.assertTrue(any("找不到对应条目" in line and OLD_HOST + ":9999" in line for line in self.logged))

    def test_selected_site_that_matches_nothing_is_reported(self):
        self.source(HEAD + "    headers:\n" + STALE + MODELS)
        self.declare_site(host="typo.invalid", update=True)
        self.assertEqual(self.run_main("--update-site", "another-typo.invalid", sites=True), 0)
        warnings = [line for line in self.logged if "找不到对应条目" in line]
        self.assertEqual(len(warnings), 1)
        self.assertIn("typo.invalid（站点声明 update: true）", warnings[0])
        self.assertIn("another-typo.invalid（--update-site）", warnings[0])
        self.assertFalse(any("个站点声明了 update: true" in line for line in self.logged))
        self.assertEqual([model["name"] for model in self.old()["models"]], ["gpt-8.0-legacy"])

    def test_new_account_host_counts_as_a_match(self):
        self.source("port: 8317\n")
        self.accounts.write_text(f"https://{NEW_HOST},synthetic-new-key,codex\n", encoding="utf-8")
        self.assertEqual(self.run_main("--update-site", NEW_HOST), 0)
        self.assertFalse(any("找不到对应条目" in line for line in self.logged))


if __name__ == "__main__":
    unittest.main()
