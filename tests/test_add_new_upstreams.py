"""Independent add-new-upstreams generation mode.

This mode is deliberately additive: old entry text is preserved byte-for-byte,
the source config is never written, and standard output files are not touched.
"""
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cpa_account_injector as core
import cpa_gui as gui
import cli_proxy_v8
import probe
from fixture_generation import generate_fixture
import test_preserve_mode_parameters as preserve
from test_cli_proxy_v8_export import V8_SOURCE

MODELS = preserve.MODELS
NEW_HOST = preserve.NEW_HOST
OLD_HOST = preserve.OLD_HOST
SOURCE = preserve.SOURCE


class AddNewUpstreamsTests(unittest.TestCase):
    def setUp(self):
        preserve.PreserveModeParameterTests.setUp(self)
        # Add-only tests explicitly exercise the online-probe path with mocked
        # probe transport.  Supply a valid empty deny policy so these fixtures
        # test generation and retry behavior instead of the production
        # fail-closed handling for a missing declaration file.
        self.sites.write_text(
            "version: 1\nglobal:\n  probe-deny: []\nsites: []\n",
            encoding="utf-8",
        )
        policy = core._site_inventory_module()
        self.stack.enter_context(patch.object(
            policy, "classify_site_platform",
            side_effect=lambda origin, *_args, **_kwargs: {
                "group": "other", "platform": "unverified",
                "status": "not_checked", "reason": "fixture",
                "origin": origin,
            },
        ))
        self.probe_models = {
            "codex": ["gpt-9.1"],
            "claude": ["claude-opus-9-1"],
            "gemini": ["gemini-9.1-pro"],
            "openai": ["gpt-9.1"],
        }
        self.probed = []
        self.probe_all_kinds = False

    def _fake_run_probes(self, args, accounts, lines, on_progress=None):
        self.probed = []
        results = []
        for account in accounts:
            kinds = (("codex", "claude", "gemini", "openai")
                     if self.probe_all_kinds else account.types)
            for kind in kinds:
                section = core.TYPE_TO_SECTION[kind]
                base_url = core.normalize_base_url(account.raw_base_url, section)
                host = core.host_of(base_url)
                self.probed.append((kind, host))
                models = list(self.probe_models.get(kind, []))
                results.append(probe.ProbeResult(
                    host=host, section=section, attempted=True,
                    http_status=200 if models else 403,
                    models=models, models_source="fixture://models" if models else "",
                    origin=base_url, api_key=account.api_key, reachable=bool(models),
                    probed_at="2026-12-17T00:00:00+08:00"))
        core.PROBE_RESULTS = results
        core.PROBE_REACHABLE_BY_HOST = probe.reachable_by_host(results)
        success = {}
        for result in results:
            kind = core.SECTION_KIND.get(result.section)
            if result.attempted and kind:
                success.setdefault(result.host, {})[kind] = bool(result.models)
        core.PROBE_SUCCESS_BY_HOST = success
        core.PROBE_EMPTY_SECTIONS = set()
        core.PROBE_HINTS_BY_HOST = {}
        core.PROBE_REACTIVATION_SCOPES.clear()
        return None, None

    def _args(self, out=None):
        args = [
            "--target", "official",
            "--config", str(self.config),
            "--accounts", str(self.accounts),
            "--no-contracts", "--no-vendor-sources",
            "--sites", str(self.sites),
            "--add-new-upstreams",
        ]
        if out is not None:
            args.extend(["--out", str(out)])
        return args

    def run_add(self, out=None, *extra):
        args = self._args(out=out)
        args.extend(extra)
        with patch.object(core, "_run_probes", side_effect=self._fake_run_probes), \
                patch.multiple(core, PROBE_RESULTS=[], PROBE_REACHABLE_BY_HOST={},
                               PROBE_SUCCESS_BY_HOST={}, PROBE_EMPTY_SECTIONS=set(),
                               PROBE_HINTS_BY_HOST={}, PROBE_REACTIVATION_SCOPES=set()), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return generate_fixture(core, args)

    def test_only_new_upstream_is_added_and_old_text_is_byte_preserved(self):
        before = self.config.read_bytes()
        out = self.base / "add-only" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        after = self.config.read_bytes()
        self.assertEqual(after, before)
        self.assertTrue(out.exists())
        text = out.read_text(encoding="utf-8")
        # Every non-empty line of the old entry, including comments and the
        # intentionally stale headers/priority, is preserved exactly.
        old_block = SOURCE[SOURCE.index("  # 这条备注属于旧站"):]
        self.assertIn(old_block.rstrip("\n"), text)
        document = yaml.safe_load(text)
        entries = {entry["api-key"]: entry for entry in document[core.SECTION_CODEX]}
        self.assertEqual(set(entries), {"synthetic-old-key", "synthetic-new-key"})
        self.assertEqual(entries["synthetic-old-key"]["priority"], 7)
        self.assertEqual(entries["synthetic-old-key"]["headers"]["user-agent"],
                         "synthetic-stale-client/0.0.1")
        self.assertEqual(entries["synthetic-new-key"]["models"], [{"name": "gpt-9.1", "alias": ""}])
        self.assertTrue(any("只新增" in line for line in self.logged), self.logged[-12:])

    def test_default_output_is_a_separate_file_and_existing_output_is_untouched(self):
        standard = self.base / "out" / "config.official.yaml"
        standard.parent.mkdir(parents=True, exist_ok=True)
        standard.write_text("DO NOT TOUCH\n", encoding="utf-8")
        self.assertEqual(self.run_add(), 0, self.logged[-12:])
        self.assertEqual(standard.read_text(encoding="utf-8"), "DO NOT TOUCH\n")
        out = self.base / "out" / "config.official.add-only.yaml"
        self.assertTrue(out.exists())
        self.assertIn('api-key: "synthetic-new-key"', out.read_text(encoding="utf-8"))

    def test_explicit_standard_output_path_is_refused(self):
        standard = self.base / "out" / "config.official.yaml"
        before = self.config.read_bytes()
        with self.assertRaises(core.InjectorError) as exc:
            self.run_add(standard)
        self.assertIn("常规生成文件", str(exc.exception))
        self.assertFalse(standard.exists())
        self.assertEqual(self.config.read_bytes(), before)

    def test_no_new_upstream_writes_nothing(self):
        self.accounts.write_text(
            f"https://{OLD_HOST},synthetic-old-key,codex\n", encoding="utf-8")
        out = self.base / "add-only" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        self.assertFalse(out.exists())
        self.assertTrue(any("没有发现原配置缺少的上游" in line for line in self.logged), self.logged[-12:])

    def test_probe_flags_are_rejected_without_writing(self):
        out = self.base / "add-only" / "config.yaml"
        with self.assertRaises(core.InjectorError) as exc:
            self.run_add(out, "--refresh-site-inventory")
        self.assertIn("不能与全量检测/更新选项同用", str(exc.exception))
        self.assertFalse(out.exists())
        with self.assertRaises(core.InjectorError) as exc:
            self.run_add(out, "--offline")
        self.assertIn("必须在线检测", str(exc.exception))
        with self.assertRaises(core.InjectorError) as exc:
            self.run_add(out, "--dry-run")
        self.assertIn("必须在线检测", str(exc.exception))

    def test_in_place_and_non_official_target_are_rejected(self):
        for extra in (["--in-place"], ["--target", "native"]):
            with self.subTest(extra=extra):
                args = [x for x in self._args() if x not in extra]
                with self.assertRaises(core.InjectorError):
                    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        generate_fixture(core, args + extra)

    def test_different_openai_directory_preserves_original_group_and_only_adds_three_matrix_families(self):
        base = "https://compat.invalid/v1"
        self.config.write_text(SOURCE + (
            'openai-compatibility:\n'
            '  - name: "existing-compat"\n'
            f'    base-url: "{base}"\n'
            '    api-key-entries:\n'
            '      - api-key: "synthetic-old-openai-key"\n'
            '        weight: 1\n'
            '    models:\n'
            '      - name: "gpt-8.0-omni"\n'
            '        alias: ""\n'
        ), encoding="utf-8")
        self.accounts.write_text(
            f"https://{base.split('//', 1)[1].split('/', 1)[0]},synthetic-new-openai-key,openai\n",
            encoding="utf-8")
        self.probe_models["openai"] = [
            "gpt-9.1", "claude-opus-9-1", "gemini-9.1-pro", "kimi-k3.1-pro",
            "grok-4.1", "deepseek-v4-pro", "mistral-7b",
        ]
        six_models = {
            "claude": ["claude-opus-9-1"],
            "codex": ["gpt-9.1"],
            "gemini": ["gemini-9.1-pro"],
            "kimi": ["kimi-k3.1-pro"],
            "grok": ["grok-4.1"],
            "deepseek": ["deepseek-v4-pro"],
        }
        out = self.base / "add-only" / "config.yaml"
        with patch.object(core, "build_plan_models", return_value=six_models):
            self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        # Do not give a verified new credential the unrelated legacy group's scope.
        text = out.read_text(encoding="utf-8")
        self.assertIn(self.config.read_text(encoding="utf-8").split("openai-compatibility:\n")[1].rstrip(), text)
        sites = yaml.safe_load(text)[core.SECTION_OPENAI]
        self.assertEqual(len(sites), 2)
        self.assertEqual(sites[0]["api-key-entries"], [{"api-key": "synthetic-old-openai-key", "weight": 1}])
        self.assertEqual([m["name"] for m in sites[0]["models"]], ["gpt-8.0-omni"])
        self.assertEqual(sites[1]["api-key-entries"], [{"api-key": "synthetic-new-openai-key", "weight": 1}])
        self.assertEqual({m["name"] for m in sites[1]["models"]}, {"gpt-9.1", "claude-opus-9-1", "gemini-9.1-pro"})

    def test_failed_new_type_is_written_as_disabled_placeholder(self):
        self.probe_models["codex"] = []
        out = self.base / "add-only" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        self.assertTrue(out.exists())
        codex = yaml.safe_load(out.read_text(encoding="utf-8"))[core.SECTION_CODEX]
        entry = next(row for row in codex if row["api-key"] == "synthetic-new-key")
        self.assertEqual(entry["models"], [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(entry["weight"], 0)
        self.assertEqual(entry["excluded-models"], ["*"])
        self.assertTrue(any("cpa-disabled-placeholder" in line for line in self.logged),
                        self.logged[-12:])

    def test_only_new_account_types_are_probed(self):
        self.accounts.write_text(
            f"https://{OLD_HOST},synthetic-old-key,codex\n"
            f"https://{NEW_HOST},synthetic-new-key,codex\n", encoding="utf-8")
        out = self.base / "add-only" / "config.yaml"
        self.assertEqual(self.run_add(out, "--probe-all"), 0, self.logged[-12:])
        self.assertNotIn(("codex", OLD_HOST), self.probed)
        self.assertIn(("codex", NEW_HOST), self.probed)

    def test_declared_type_without_model_is_still_written_and_other_type_is_kept(self):
        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-new-key,codex,claude\n", encoding="utf-8")
        self.probe_models["claude"] = []
        out = self.base / "add-only" / "config.yaml"
        if not hasattr(core, "SECTION_CLAUDE"):
            self.skipTest("no Claude section")
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        doc = yaml.safe_load(out.read_text(encoding="utf-8"))
        self.assertEqual(len(doc.get(core.SECTION_CODEX, [])), 2)
        codex = next(row for row in doc[core.SECTION_CODEX]
                     if row["api-key"] == "synthetic-new-key")
        claude = doc[core.SECTION_CLAUDE]
        self.assertEqual([m["name"] for m in codex["models"]], ["gpt-9.1"])
        self.assertEqual(len(claude), 1)
        self.assertEqual(claude[0]["api-key"], "synthetic-new-key")
        self.assertEqual(claude[0]["models"],
                         [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(claude[0]["weight"], 0)
        self.assertEqual(claude[0]["excluded-models"], ["*"])

    def test_same_host_continuation_stays_adjacent_when_a_brand_new_host_is_added(self):
        self.accounts.write_text(
            f"https://{OLD_HOST},synthetic-old-second-key,codex\n"
            f"https://{NEW_HOST},synthetic-new-key,codex\n", encoding="utf-8")
        out = self.base / "add-only" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        doc = yaml.safe_load(out.read_text(encoding="utf-8"))
        codex = doc[core.SECTION_CODEX]
        self.assertEqual([row["api-key"] for row in codex],
                         ["synthetic-old-key", "synthetic-old-second-key", "synthetic-new-key"])
        self.assertEqual([row["base-url"] for row in codex[:2]],
                         [f"https://{OLD_HOST}/v1", f"https://{OLD_HOST}/v1"])
        self.assertIn("  # 这条备注属于旧站", out.read_text(encoding="utf-8"))

    def test_gui_add_only_argv_omits_normal_probe_and_update_switches(self):
        var = lambda value: SimpleNamespace(get=lambda: value)
        tab = gui.GenerateTab.__new__(gui.GenerateTab)
        tab.skip_vars = {name: var(name in ("no_contracts", "no_vendor_sources"))
                         for name in ("no_sites", "no_contracts", "no_vendor_sources")}
        for name in ("no_sites", "no_update_existing", "no_regroup"):
            tab.skip_vars[name] = var(False)
        tab.skip_vars["no_contracts"] = var(True)
        tab.skip_vars["no_vendor_sources"] = var(True)
        tab.out_var = var("")
        tab.preview_var = var(False)
        tab.offline_var = var(False)
        tab.v8_export_var = var(True)
        argv = tab._build_add_only_argv("source.yaml", "accounts.txt", "sites.yaml")
        self.assertEqual(argv[:1], ["--add-new-upstreams"])
        self.assertIn("--target", argv)
        self.assertEqual(argv[argv.index("--target") + 1], "official")
        self.assertNotIn("--probe-all", argv)
        self.assertNotIn("--update-all", argv)
        self.assertNotIn("--preserve-unselected", argv)
        self.assertNotIn("--no-update-existing", argv)
        self.assertIn("--no-contracts", argv)
        self.assertIn("--no-vendor-sources", argv)
        self.assertNotIn("--offline", argv)
        self.assertEqual(argv[argv.index("--output-format") + 1], "v8")

    def test_undeclared_types_on_new_key_are_discovered_and_written(self):
        """A new key declared as codex only may also serve claude/gemini/openai."""
        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-new-key,codex\n", encoding="utf-8")
        original = self._fake_run_probes

        def fake(args, accounts, lines, on_progress=None):
            results = []
            self.probed = []
            for account in accounts:
                for kind in ("codex", "claude", "gemini", "openai"):
                    section = core.TYPE_TO_SECTION[kind]
                    base_url = core.normalize_base_url(account.raw_base_url, section)
                    host = core.host_of(base_url)
                    self.probed.append((kind, host))
                    models = list(self.probe_models.get(kind, []))
                    results.append(probe.ProbeResult(
                        host=host, section=section, attempted=True,
                        http_status=200 if models else 403,
                        models=models, models_source="fixture://models" if models else "",
                        origin=base_url, api_key=account.api_key, reachable=bool(models),
                        probed_at="2026-12-17T00:00:00+08:00"))
            core.PROBE_RESULTS = results
            core.PROBE_REACHABLE_BY_HOST = probe.reachable_by_host(results)
            core.PROBE_SUCCESS_BY_HOST = {
                r.host: {core.SECTION_KIND[r.section]: True}
                for r in results if r.attempted and core.SECTION_KIND.get(r.section)}
            core.PROBE_EMPTY_SECTIONS = set()
            core.PROBE_HINTS_BY_HOST = {}
            core.PROBE_REACTIVATION_SCOPES.clear()
            return None, None

        out = self.base / "add-only-undeclared" / "config.yaml"
        with patch.object(core, "_run_probes", side_effect=fake), \
                patch.multiple(core, PROBE_RESULTS=[], PROBE_REACHABLE_BY_HOST={},
                               PROBE_SUCCESS_BY_HOST={}, PROBE_EMPTY_SECTIONS=set(),
                               PROBE_HINTS_BY_HOST={}, PROBE_REACTIVATION_SCOPES=set()), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = generate_fixture(core, self._args(out=out))
        self.assertEqual(rc, 0, self.logged[-12:])
        self.assertTrue(out.exists())
        doc = yaml.safe_load(out.read_text(encoding="utf-8"))
        self.assertEqual(len(doc.get(core.SECTION_CODEX, [])), 2)
        self.assertEqual(len(doc.get(core.SECTION_CLAUDE, [])), 1)
        self.assertEqual(len(doc.get(core.SECTION_GEMINI, [])), 1)
        self.assertEqual(len(doc.get(core.SECTION_OPENAI, [])), 1)
        self.assertTrue(any("未声明类型自动发现并写入" in line for line in self.logged), self.logged[-12:])

    def test_one_successful_key_does_not_admit_an_unverified_key(self):
        """Per-credential gating: a successful directory for key A must not admit key B."""
        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-good-key,codex\n"
            f"https://{NEW_HOST},synthetic-bad-key,codex\n", encoding="utf-8")

        def fake(args, accounts, lines, on_progress=None):
            results = []
            for account in accounts:
                ok = account.api_key == "synthetic-good-key"
                section = core.TYPE_TO_SECTION["codex"]
                base_url = core.normalize_base_url(account.raw_base_url, section)
                host = core.host_of(base_url)
                results.append(probe.ProbeResult(
                    host=host, section=section, attempted=True,
                    http_status=200 if ok else 403,
                    models=["gpt-9.1"] if ok else [],
                    models_source="fixture://models" if ok else "",
                    origin=base_url, api_key=account.api_key, reachable=ok,
                    probed_at="2026-12-17T00:00:00+08:00"))
            core.PROBE_RESULTS = results
            core.PROBE_REACHABLE_BY_HOST = probe.reachable_by_host(results)
            core.PROBE_SUCCESS_BY_HOST = {r.host: {"codex": True} for r in results if r.attempted}
            core.PROBE_EMPTY_SECTIONS = set()
            core.PROBE_HINTS_BY_HOST = {}
            core.PROBE_REACTIVATION_SCOPES.clear()
            return None, None

        out = self.base / "add-only-perkey" / "config.yaml"
        with patch.object(core, "_run_probes", side_effect=fake), \
                patch.multiple(core, PROBE_RESULTS=[], PROBE_REACHABLE_BY_HOST={},
                               PROBE_SUCCESS_BY_HOST={}, PROBE_EMPTY_SECTIONS=set(),
                               PROBE_HINTS_BY_HOST={}, PROBE_REACTIVATION_SCOPES=set()), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = generate_fixture(core, self._args(out=out))
        self.assertEqual(rc, 0, self.logged[-12:])
        self.assertTrue(out.exists())
        codex = {row["api-key"]: row for row in
                 yaml.safe_load(out.read_text(encoding="utf-8"))[core.SECTION_CODEX]}
        self.assertEqual(set(codex), {"synthetic-old-key", "synthetic-good-key",
                                     "synthetic-bad-key"})
        self.assertEqual([m["name"] for m in codex["synthetic-good-key"]["models"]],
                         ["gpt-9.1"])
        self.assertEqual(codex["synthetic-good-key"]["weight"], 1)
        self.assertNotIn("excluded-models", codex["synthetic-good-key"])
        self.assertEqual(codex["synthetic-bad-key"]["models"],
                         [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(codex["synthetic-bad-key"]["weight"], 0)
        self.assertEqual(codex["synthetic-bad-key"]["excluded-models"], ["*"])

    def test_failed_declared_type_still_allows_verified_cross_type_configs(self):
        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-cross-key,codex\n", encoding="utf-8")
        self.probe_all_kinds = True
        self.probe_models["codex"] = []
        out = self.base / "add-only-cross-type" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        doc = yaml.safe_load(out.read_text(encoding="utf-8"))
        codex = next(row for row in doc[core.SECTION_CODEX]
                     if row["api-key"] == "synthetic-cross-key")
        self.assertEqual(codex["models"],
                         [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(codex["weight"], 0)
        self.assertEqual(codex["excluded-models"], ["*"])
        for section, model_name in (
                (core.SECTION_CLAUDE, "claude-opus-9-1"),
                (core.SECTION_GEMINI, "gemini-9.1-pro")):
            row = next(entry for entry in doc[section]
                       if entry["api-key"] == "synthetic-cross-key")
            self.assertEqual([model["name"] for model in row["models"]], [model_name])
            self.assertNotIn("excluded-models", row)
            self.assertEqual(row["weight"], 1)
        site = next(entry for entry in doc[core.SECTION_OPENAI]
                    if any(key["api-key"] == "synthetic-cross-key"
                           for key in entry["api-key-entries"]))
        self.assertEqual([model["name"] for model in site["models"]], ["gpt-9.1"])
        self.assertFalse(site.get("disabled", False))
        self.assertEqual(site["api-key-entries"],
                         [{"api-key": "synthetic-cross-key", "weight": 1}])

    def test_declared_empty_section_still_gets_a_disabled_add_only_placeholder(self):
        self.sites.write_text(yaml.safe_dump({
            "version": 1,
            "global": {"probe-deny": []},
            "sites": [{"host": NEW_HOST, "sections": {
                core.SECTION_CODEX: {"mode": "replace", "models": []}}}],
        }), encoding="utf-8")
        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-empty-decl-key,codex\n", encoding="utf-8")
        self.probe_models["codex"] = []
        out = self.base / "add-only-empty-declaration" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        codex = next(row for row in
                     yaml.safe_load(out.read_text(encoding="utf-8"))[core.SECTION_CODEX]
                     if row["api-key"] == "synthetic-empty-decl-key")
        self.assertEqual(codex["models"],
                         [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertEqual(codex["weight"], 0)
        self.assertEqual(codex["excluded-models"], ["*"])

    def test_low_tier_only_undeclared_types_are_not_auto_discovered(self):
        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-low-tier-key,codex\n", encoding="utf-8")
        self.probe_all_kinds = True
        self.probe_models.update({
            "codex": [],
            "claude": ["claude-opus-9-1-mini"],
            "gemini": ["gemini-9.1-flash-lite"],
            "openai": ["gpt-9.1-mini"],
        })
        out = self.base / "add-only-low-tier-discovery" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        doc = yaml.safe_load(out.read_text(encoding="utf-8"))
        self.assertEqual(doc.get(core.SECTION_CLAUDE, []), [])
        self.assertEqual(doc.get(core.SECTION_GEMINI, []), [])
        self.assertEqual(doc.get(core.SECTION_OPENAI, []), [])
        self.assertFalse(any("未声明类型自动发现并写入" in line for line in self.logged),
                         self.logged[-12:])

    def test_failed_openai_type_writes_a_disabled_group(self):
        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-openai-failed-key,openai\n", encoding="utf-8")
        self.probe_models["openai"] = []
        out = self.base / "add-only-openai-failed" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        sites = yaml.safe_load(out.read_text(encoding="utf-8"))[core.SECTION_OPENAI]
        site = next(entry for entry in sites
                    if any(key["api-key"] == "synthetic-openai-failed-key"
                           for key in entry["api-key-entries"]))
        self.assertEqual(site["models"],
                         [{"name": core.DISABLED_MODEL_NAME, "alias": ""}])
        self.assertTrue(site["disabled"])
        self.assertEqual(site["api-key-entries"],
                         [{"api-key": "synthetic-openai-failed-key", "weight": 0}])

    def test_add_only_new_credentials_bypass_the_routine_day_cooldown(self):
        """New credentials are not blocked by the routine per-host day cooldown."""
        calls = []

        def fake_probe_many(targets, log=None, progress=None, concurrency=4):
            calls.append([(t.get("host"), t.get("section"), t.get("api_key"), t.get("skip_interval")) for t in targets])
            return []

        self.accounts.write_text(
            f"https://{NEW_HOST},key-one,codex\nhttps://{NEW_HOST},key-two,codex\n", encoding="utf-8")
        out = self.base / "add-only-cooldown" / "config.yaml"
        with patch.object(core._load_probe_module(), "probe_many", side_effect=fake_probe_many), \
                patch.multiple(core, PROBE_RESULTS=[], PROBE_REACHABLE_BY_HOST={},
                               PROBE_SUCCESS_BY_HOST={}, PROBE_EMPTY_SECTIONS=set(),
                               PROBE_HINTS_BY_HOST={}, PROBE_REACTIVATION_SCOPES=set()), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            generate_fixture(core, self._args(out=out))
        self.assertTrue(calls, "probe_many must be called")
        rows = calls[0]
        by_scope = {}
        for row in rows:
            by_scope.setdefault((row[0], row[1]), []).append(row)
        codex_rows = by_scope[(NEW_HOST, core.TYPE_TO_SECTION["codex"])]
        self.assertGreaterEqual(len(codex_rows), 2)
        self.assertTrue(all(r[3] for r in codex_rows),
                        "new add-only credentials must not be blocked by routine day cooldown")

    def test_transient_503_on_new_credential_is_retried_in_same_run(self):
        """A one-off 503 must not throw away a new credential; retry once in the same batch."""
        state = {"n": 0}

        def fake_probe_many(targets, log=None, progress=None, concurrency=4):
            state["n"] += 1
            out = []
            for t in targets:
                if state["n"] == 1:
                    out.append(probe.ProbeResult(host=t["host"], section=t["section"],
                                                 attempted=True, http_status=503,
                                                 models=[], models_source="",
                                                 origin=t["origin"], api_key=t["api_key"],
                                                 reachable=False, probed_at="2026-12-17T00:00:00+08:00"))
                else:
                    out.append(probe.ProbeResult(host=t["host"], section=t["section"],
                                                 attempted=True, http_status=200,
                                                 models=["gpt-9.1"], models_source="fixture://models",
                                                 origin=t["origin"], api_key=t["api_key"],
                                                 reachable=True, probed_at="2026-12-17T00:00:00+08:00"))
            return out

        self.accounts.write_text(f"https://{NEW_HOST},synthetic-retry-key,codex\n", encoding="utf-8")
        out = self.base / "add-only-retry" / "config.yaml"
        with patch.object(core._load_probe_module(), "probe_many", side_effect=fake_probe_many), \
                patch.multiple(core, PROBE_RESULTS=[], PROBE_REACHABLE_BY_HOST={},
                               PROBE_SUCCESS_BY_HOST={}, PROBE_EMPTY_SECTIONS=set(),
                               PROBE_HINTS_BY_HOST={}, PROBE_REACTIVATION_SCOPES=set()), \
                patch("time.sleep", return_value=None), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = generate_fixture(core, self._args(out=out))
        self.assertEqual(rc, 0, self.logged[-12:])
        self.assertGreaterEqual(state["n"], 2, "a transient 503 must be retried")
        self.assertTrue(out.exists())
        self.assertIn("synthetic-retry-key", out.read_text(encoding="utf-8"))

    def test_probe_usable_scopes_keeps_the_config_port_alias(self):
        result = probe.ProbeResult(
            host="example.test", section=core.SECTION_CODEX, attempted=True,
            http_status=200, models=["gpt-9.1"], models_source="fixture://models",
            origin="https://example.test:8443/v1", api_key="synthetic-key")
        scopes = core._probe_usable_scopes([result])
        self.assertIn((core.SECTION_CODEX, "example.test:8443"), scopes)
        self.assertIn((core.SECTION_CODEX, "example.test"), scopes)

    def test_probe_usable_scopes_requires_complete_final_usable_models(self):
        bad_status = probe.ProbeResult(
            host="example.test", section=core.SECTION_CODEX, attempted=True,
            http_status=403, models=["gpt-9.1"], models_source="fixture://models",
            origin="https://example.test/v1", api_key="synthetic-key")
        self.assertEqual(core._probe_usable_scopes([bad_status]), set())
        with patch.object(core, "ACTIVE_CATALOG", {"codex-pro": [
                {"id": "gpt-6.2-sol"}, {"id": "gpt-6.1-sol"}, {"id": "gpt-6.0-sol"}]}):
            below_floor = probe.ProbeResult(
                host="example.test", section=core.SECTION_CODEX, attempted=True,
                http_status=200, models=["gpt-5.6-sol"],
                models_source="fixture://models",
                origin="https://example.test/v1", api_key="synthetic-key")
            self.assertEqual(core._probe_usable_scopes([below_floor]), set())

    def test_prefixed_gemini_resource_names_are_admitted_in_add_only(self):
        """Native /v1beta/models returns models/<id>; add-only must accept it."""
        self.assertEqual(core.model_family("models/gemini-4-neon-high"), "gemini")
        self.assertEqual(probe.classify_model("models/gemini-4-neon-high"), "gemini")
        result = probe.ProbeResult(
            host=NEW_HOST, section=core.SECTION_GEMINI, attempted=True,
            http_status=200, models=["models/gemini-9.1-pro"],
            models_source="https://new.invalid/v1beta/models",
            origin=f"https://{NEW_HOST}", api_key="synthetic-gemini-key",
            reachable=True, probed_at="2026-12-31T00:00:00+08:00")
        usable = core._probe_usable_credentials([result])
        self.assertIn((core.SECTION_GEMINI, f"https://{NEW_HOST}", "synthetic-gemini-key"), usable)

        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-gemini-key,gemini\n", encoding="utf-8")
        self.probe_models["gemini"] = ["models/gemini-9.1-pro"]
        out = self.base / "add-only-gemini-prefix" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        self.assertTrue(out.exists())
        doc = yaml.safe_load(out.read_text(encoding="utf-8"))
        gemini = doc[core.SECTION_GEMINI]
        self.assertEqual(len(gemini), 1)
        self.assertEqual(gemini[0]["base-url"], f"https://{NEW_HOST}")
        self.assertEqual([m["name"] for m in gemini[0]["models"]], ["gemini-9.1-pro"])

    def test_same_section_same_key_on_another_host_is_skipped_by_default(self):
        """A moved host must be cleaned explicitly; add-only must not append it."""
        self.accounts.write_text(
            f"https://{NEW_HOST},synthetic-old-key,codex\n", encoding="utf-8")
        out = self.base / "add-only-conflict" / "config.yaml"
        self.assertEqual(self.run_add(out), 0, self.logged[-12:])
        self.assertFalse(out.exists(), "default must not create a duplicate credential")
        self.assertTrue(any("同段同 Key 已存在" in line for line in self.logged), self.logged[-12:])

        allowed = self.base / "add-only-conflict-allowed" / "config.yaml"
        self.assertEqual(
            self.run_add(allowed, "--allow-same-key-multi-host"), 0, self.logged[-12:])
        self.assertTrue(allowed.exists())
        doc = yaml.safe_load(allowed.read_text(encoding="utf-8"))
        codex = doc[core.SECTION_CODEX]
        self.assertEqual(len(codex), 2)
        self.assertEqual({row["base-url"] for row in codex},
                         {f"https://{OLD_HOST}/v1", f"https://{NEW_HOST}/v1"})
        self.assertEqual({row["api-key"] for row in codex}, {"synthetic-old-key"})

    def test_legacy_input_add_only_can_emit_v8_without_overwriting_standard_v8_output(self):
        standard = self.base / "out" / "config.official.v8.yaml"
        standard.parent.mkdir(parents=True, exist_ok=True)
        standard.write_text("DO NOT TOUCH V8\n", encoding="utf-8")
        before = self.config.read_bytes()
        with patch.object(cli_proxy_v8, "fetch_latest_v8_source",
                          return_value=("v8.1.11", V8_SOURCE)):
            self.assertEqual(self.run_add(None, "--output-format", "v8"), 0, self.logged[-12:])
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(standard.read_text(encoding="utf-8"), "DO NOT TOUCH V8\n")
        out = self.base / "out" / "config.official.add-only.v8.yaml"
        self.assertTrue(out.exists())
        doc = yaml.safe_load(out.read_text(encoding="utf-8"))
        self.assertEqual(doc["config-version"], 8)
        self.assertIn("synthetic-new-key", out.read_text(encoding="utf-8"))

    def test_v8_input_add_only_auto_preserves_v8_and_writes_new_key(self):
        source_with_prefix = SOURCE.replace(
            "    priority: 7 # 手工定的档位\n",
            '    prefix: "team-a"\n    priority: 7 # 手工定的档位\n')
        self.assertIn('prefix: "team-a"', source_with_prefix)
        v8_text = cli_proxy_v8.convert_legacy_yaml(
            source_with_prefix, source_tag="v8.1.11", config_v8_source=V8_SOURCE)
        self.config.write_text(v8_text, encoding="utf-8")
        before = self.config.read_bytes()
        with patch.object(cli_proxy_v8, "fetch_latest_v8_source",
                          return_value=("v8.1.11", V8_SOURCE)):
            self.assertEqual(self.run_add(), 0, self.logged[-12:])
        self.assertEqual(self.config.read_bytes(), before)
        out = self.base / "out" / "config.official.add-only.v8.yaml"
        self.assertTrue(out.exists())
        text = out.read_text(encoding="utf-8")
        self.assertEqual(yaml.safe_load(text)["config-version"], 8)
        self.assertIn("synthetic-new-key", text)
        legacy = cli_proxy_v8.convert_v8_to_legacy(
            text, source_tag="v8.1.11", config_v8_source=V8_SOURCE)
        old = next(row for row in yaml.safe_load(legacy)["codex-api-key"]
                   if row["api-key"] == "synthetic-old-key")
        self.assertEqual(old.get("prefix"), "team-a")


if __name__ == "__main__":
    unittest.main()
