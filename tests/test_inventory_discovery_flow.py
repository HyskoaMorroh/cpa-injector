import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import browser_inventory
import cpa_account_injector as core
import site_inventory as policy
from tests import test_sub2api_detection as fixture


class InventoryFlow(unittest.TestCase):
    def setUp(self):
        server = fixture.PublicDetectionTests()
        server.setUp()
        self.addCleanup(server.doCleanups)
        self.server = server
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        env = patch.dict(os.environ, {"LOCALAPPDATA": temp.name})
        env.start()
        self.addCleanup(env.stop)
        self.host = policy.normalize_host(server.origin)
        self.sites = self.folder / "sites.json"
        self.sites.write_text("{}", encoding="utf8")
        self.output = self.folder / "models.json"
        self.args = SimpleNamespace(browser_inventory=True, browser_sites=str(self.sites),
                                    site_inventory=str(self.output), browser_site=[self.host])

    def test_generation_discovers_config_endpoint_and_ignores_stale_web_models(self):
        lines = ["codex-api-key:", "  - api-key: test", "    base-url: " + self.server.origin + "/v1"]
        origins = core._configured_inventory_origins([], lines)
        self.assertEqual(origins, {self.host: {self.server.origin}})
        token = policy._run_origins.set(origins)
        self.addCleanup(policy._run_origins.reset, token)
        with patch.object(browser_inventory, "collect_logged_in_site", side_effect=AssertionError):
            core._refresh_browser_inventory(self.args, origins)
            data = {self.host: {"site": {"public_listing": {"models": ["gpt-98-sol"]}}}}
            with patch.object(core, "SITE_MODEL_INVENTORY", data):
                self.assertIsNone(core._inventory_models(self.host, core.SECTION_CODEX))
            self.assertFalse(self.output.exists())
            self.assertEqual(len(self.server.requests), 1)

    def test_single_cli_first_contact_rejects_offline_with_web_read(self):
        cmd = ["--read-site-models", self.server.origin, "--browser-sites", str(self.sites)]
        with patch.object(browser_inventory, "collect_logged_in_site", side_effect=AssertionError):
            self.assertEqual(core.main(cmd), 0)
            with self.assertRaisesRegex(core.InjectorError, "不能与离线"):
                core.main(cmd + ["--offline"])
            self.assertEqual(len(self.server.requests), 1)

    def test_no_network_when_preview_offline_or_denied(self):
        with patch.object(browser_inventory, "collect_logged_in_site", side_effect=AssertionError):
            for flag in ("dry_run", "offline"):
                with patch.object(self.args, flag, True, create=True):
                    core._refresh_browser_inventory(self.args, {self.host: {self.server.origin}})
            with patch.object(core, "PROBE_DENY_EXTRA", {"127.0.0.1"}):
                core._refresh_browser_inventory(self.args, {self.host: {self.server.origin}})
            self.assertFalse(self.server.requests)

    def test_failed_login_keeps_historical_inventory_without_blocking_other_sites(self):
        other_host = "other.invalid"
        data = {
            self.host: {
                "site": {"authenticated_listing": {
                    "complete": True,
                    "models": ["gpt-stale-web"],
                    "source": self.server.origin + "/pricing",
                    "source_kind": "website_session",
                    "fetched_at": "2026-12-15T10:00:00Z",
                    "login_verified": True,
                    "account_fingerprint": "a" * 12,
                    "site_user_fingerprint": "b" * 12,
                    "page_count": 1,
                }},
                core.SECTION_CODEX: {"complete": True, "models": ["gpt-stale-section"],
                                     "fetched_at": "2026-12-15"},
            },
            other_host: {core.SECTION_CODEX: {"complete": True, "models": ["gpt-current-other"],
                                               "fetched_at": "2026-12-15"}},
        }
        self.output.write_text(json.dumps(data), encoding="utf8")
        previous = core.BROWSER_INVENTORY_FAILURES.copy()
        self.addCleanup(lambda: (core.BROWSER_INVENTORY_FAILURES.clear(),
                                 core.BROWSER_INVENTORY_FAILURES.update(previous)))
        core.BROWSER_INVENTORY_FAILURES.clear()
        core.BROWSER_INVENTORY_FAILURES[self.host] = "fixture login failure"

        core._load_site_inventory(self.args)

        self.assertIn(self.host, core.SITE_MODEL_INVENTORY)
        self.assertIn(other_host, core.SITE_MODEL_INVENTORY)
        self.assertEqual(core._inventory_models(self.host, core.SECTION_CODEX), ["gpt-stale-section"])
        self.assertEqual(core._inventory_models(other_host, core.SECTION_CODEX), ["gpt-current-other"])

    def test_failed_login_does_not_discover_new_sections_from_history(self):
        lines = [
            "codex-api-key:",
            "  - api-key: synthetic-key",
            f"    base-url: {self.server.origin}/v1",
        ]
        previous_inventory = core.SITE_MODEL_INVENTORY
        previous_failures = core.BROWSER_INVENTORY_FAILURES.copy()
        self.addCleanup(lambda: setattr(core, "SITE_MODEL_INVENTORY", previous_inventory))
        self.addCleanup(lambda: (core.BROWSER_INVENTORY_FAILURES.clear(),
                                 core.BROWSER_INVENTORY_FAILURES.update(previous_failures)))
        core.SITE_MODEL_INVENTORY = {self.host: {core.SECTION_CODEX: {
            "complete": True, "models": ["gemini-4-argon"], "fetched_at": "2026-12-15",
        }}}
        core.BROWSER_INVENTORY_FAILURES.clear()
        core.BROWSER_INVENTORY_FAILURES[self.host] = "fixture login failure"

        with patch.object(core, "_website_models_for_new_type", return_value=["gemini-4-argon"]) as listing:
            discovered = core.discover_accounts_from_web_inventory([], lines)

        self.assertEqual(discovered, [])
        listing.assert_not_called()

    def test_linuxdo_sites_try_the_configured_web_catalogue_before_screenshot_fallback(self):
        path = Path(browser_inventory.__file__).with_name("browser_sites.json")
        sites = browser_inventory._load_sites(path)
        for host in ("ai.venlacy.com", "windhub.cc"):
            with self.subTest(host=host):
                self.assertEqual(sites[host]["platform_type"], "linuxdo")
                self.assertEqual(sites[host]["login_method"], "linuxdo")
                self.assertTrue(sites[host]["linuxdo_screenshot_only"])
                self.assertTrue(policy.probe_only(host, path, for_website_login=True, allow_network=False))
                self.assertTrue(policy.probe_only("api666.zzzcoding.org", path,
                                                  for_website_login=True, allow_network=False))
                args = SimpleNamespace(browser_inventory=True, browser_sites=str(path), browser_login=True,
                                       browser_headful=True, refresh_site_inventory=True,
                                       site_inventory=str(self.output), browser_site=[host], probe_all=True)
                def capture(*_args, evidence=None, **kwargs):
                    evidence.update(complete=True, login_verified=True, source_kind="website_session")
                    return ["gpt-linuxdo-fixture"]
                with patch.object(core, "_classify_site_platforms"), \
                     patch.object(core, "_browser_network_allowed", return_value=True), \
                     patch.object(policy, "probe_only", return_value=False), \
                     patch.object(browser_inventory, "collect_logged_in_site", side_effect=capture) as collect:
                    core._refresh_browser_inventory(args, {host: {"https://" + host}})
                collect.assert_not_called()
                self.assertNotIn(host, core.BROWSER_INVENTORY_REQUIRED_HOSTS)
                self.assertEqual(core.BROWSER_INVENTORY_STATUS[host]["reason"], "linuxdo_screenshot_missing")
        self.assertEqual(sites["runanytime.hxi.me"]["model_source"], "operator_listing")

    def test_failed_component_status_is_scoped_to_one_site_and_safe(self):
        hosts = ['anyrouter.top', 'ccll.xyz', 'ultrarouter.org']
        path = Path(browser_inventory.__file__).with_name('browser_sites.json')
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(path), browser_login=True,
                               browser_headful=True, refresh_site_inventory=True,
                               site_inventory=str(self.output), browser_site=hosts, probe_all=True)
        def fail(host, *args, evidence=None, **kwargs):
            if host == hosts[0]:
                evidence.update(stage='window_component_error', component_line=91, component_exit_code=13,
                                error_type='RuntimeException', account_fingerprint='private-fingerprint',
                                detail='private-detail', catalog_url='https://example.invalid/hidden')
            elif host == hosts[1]:
                evidence.update(stage='private_stage', error_type='PrivateException', component_line=False,
                                component_exit_code=2**48, line='hidden')
            raise browser_inventory.InventoryError('fixture')
        with patch.object(core, '_classify_site_platforms'), patch.object(core, '_browser_network_allowed', return_value=True), \
             patch.object(policy, 'probe_only', return_value=False), \
             patch.object(browser_inventory, 'collect_saved_password_site', side_effect=fail) as first, \
             patch.object(browser_inventory, 'collect_logged_in_site', side_effect=fail) as rest:
            core._refresh_browser_inventory(args, {host: {'https://' + host} for host in hosts})
        first.assert_called_once()
        self.assertEqual(rest.call_count, 2)
        result = core.BROWSER_INVENTORY_STATUS
        self.assertEqual(result[hosts[0]].get('component_diagnostics'), dict(stage='window_component_error',
                         component_line=91, component_exit_code=13, error_type='RuntimeException'))
        self.assertNotIn('component_diagnostics', result[hosts[2]])
        self.assertNotRegex(json.dumps(result), r'private|hidden|PrivateException|281474976710656')
        self.assertEqual(set(core.BROWSER_INVENTORY_FAILURES), set(hosts))

    def test_batch_and_standalone_show_auth_timeout_detail_without_raw_error(self):
        host = 'ultrarouter.org'
        path = Path(browser_inventory.__file__).with_name('browser_sites.json')
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(path), browser_login=True,
                               browser_headful=True, refresh_site_inventory=True,
                               site_inventory=str(self.output), browser_site=[host], probe_all=True)
        def fail(*_args, evidence, **kwargs):
            evidence.update(stage='auth_timeout', auth_timeout_reason='picker_no_match', component_exit_code=17,
                            detail='private-detail')
            raise browser_inventory.InventoryError('https://example.invalid/hidden')
        with patch.object(core, '_classify_site_platforms'), \
             patch.object(core, '_browser_network_allowed', return_value=True), \
             patch.object(policy, 'probe_only', return_value=False), \
             patch.object(browser_inventory, 'collect_logged_in_site', side_effect=fail):
            core._refresh_browser_inventory(args, {host: {'https://' + host}})
        status = core.BROWSER_INVENTORY_STATUS[host]
        self.assertEqual(status['status'], 'failed')
        self.assertRegex(status['reason'], '匹配行.*component_exit_code=17')
        self.assertNotRegex(status['reason'], 'hidden|private|example')
        stderr = io.StringIO()
        with patch.object(core, 'read_probe_deny', return_value=(set(), '')), \
             patch.object(policy, 'probe_only', return_value=False), \
             patch('probe.probe_allowed', return_value=(True, '')), \
             patch.object(browser_inventory, 'collect_logged_in_site', side_effect=fail), \
             redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            self.assertEqual(browser_inventory.main(['--site', host, '--login', '--sites', str(path),
                                                     '--inventory', str(self.output)]), 1)
        self.assertRegex(stderr.getvalue(), '匹配行.*component_exit_code=17')
        self.assertNotRegex(stderr.getvalue(), 'hidden|private|example')
        self.assertFalse(self.output.exists())

    def test_standalone_emits_only_validated_component_details(self):
        host = 'ultrarouter.org'
        path = Path(browser_inventory.__file__).with_name('browser_sites.json')
        def fail(*args, evidence, **kwargs):
            evidence.update(stage='catalog_read', component_line=144, component_exit_code=7,
                            error_type='InvalidOperationException', detail='private-detail')
            raise RuntimeError('https://example.invalid/hidden')
        stderr = io.StringIO()
        with patch.object(core, 'read_probe_deny', return_value=(set(), '')), \
             patch.object(policy, 'probe_only', return_value=False), \
             patch('probe.probe_allowed', return_value=(True, '')), \
             patch.object(browser_inventory, 'collect_logged_in_site', side_effect=fail) as collect, \
             redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            self.assertEqual(browser_inventory.main(['--site', host, '--login', '--sites', str(path),
                                                     '--inventory', str(self.output)]), 1)
        collect.assert_called_once()
        for value in ('catalog_read', 'component_line=144', 'component_exit_code=7', 'InvalidOperationException'):
            self.assertIn(value, stderr.getvalue())
        self.assertNotRegex(stderr.getvalue(), 'hidden|private-detail|example.invalid')
        self.assertFalse(self.output.exists())

    def test_linuxdo_human_verification_pauses_without_screenshot_fallback(self):
        host = "runanytime.hxi.me"
        path = Path(browser_inventory.__file__).with_name("browser_sites.json")
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(path), browser_login=True,
                               browser_headful=True, refresh_site_inventory=True,
                               site_inventory=str(self.output), browser_site=[host], probe_all=True)
        origins = {host: {"https://" + host}}
        with patch.object(core, "_classify_site_platforms"), \
             patch.object(core, "_browser_network_allowed", return_value=True), \
             patch.object(policy, "probe_only", return_value=False), \
             patch.object(browser_inventory, "collect_logged_in_site",
                          side_effect=browser_inventory.InventoryHumanVerification(
                              "本站要求人机验证，本次采集已暂停（human_verification_required）")):
            core._refresh_browser_inventory(args, origins)
        self.assertNotIn(host, core.BROWSER_INVENTORY_REQUIRED_HOSTS)
        self.assertEqual(core.BROWSER_INVENTORY_STATUS[host]["reason"], "linuxdo_screenshot_missing")
        self.assertTrue(core._website_collection_acceptance(args, [])['complete'])

    def test_linuxdo_login_failure_uses_available_a_prime_and_allows_generation(self):
        host = "runanytime.hxi.me"
        path = Path(browser_inventory.__file__).with_name("browser_sites.json")
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(path), browser_login=True,
                               browser_headful=True, refresh_site_inventory=True,
                               site_inventory=str(self.output), browser_site=[host], probe_all=True)
        origins = {host: {"https://" + host}}
        fallback = lambda fallback_host, section: ["gpt-5.6-sol"] if section == core.SECTION_CODEX else []
        with patch.object(core, "_classify_site_platforms"), \
             patch.object(core, "_browser_network_allowed", return_value=True), \
             patch.object(policy, "probe_only", return_value=False), \
             patch.object(core, "_operator_fallback_models_for_section", side_effect=fallback), \
             patch.object(browser_inventory, "collect_logged_in_site",
                          side_effect=browser_inventory.InventoryError("login_component_start_failed")):
            core._refresh_browser_inventory(args, origins)
        status = core.BROWSER_INVENTORY_STATUS[host]
        self.assertEqual(status["reason"], "linuxdo_screenshot_missing")
        self.assertEqual(status["operator_fallback_sections"], [])
        acceptance = core._website_collection_acceptance(args, [])
        self.assertTrue(acceptance["complete"])
        self.assertEqual(acceptance["status"], "passed")
        self.assertEqual(acceptance["operator_fallback_hosts"], [])
        core._enforce_website_collection_acceptance(acceptance)

    def test_linuxdo_login_failure_without_a_prime_still_blocks_generation(self):
        host = "runanytime.hxi.me"
        path = Path(browser_inventory.__file__).with_name("browser_sites.json")
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(path), browser_login=True,
                               browser_headful=True, refresh_site_inventory=True,
                               site_inventory=str(self.output), browser_site=[host], probe_all=True)
        origins = {host: {"https://" + host}}
        with patch.object(core, "_classify_site_platforms"), \
             patch.object(core, "_browser_network_allowed", return_value=True), \
             patch.object(policy, "probe_only", return_value=False), \
             patch.object(core, "_operator_fallback_models_for_section", return_value=[]), \
             patch.object(browser_inventory, "collect_logged_in_site",
                          side_effect=browser_inventory.InventoryError("login_component_start_failed")):
            core._refresh_browser_inventory(args, origins)
        acceptance = core._website_collection_acceptance(args, [])
        self.assertTrue(acceptance["complete"])
        self.assertNotIn(host, acceptance["failed_hosts"])

    def _run_standalone_linuxdo_login(self, collector, *, include_login=True, operator_reader=None, write=False):
        host = "runanytime.hxi.test"
        origin = "https://" + host
        recipe = {"platform_type": "linuxdo", "login_method": "linuxdo",
                  "model_source": "operator_listing", "page": origin + "/pricing",
                  "login_url": origin + "/login"}
        original = {host: {"site": {"operator_listing": {
            "complete": True, "fetched_at": "2026-12-08T00:00:00+00:00",
            "models": ["old-screenshot-model"], "source": "operator screenshot"}}}}
        self.output.write_text(json.dumps(original), encoding="utf-8")
        original_bytes = self.output.read_bytes()
        args = ["--site", host]
        if include_login:
            args.append("--login")
        args.extend(["--headful", "--sites", str(self.sites), "--inventory", str(self.output)])
        if write:
            args.append("--write")
        operator_patch = patch.object(browser_inventory, "_read_operator_models",
                                      side_effect=operator_reader or AssertionError("web must run before screenshot"))
        with patch.object(browser_inventory, "_load_sites", return_value={host: recipe}), \
             patch.object(core, "read_probe_deny", return_value=(set(), "")), \
             patch.object(policy, "collection_origin", return_value=origin), \
             patch.object(policy, "site_origin", return_value=origin), \
             patch.object(policy, "probe_only", return_value=False), \
             patch("probe.probe_allowed", return_value=(True, "")), \
             patch.object(browser_inventory, "collect_logged_in_site", side_effect=collector) as collect, \
             operator_patch as read_operator:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                result = browser_inventory._main(args)
        return result, collect, original_bytes, read_operator

    def test_standalone_linuxdo_login_uses_authenticated_web_catalogue_before_screenshot(self):
        def collect(*_args, **kwargs):
            self.assertTrue(kwargs["allow_login"])
            self.assertTrue(kwargs["require_authenticated"])
            self.assertFalse(kwargs["headless"])
            target = Path(_args[2])
            self.assertNotEqual(target, self.output)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")),
                             json.loads(self.output.read_text(encoding="utf-8")))
            return ["gpt-linuxdo-live-fixture"]

        result, call, original, read_operator = self._run_standalone_linuxdo_login(collect)
        self.assertEqual(result, 0)
        call.assert_called_once()
        read_operator.assert_not_called()
        self.assertEqual(self.output.read_bytes(), original)

    def test_standalone_linuxdo_anonymous_reads_only_public_page(self):
        # A missing login switch never authorizes a form submission, or a stale screenshot.
        with patch.object(browser_inventory, "capture_site", return_value=["gpt-public"]) as public:
            result, call, original, read_operator = self._run_standalone_linuxdo_login(
                unittest.mock.Mock(side_effect=AssertionError("unexpected login")), include_login=False)
        self.assertEqual(result, 0)
        public.assert_called_once()
        self.assertFalse(public.call_args.kwargs["login"])
        call.assert_not_called()
        read_operator.assert_not_called()
        self.assertEqual(self.output.read_bytes(), original)

    def test_standalone_linuxdo_challenge_stops_without_screenshot_fallback(self):
        for challenge in (browser_inventory.InventoryHumanVerification("challenge"),
                          browser_inventory.InventoryError("登录未核验（challenge）"),
                          browser_inventory.InventoryError("human_verification_required"),
                          browser_inventory.InventoryError("人机验证")):
            with self.subTest(reason=str(challenge)):
                result, call, original, read_operator = self._run_standalone_linuxdo_login(
                    unittest.mock.Mock(side_effect=challenge))
                self.assertEqual(result, 1)
                call.assert_called_once()
                read_operator.assert_not_called()
                self.assertEqual(self.output.read_bytes(), original)

    def test_standalone_linuxdo_nonchallenge_login_failure_uses_a_prime(self):
        order = []
        def failed(*args, **kwargs):
            order.append("web")
            raise browser_inventory.InventoryError("login_component_start_failed")
        def screenshot(*args, **kwargs):
            order.append("image")
            return ["old-screenshot-model"]
        result, call, original, read_operator = self._run_standalone_linuxdo_login(
            failed, operator_reader=screenshot)
        self.assertEqual(order, ["web", "image"])
        self.assertEqual(result, 0)
        call.assert_called_once()
        read_operator.assert_called_once()
        self.assertEqual(self.output.read_bytes(), original)

    def test_standalone_login_does_not_report_success_without_a_committed_receipt(self):
        for names in ([], ['gpt-fixture']):
            with self.subTest(names=names):
                result, _, original, read_operator = self._run_standalone_linuxdo_login(
                    unittest.mock.Mock(return_value=names), write=True)
                self.assertEqual(result, 1)
                self.assertEqual(self.output.read_bytes(), original)
                read_operator.assert_not_called()

    def test_standalone_login_rejects_a_write_to_an_unrelated_site(self):
        def collect(*args, **kwargs):
            self.output.write_text('{"unrelated.invalid": {}}', encoding='utf-8')
            return ['gpt-fixture']
        result, _, _, read_operator = self._run_standalone_linuxdo_login(collect, write=True)
        self.assertEqual(result, 1)
        read_operator.assert_not_called()

    def test_verified_write_is_scoped_to_the_selected_login_and_credential(self):
        host = "private.invalid"
        receipt = {"login_verified": True, "complete": True, "page_count": 2,
                   "models": ["gpt-selected"], "fetched_at": "2026-12-27T10:00:00Z"}
        expected = {host: {"site": {"browser_model_lists": {"selected": receipt}}}}
        verify = browser_inventory._verified_inventory_write
        self.output.write_text(json.dumps({host: {"site": {"browser_model_lists": {
            "other": receipt}, "authenticated_listing": receipt}}}), encoding="utf-8")
        self.assertFalse(verify(self.output, host, expected, "selected"))
        self.assertFalse(verify(self.output, host, expected))
        stale = dict(receipt, fetched_at="2026-12-26T10:00:00Z")
        self.output.write_text(json.dumps({host: {"site": {"browser_model_lists": {
            "selected": stale}}}}), encoding="utf-8")
        self.assertFalse(verify(self.output, host, expected, "selected"))
        self.output.write_text(json.dumps({**expected, "unrelated.invalid": {}}), encoding="utf-8")
        self.assertTrue(verify(self.output, host, expected, "selected"))
        self.assertFalse(verify(self.output, host, expected, "other"))

    def test_verified_empty_login_receipt_requires_confirmed_complete_pages(self):
        host = "catalogue.invalid"
        complete = {"login_verified": True, "complete": True, "page_count": 1, "models": []}
        for changes in ({}, {"complete": False}, {"login_verified": False}, {"page_count": 0}):
            with self.subTest(changes=changes):
                doc = {host: {"site": {"authenticated_listing": dict(complete, **changes)}}}
                self.output.write_text(json.dumps(doc), encoding="utf-8")
                self.assertEqual(browser_inventory._verified_inventory_write(self.output, host, doc),
                                 not changes)

    def test_standalone_linuxdo_write_only_counts_verified_web_receipt(self):
        def collect(*args, **kwargs):
            self.assertEqual(Path(args[2]), self.output)
            host = args[0]
            expected = {host: {"site": {"authenticated_listing": {
                "login_verified": True, "complete": True, "page_count": 1, "models": ["gpt-verified"]}}}}
            self.output.write_text(json.dumps(expected), encoding="utf-8")
            kwargs["evidence"]["inventory_committed"] = browser_inventory._verified_inventory_write(
                self.output, host, expected)
            return ["gpt-verified"]
        result, call, original, read_operator = self._run_standalone_linuxdo_login(collect, write=True)
        self.assertEqual(result, 0)
        self.assertNotEqual(self.output.read_bytes(), original)
        stored = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(stored["runanytime.hxi.test"]["site"]["authenticated_listing"]["models"], ["gpt-verified"])
        read_operator.assert_not_called()
        result, _, original, read_operator = self._run_standalone_linuxdo_login(
            unittest.mock.Mock(side_effect=browser_inventory.InventoryError("login_component_start_failed")),
            operator_reader=lambda *a, **kw: ["gpt-previous"], write=True)
        self.assertEqual(result, 1)
        read_operator.assert_called_once()
        self.assertEqual(self.output.read_bytes(), original)

    def test_api666_probe_only_skips_login_collection(self):
        host = "api666.zzzcoding.org"
        sites_path = Path(browser_inventory.__file__).with_name("browser_sites.json")
        configured = browser_inventory._load_sites(sites_path)[host]
        self.assertNotIn("availability_status", configured)
        self.assertEqual(configured.get("model_source"), "probe_only")
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(sites_path), browser_login=True,
                               site_inventory=str(self.output), browser_site=[host])
        with patch.object(core, "_browser_network_allowed", return_value=True), \
                patch.object(browser_inventory, "collect_logged_in_site") as collect, \
                patch("sub2api_detection.detect_sub2api") as detect:
            core._refresh_browser_inventory(args)
        collect.assert_not_called()
        self.assertNotIn("https://api666.zzzcoding.org",
                         [call.args[0] for call in detect.call_args_list])

    def test_confirmed_dynamic_sub2api_overrides_other_recipe_for_login_acceptance(self):
        host = self.host
        origin = self.server.origin
        sites = {host: {"platform_type": "other", "model_source": "web",
                        "page": origin + "/pricing", "login_url": origin + "/login",
                        "login_method": "password", "login_required": True}}
        self.sites.write_text(json.dumps(sites), encoding="utf8")
        args = SimpleNamespace(browser_inventory=True, browser_sites=str(self.sites), browser_login=True,
                               browser_headful=True, refresh_site_inventory=True,
                               site_inventory=str(self.output), browser_site=[host], probe_all=True)

        def classify(*_args):
            core.SITE_PLATFORM_CLASSIFICATIONS[host + "|" + origin] = {
                "host": host, "origin": origin, "group": "sub2api", "platform": "sub2api",
                "status": "confirmed", "reason": "public_settings_signature",
            }

        with patch.object(core, "_classify_site_platforms", side_effect=classify):
            with patch.object(core, "_browser_network_allowed", return_value=True):
                with patch.object(browser_inventory, "collect_logged_in_site") as collect:
                    core._refresh_browser_inventory(args, {host: {origin}})

        collect.assert_not_called()
        self.assertNotIn(host, core.BROWSER_INVENTORY_REQUIRED_HOSTS)
        self.assertEqual(core.BROWSER_INVENTORY_STATUS[host]["reason"], "sub2api_api_only")
        self.assertTrue(core._website_collection_acceptance(args)["complete"])

    def test_standalone_write_for_unconfigured_requested_site_fails_without_snapshot(self):
        args = ["--site", self.server.origin, "--sites", str(self.sites), "--inventory", str(self.output), "--write", "--login"]
        with patch.object(policy, "probe_only", return_value=False):
            self.assertEqual(browser_inventory.main(args), 1)
        self.assertFalse(self.output.exists())
        denied = self.folder / "deny.yaml"
        denied.write_text("global:\n  probe-deny: [127.0.0.1]\n", encoding="utf8")
        self.assertEqual(browser_inventory.main(args + ["--site-declarations", str(denied)]), 1)
        self.assertEqual(len(self.server.requests), 0)

    def test_standalone_write_fails_when_attempted_collection_has_no_complete_listing(self):
        host = self.host
        self.sites.write_text(json.dumps({host: {
            "platform_type": "other", "page": self.server.origin + "/pricing",
        }}), encoding="utf8")
        args = ["--site", self.server.origin, "--sites", str(self.sites),
                "--inventory", str(self.output), "--write"]
        with patch.object(policy, "probe_only", return_value=False):
            with patch.object(browser_inventory, "capture_site", return_value=[]) as capture:
                self.assertEqual(browser_inventory.main(args), 1)
        capture.assert_called_once()
        self.assertFalse(self.output.exists())

    def test_private_web_models_only_join_the_selected_credentials_probe(self):
        host, url = "demo.invalid", "https://demo.invalid/v1"
        binding = policy.credential_model_binding(url, "account-a")
        data = {host: {"site": {"browser_model_lists": {binding: {
            "complete": True, "models": ["gpt-8-sol"], "source_kind": "browser_session",
            "fetched_at": "2026-12-02", "source": "https://demo.invalid/models"}}}}}
        self.output.write_text(json.dumps(data), encoding="utf8")
        loaded, warnings = policy.load(str(self.output))
        self.assertFalse(warnings)
        with patch.object(core, "SITE_MODEL_INVENTORY", loaded), patch.object(core, "PROBE_RESULTS", []), \
             patch.object(core, "PROBE_SUCCESS_BY_HOST", {host: {"codex": True}}), \
             patch.object(core, "PROBE_REACHABLE_BY_HOST", {host: {"codex": {"gpt-9-sol"}}}):
            def names(key):
                return set(core.models_for({}, core.SECTION_CODEX, host, source_url=url, source_keys=(key,)))
            self.assertEqual(names("account-a"), {"gpt-8-sol", "gpt-9-sol"})
            self.assertEqual(names("account-b"), {"gpt-9-sol"})


class OperatorListingAliasTests(unittest.TestCase):
    def test_allow_operator_listing_alias_uses_only_configured_linuxdo_screenshots(self):
        host = "operator-alias.invalid"
        recipe = {
            "platform_type": "linuxdo", "login_method": "linuxdo",
            "allow_operator_listing": True, "linuxdo_screenshot_only": True,
        }
        self.assertTrue(policy.linuxdo_screenshot_only(recipe))
        self.assertFalse(policy.linuxdo_screenshot_only({**recipe, "login_method": "password"}))
        status = {host: {"operator_fallback_models": {
            core.SECTION_CODEX: ["gpt-9.1"]}}}
        with patch.multiple(
                core, SITE_MODEL_SOURCE_RECIPES={host: recipe},
                BROWSER_INVENTORY_OPERATOR_FALLBACK_HOSTS={host},
                BROWSER_INVENTORY_STATUS=status):
            self.assertEqual(
                core._operator_fallback_models_for_section(host, core.SECTION_CODEX),
                ["gpt-9.1"])
