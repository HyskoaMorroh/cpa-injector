"""Regression coverage for explicit offline generation and exact release refs."""
import copy
import datetime
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.parse

import yaml
import cli_proxy_v8 as v8
import client_contracts as clients
import contracts
import cpa_account_injector as core
from test_cli_proxy_v8_export import V8_SOURCE
from test_r8_upstream_follow import READABLE, SPECS


class ReleaseRevisionTests(unittest.TestCase):
    def resolve(self, output, tag="v1.2.3"):
        def get(url, _timeout):
            if url.endswith("/releases/latest"):
                return json.dumps({"tag_name": tag}).encode()
            if contracts.CPAMP_REPO in url:
                return None
            return json.dumps({"sha": "d" * 40}).encode()

        def git(args, **_):
            self.assertEqual(args[-2:], ["refs/tags/v1.2.3", "refs/tags/v1.2.3^{}"])
            return subprocess.CompletedProcess(args, 0, output)

        with patch.object(contracts, "_get_bytes", side_effect=get), patch.object(subprocess, "run", side_effect=git):
            return contracts.current_source_revisions()[contracts.CPAMP_REPO]

    def test_lightweight_and_annotated_tag_never_fall_back_to_head(self):
        refs = "d" * 40 + "\tHEAD\n" + "a" * 40 + "\trefs/tags/v1.2.3\n"
        self.assertEqual(self.resolve(refs), "a" * 40)
        self.assertEqual(self.resolve(refs + "b" * 40 + "\trefs/tags/v1.2.3^{}\n"), "b" * 40)

    def test_throttled_api_accepts_only_the_official_release_redirect(self):
        import urllib.error
        import urllib.request
        repo = contracts.CPAMP_REPO
        origin = f"https://github.com/{repo}/releases/"
        for dest, expected in ((origin + "tag/v1.2.3", "v1.2.3"), (origin + "tag/v9?x=1", None),
                               (origin + "tag/HEAD", None), (origin + "tag/..", None),
                               ("https://github.com/another/repo/releases/tag/v1.2.3", None),
                               ("https://example.invalid/" + repo + "/releases/tag/v1.2.3", None)):
            with self.subTest(dest=dest), patch.object(contracts, "_get_bytes", return_value=None), \
                    patch.object(contracts, "_SOURCE_API_BLOCKED_UNTIL", time.time() + 20), \
                    patch.object(urllib.request, "build_opener") as opener:
                request = opener.return_value.open
                request.side_effect = urllib.error.HTTPError(origin + "latest", 302, "", {"Location": dest}, None)
                self.assertEqual(contracts._latest_release_tag(repo), expected)
                request.assert_called_once()
                self.assertEqual(request.call_args.args[0].get_method(), "HEAD")
                self.assertEqual(request.call_args.args[0].full_url, origin + "latest")

    def test_missing_ambiguous_or_invalid_tag_is_fatal(self):
        refs = "a" * 40 + "\trefs/tags/v1.2.3\n"
        for tag, output in (("v1.2.3", "d" * 40 + "\tHEAD\n"), ("v1.2.3", refs + refs.replace("a" * 40, "b" * 40)),
                            ("v1.2.3", "nope\trefs/tags/v1.2.3\n"), ("HEAD", refs), (None, refs), ("", refs)):
            with self.subTest(tag=tag, size=len(output)), self.assertRaises(contracts.ContractError):
                self.resolve(output, tag)


class OfflineSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cache = self.root / "contracts.json.verified.json"
        self.revs = {contracts.CPA_REPO: "a" * 40, contracts.CPAMP_REPO: "b" * 40, contracts.SUB2API_REPO: "c" * 40}
        self.files = contracts.SourceFiles(READABLE.copy())
        self.files.verified_sources = {k: contracts.RAW_HOSTS[0].format(repo=r, ref=self.revs[r], path=p)
                                       for k, (r, p) in SPECS.items()}
        self.projects = {}
        for key in ("cpa", "cpamp", "sub2api"):
            spec = clients.SOURCE_REGISTRY[key]
            repo = spec["repo"]
            ref = self.revs[repo]
            files = {}
            for name, path in spec["files"].items():
                url = f"https://raw.githubusercontent.com/{repo}/{ref}/{urllib.parse.quote(path, safe='/')}"
                files[name] = {"source_url": url, "path": path, "status": "online", "sha256": "f" * 64,
                               "verification_status": "verified-online", "parse_status": "parsed",
                               "facts": {}, "facts_sha256": clients._digest({}), "online_verified_at": time.time()}
            self.projects[key] = {"repo": repo, "ref": ref, "files": files}
        self.v8code = V8_SOURCE + "\nfunc groupLegacyKeys() {}\n"
        self.v8 = v8.verified_v8_sources("v8.1.11", self.v8code, self.revs[contracts.CPA_REPO], self.v8code)
        self.enterContext(patch.object(socket.socket, "connect", side_effect=AssertionError("socket forbidden")))
        self.enterContext(patch.object(contracts, "_get_bytes", side_effect=AssertionError("GitHub forbidden")))
        self.enterContext(patch.object(v8, "fetch_latest_v8_source", side_effect=AssertionError("live V8 forbidden")))
        self.save()

    def save(self):
        contracts.save_generation_snapshot(self.cache, self.revs, self.files,
                                           {"projects": self.projects}, clients, v8=self.v8)

    def load(self):
        return contracts.load_generation_snapshot(self.cache, clients)

    def test_complete_snapshot_and_v8_round_trip_without_remote_lookup(self):
        snapshot = self.load()
        self.assertEqual(snapshot["revisions"], self.revs)
        self.assertEqual(snapshot["files"], READABLE)
        self.assertEqual(snapshot["projects"], self.projects)
        cached = v8.read_v8_snapshot(snapshot)
        text = "config-version: 8\napi-keys: {}\nserver:\n  port: 7788\n"
        legacy = v8.convert_v8_to_legacy(text, source_tag=cached["tag"], config_v8_source=cached["release"])
        self.assertEqual(yaml.safe_load(legacy)["port"], 7788)
        result = v8.convert_legacy_yaml(legacy, source_tag=cached["commit"], config_v8_source=cached["head"])
        self.assertEqual(yaml.safe_load(result)["server"]["port"], 7788)

    def test_wrong_source_partial_schema_mismatched_ref_expiry_and_missing_facts(self):
        snapshot = self.load()
        for mutator in (lambda b: b["verified_sources"].pop("config_types"),
                        lambda b: b["files"].update(config_types="package fixture"),
                        lambda b: b["files"].pop("device_profile"),
                        lambda b: b["verified_sources"].update(cpamp_providers="https://fixture.invalid/main"),
                        lambda b: b.update(expires_at=time.time() - 10),
                        lambda b: b.update(verified_at=time.time() + 600),
                        lambda b: b["revisions"].update({contracts.CPA_REPO: "main"}),
                        lambda b: b["projects"].pop("cpamp"),
                        lambda b: b["projects"]["sub2api"].update(ref="b" * 40),
                        lambda b: next(iter(b["projects"]["cpa"]["files"].values())).update(facts={"x": 1}),
                        lambda b: next(iter(b["projects"]["cpamp"]["files"].values())).update(status="cache")):
            body = copy.deepcopy(snapshot)
            mutator(body)
            self.cache.write_text(json.dumps({"snapshot": body, "sha256": contracts._snapshot_digest(body)}), "utf8")
            with self.subTest(line=mutator.__code__.co_firstlineno), self.assertRaises(contracts.ContractError):
                self.load()

    def test_unverified_fallback_never_replaces_known_good_snapshot(self):
        old = self.cache.read_bytes()
        self.files.verified_sources.pop("device_profile")
        with self.assertRaises(contracts.ContractError):
            self.save()
        self.assertEqual(self.cache.read_bytes(), old)
        self.assertEqual(self.load()["revisions"], self.revs)

    def test_missing_or_invalid_v8_sources_block_conversion(self):
        for changed in (None, dict(self.v8, head=""), dict(self.v8, commit="b" * 40), dict(self.v8, release_url="")):
            with self.subTest(present=bool(changed)), self.assertRaises(v8.V8ExportError):
                v8.read_v8_snapshot(dict(self.load(), v8=changed))

    def test_catalogue_must_be_verifiable_and_cover_selected_families(self):
        group = core.CODEX_GROUPS[0]
        models = [{"id": "gpt-99"}]
        receipt = {"source": core.CATALOG_URLS[0], "ref": "main",
                   "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                   "sha256": hashlib.sha256(json.dumps(models, sort_keys=True).encode()).hexdigest()}
        def check(record, kinds=("codex",)):
            core._verified_offline_catalog({group: models, "__catalog_provenance__": {group: record}}, kinds)
        check(receipt)
        for change in (dict(ref="other"), dict(source="file:///bad"), dict(sha256="f" * 64), dict(fetched_at="x")):
            with self.subTest(change=change), self.assertRaises(core.InjectorError):
                check(dict(receipt, **change))
        with self.assertRaises(core.InjectorError):
            check(receipt, ("openai",))

    def test_formal_entrypoint_rejects_missing_or_corrupt_snapshot_before_output_without_network(self):
        (self.root / "input.yaml").write_text("config-version: 8\nserver: {port: 7788}\n", "utf8")
        (self.root / "accounts.txt").write_text("https://fixture.invalid,synthetic,codex\n", "utf8")
        (self.root / "sites.yaml").write_text("sites: []\n", "utf8")
        previous = self.root / "result.yaml"
        previous.write_bytes(b"saved output")
        runner = '''import runpy,sys
from pathlib import Path
blocked=[]
def hook(event,args):
    if event in ("socket.connect","socket.getaddrinfo","socket.sendto","subprocess.Popen","os.system"):
        blocked.append(event)
        raise RuntimeError("network disabled")
sys.addaudithook(hook)
sys.argv=sys.argv[1:]
sys.path.insert(0,str(Path(sys.argv[0]).parent))
try:
    runpy.run_path(sys.argv[0],run_name="__main__")
finally:
    print("blocked",len(blocked))
'''
        for name in ("missing", "broken"):
            if name == "broken":
                (self.root / "broken.verified.json").write_text('{"snapshot":{},"sha256":"invalid"}', "utf8")
            args = [sys.executable, "-B", "-X", "utf8", "-c", runner, core.__file__, "--target", "official",
                    "--config", "input.yaml", "--out", previous.name, "--accounts", "accounts.txt", "--sites", "sites.yaml",
                    "--offline", "--allow-cached-contracts", "--contract-cache", name, "--no-site-docs"]
            run = subprocess.run(args, capture_output=True, cwd=self.root, timeout=30)
            output = (run.stdout + run.stderr).decode("utf8", "replace")
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("快照", output, output[-500:])
            self.assertIn("blocked 0", output)
            self.assertEqual(previous.read_bytes(), b"saved output")
