"""Synthetic, pure native WS policy planning and secret-free route inventory."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config_integrity as integrity


FLAG = "native-websockets"
FIELD = "native-websocket-route"
ROUTE_ID = "synthetic_route_id_000001"
USER_ROUTE_ID = "synthetic_manual_id_00001"


def fixture():
    return {"api-keys": ["  synthetic-local-secret  ", "synthetic-other-local", "synthetic-local-secret"],
            "codex-api-key": [{"api-key": "synthetic-upstream-secret", "base-url": "https://fixture.invalid/v1",
                               "prefix": "team", "models": [{"name": "gpt-9.1", "alias": "custom-name"},
                               {"name": "gpt-9.0"}, {"name": "gpt-blocked"}],
                               "excluded-models": ["gpt-block*"]}]}


class NativeWebsocketPolicyTests(unittest.TestCase):
    def plan(self, document, **kwargs):
        return integrity.plan_native_websocket_routes(document, enabled=True,
                    route_id_factory=lambda: ROUTE_ID, **kwargs)

    def test_only_existing_trimmed_builtin_local_principals_are_granted(self):
        document = fixture()
        before = copy.deepcopy(document)
        planned = self.plan(document)
        self.assertEqual(len(planned), 1)
        change = planned[0]
        self.assertEqual(change["index"], 0)
        self.assertEqual(change["route"]["id"], ROUTE_ID)
        self.assertEqual(change["route"]["mode"], "auto")
        expected = sorted(hashlib.sha256(key.encode("utf-8")).hexdigest()
                          for key in ("synthetic-local-secret", "synthetic-other-local"))
        self.assertEqual(change["route"]["grants"], [
            {"provider": "config-inline", "principal-sha256": value} for value in expected])
        self.assertTrue(all("allow-opaque" not in grant for grant in change["route"]["grants"]))
        self.assertEqual(document, before)

    def test_disabled_capability_no_local_auth_false_manual_route_and_ineligible_do_not_change(self):
        document = fixture()
        self.assertEqual(integrity.plan_native_websocket_routes(document, enabled=False), [])
        no_auth = copy.deepcopy(document)
        no_auth.pop("api-keys")
        self.assertEqual(self.plan(no_auth), [])
        for custom in ({FLAG: False}, {FIELD: {"id": USER_ROUTE_ID, "mode": "framed", "grants": []}},
                       {FIELD: None}):
            changed = copy.deepcopy(document)
            changed["codex-api-key"][0].update(custom)
            self.assertEqual(self.plan(changed), [])
        self.assertEqual(self.plan(document, eligible_indices=set()), [])

    def test_only_matching_provenance_refreshes_local_grants_without_changing_route_id(self):
        document = fixture()
        route = self.plan(document)[0]["route"]
        document["codex-api-key"][0].update({FLAG: True, FIELD: route})
        digest = integrity.native_websocket_route_digest(route)
        document["api-keys"] = ["synthetic-new-local-secret"]
        self.assertEqual(self.plan(document), [])
        refreshed = self.plan(document, owned_routes={0: digest})[0]["route"]
        self.assertEqual(refreshed["id"], ROUTE_ID)
        self.assertEqual(refreshed["grants"], [{"provider": "config-inline", "principal-sha256":
            hashlib.sha256(b"synthetic-new-local-secret").hexdigest()}])
        route["mode"] = "opaque"
        route["grants"][0]["allow-opaque"] = True
        self.assertEqual(self.plan(document, owned_routes={0: digest}), [])

    def test_revoked_all_local_keys_removes_owned_grants_and_keeps_denying_route(self):
        document = fixture()
        route = self.plan(document)[0]["route"]
        document["codex-api-key"][0].update({FLAG: True, FIELD: route})
        digest = integrity.native_websocket_route_digest(route)
        document["api-keys"] = []
        self.assertEqual(self.plan(document, owned_routes={0: digest})[0]["route"]["grants"], [])

    def test_principal_trimming_matches_go_not_python_extra_control_whitespace(self):
        document = fixture()
        principal = "\x1csynthetic-principal\x1f"
        document["api-keys"] = ["\u2000" + principal + "\u3000"]
        self.assertEqual(self.plan(document)[0]["route"]["grants"][0]["principal-sha256"],
                         hashlib.sha256(principal.encode("utf-8")).hexdigest())

    def test_active_policy_semantics_match_go_validator_without_echoing_values(self):
        document = fixture()
        route = self.plan(document)[0]["route"]
        document["codex-api-key"][0].update({FLAG: True, FIELD: route})
        integrity.validate_native_websocket_routes(document)
        for mutation in (lambda r: r.update(id="bad/synthetic-sensitive-value"),
                         lambda r: r.update(mode="synthetic-sensitive-value"),
                         lambda r: r["grants"].append(copy.deepcopy(r["grants"][0])),
                         lambda r: r["grants"][0].update(provider=" "),
                         lambda r: r["grants"][0].update(**{"principal-sha256": "synthetic-sensitive-value"})):
            broken = copy.deepcopy(document)
            mutation(broken["codex-api-key"][0][FIELD])
            with self.assertRaises(integrity.ConfigError) as error:
                integrity.validate_native_websocket_routes(broken)
            self.assertNotIn("synthetic-sensitive-value", str(error.exception))
        duplicate = copy.deepcopy(document["codex-api-key"][0])
        document["codex-api-key"].append(duplicate)
        with self.assertRaises(integrity.ConfigError):
            integrity.validate_native_websocket_routes(document)

    def test_manifest_uses_alias_exclusions_prefix_and_never_export_auth_or_upstream_url(self):
        document = fixture()
        document["codex-api-key"][0].update({FLAG: True, FIELD: self.plan(document)[0]["route"]})
        before = copy.deepcopy(document)
        inventory = integrity.native_websocket_route_manifest(document)
        self.assertEqual(inventory["routes"][0]["base-path"], "/native/" + ROUTE_ID + "/v1")
        self.assertEqual(inventory["routes"][0]["model-ids"],
                         ["custom-name", "team/custom-name", "gpt-9.0", "team/gpt-9.0"])
        data = json.dumps(inventory)
        for forbidden in ("synthetic-local-secret", "synthetic-other-local", "synthetic-upstream-secret", "fixture.invalid"):
            self.assertNotIn(forbidden, data)
        self.assertEqual(document, before)
        document["force-model-prefix"] = True
        self.assertEqual(integrity.native_websocket_route_manifest(document)["routes"][0]["model-ids"],
                         ["team/custom-name", "team/gpt-9.0"])

    def test_manifest_refuses_secret_or_url_shaped_public_model_identifiers(self):
        for unsafe in ("synthetic-upstream-secret", "https://user:secret@fixture.invalid/path?token=secret", "model?token=secret"):
            document = fixture()
            document["codex-api-key"][0]["models"] = [{"name": unsafe}]
            document["codex-api-key"][0].update({FLAG: True, FIELD: self.plan(document)[0]["route"]})
            with self.assertRaises(integrity.ConfigError) as error:
                integrity.native_websocket_route_manifest(document)
            self.assertNotIn(unsafe, str(error.exception))


if __name__ == "__main__":
    unittest.main()
