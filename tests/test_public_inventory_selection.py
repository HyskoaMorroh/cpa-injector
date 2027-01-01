"""Generate complete local YAML from synthetic observations without upstream connections."""
import json
import os
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import patch

import yaml

import test_entry_rebuild_lossless as lossless
import cpa_account_injector as core
import probe


class SelectionTests(lossless.Base):
    def generate(self, observations, public=(), section_list=None, declaration=None):
        section = core.SECTION_CODEX
        host = lossless.OLD_HOST
        keys = list(observations)
        self.source(yaml.safe_dump({"port":8317,section:[
            {"api-key":key,"base-url":"https://"+host+"/v1","models":[{"name":"gpt-1.1"}]} for key in keys]}))
        self.accounts.write_text("".join(f"https://{host}/v1,{key},codex\n" for key in keys))
        fetched_at = datetime.now(timezone.utc).isoformat()
        body = {"site":{"public_listing":{"models":list(public),"fetched_at":fetched_at,
                                          "complete":bool(public),"generation_scope":"site",
                                          "source":"https://"+host+"/pricing"}}}
        if section_list is not None:
            body[section] = {"complete":True,"source":"https://"+host+"/protocol","models":section_list,
                             "fetched_at":fetched_at}
        (self.base/"site_model_inventory.json").write_text(json.dumps({host:body}))
        if declaration:
            self.sites.write_text(yaml.safe_dump({"version":1,"sites":[{"host":host,"sections":{
                section:{"mode":"replace","models":declaration}}}]}))
        def recorded(*args,**kwargs):
            rows = []
            for key,names in observations.items():
                if names is None:
                    continue
                ok = isinstance(names,list)
                rows.append(probe.ProbeResult(host=host,section=section,origin="https://"+host+"/v1",api_key=key,
                    attempted=True,http_status=200 if ok else 403,models=names if ok else [],
                    models_source="https://"+host+"/v1/models" if ok else ""))
            core.PROBE_RESULTS = rows
            core.PROBE_REACHABLE_BY_HOST = {host:{"codex":{"gpt-88.8"}}} if rows else {}
            core.PROBE_SUCCESS_BY_HOST = {host:{"codex":any(r.models_source for r in rows)}} if rows else {}
            core.PROBE_EMPTY_SECTIONS = set()
            return None,None
        with patch.object(core,"_run_probes",side_effect=recorded), patch.object(core,"discover_accounts_from_probe",return_value=[]):
            self.assertEqual(self.run_main("--update-site",host,sites=bool(declaration)),0)
        return self.entries()

    def test_four_selection_rules_in_final_yaml(self):
        cases=[
            (["gpt-7.2-sol","gpt-7.0-sol"],["gpt-7.1-sol","gpt-6.9-sol"],None,["gpt-7.2-sol","gpt-7.1-sol"]),
            (["gpt-7.2-sol","gpt-7.1-sol","gpt-7.0-sol"],[],None,["gpt-7.2-sol","gpt-7.1-sol"]),
            (False,["gpt-7.2-sol","gpt-7.1-sol","gpt-7.0-sol","claude-opus-19.1"],None,["gpt-7.2-sol","gpt-7.1-sol"]),
            # A rule declaration does not create model evidence. With no fresh
            # A/B inventory, preserve the input configuration's H models.
            (False,[],["gpt-7.2-sol"],["gpt-1.1"]),
            (False,["claude-opus-19.1"],["gpt-7.2-sol"],[core.DISABLED_MODEL_NAME]),
            ([],["claude-opus-19.1"],["gpt-7.2-sol"],[core.DISABLED_MODEL_NAME]),
            (False,[],None,["gpt-1.1"]),
            (None,["gpt-7.2-sol"],None,["gpt-7.2-sol"])]
        for result,public,decl,expected in cases:
            with self.subTest(result=result,public=public,decl=decl):
                row=self.generate({"fixture-a":result},public,declaration=decl)["fixture-a"]
                self.assertEqual([m["name"] for m in row["models"]],expected)

    def test_zero_and_other_family_preserve_credentials(self):
        rows=self.generate({"empty":[],"other":["deepseek-v4-pro"]})
        for key in ("empty","other"):
            self.assertEqual([m["name"] for m in rows[key]["models"]],[core.DISABLED_MODEL_NAME])
            self.assertEqual(rows[key]["weight"],0)
            self.assertEqual(rows[key]["excluded-models"],["*"])
        rows=self.generate({"working":["gpt-7.2-sol"],"failed":False})
        self.assertEqual([m["name"] for m in rows["working"]["models"]],["gpt-7.2-sol"])
        self.assertEqual([m["name"] for m in rows["failed"]["models"]],["gpt-7.2-sol"])

    def test_protocol_inventory_supersedes_public_listing(self):
        row=self.generate({"fixture":False},["gpt-17.1-sol"],section_list=["gpt-7.2-sol"])["fixture"]
        self.assertEqual([m["name"] for m in row["models"]],["gpt-17.1-sol","gpt-7.2-sol"])

    def test_empty_model_list_is_distinct_from_malformed_or_forbidden_response(self):
        url = "https://fixture.invalid/v1"
        for code, body, accepted in ((200,b'{"data":[]}',True),(200,b'{"unexpected":1}',False),
                                     (403,b"denied",False)):
            with self.subTest(code=code,body=body), patch.object(probe,"_request",
                    return_value=(code,body,{},"",1)), patch.object(probe.time,"sleep"):
                names,status,source,error = probe.probe_models(url,"synthetic",enabled=True,section=core.SECTION_CODEX)
                self.assertEqual(names,[])
                self.assertEqual(bool(source) and status == 200 and not error,accepted)
        responses = [(200,b'{"data":[]}',{},"",1),
                     (200,b'{"data":[{"id":"gpt-7.2-sol"}]}',{},"",1)]
        with patch.object(probe,"_request",side_effect=responses),patch.object(probe.time,"sleep"):
            names,status,source,error = probe.probe_models(url,"synthetic",enabled=True,section=core.SECTION_CODEX)
        self.assertEqual((names,status,error),(["gpt-7.2-sol"],200,""))
        self.assertTrue(source)

    def test_a_sibling_protocol_does_not_grant_success_to_this_key(self):
        host="fixture.invalid"
        other=probe.ProbeResult(host=host,section=core.SECTION_CLAUDE,origin="https://"+host,
            api_key="another",attempted=True,http_status=200,models=["gpt-7.2-sol"])
        with patch.object(core,"PROBE_RESULTS",[other]), patch.object(core,"PROBE_SUCCESS_BY_HOST",{host:{"claude":True}}), \
                patch.object(core,"PROBE_REACHABLE_BY_HOST",{host:{"codex":{"gpt-7.2-sol"}}}), \
                patch.object(core,"ACTIVE_CATALOG",{}),patch.object(core,"SITE_MODEL_INVENTORY",{}):
            names=core.models_for({"openai":["gpt-9.1"]},core.SECTION_OPENAI,host,
                                  source_url="https://"+host,source_keys=("synthetic",))
        self.assertEqual(names,["gpt-9.1"])

    def test_real_public_names_when_exported_for_offline_replay(self):
        path=os.environ.get("CPA_PUBLIC_MODEL_SAMPLE")
        if not path:
            self.skipTest("a public model receipt was not supplied")
        names=json.loads(Path(path).read_text(encoding="utf-8-sig"))["models"]
        self.assertEqual(len(names),6)
        row=self.generate({"synthetic-only":None},names)["synthetic-only"]
        self.assertEqual(set(m["name"] for m in row["models"]),{"gpt-6-astra","gpt-5.6-sol","gpt-5.6-terra"})
