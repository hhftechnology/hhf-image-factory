import copy
import hashlib
import gzip
import importlib.util
import io
import json
import stat
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import test_promotion_rehearsal as fixtures

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("mock",ROOT/"scripts/mock-promote.py")
mock=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mock)
rescan=mock.rescan
hosted=rescan.hosted
promotion=hosted.promotion
SHA="d"*40
RUN=98765

class API:
    def __init__(self,case):
        self.entry=case.entry
        self.now=datetime.now(timezone.utc)
        start=(self.now-timedelta(minutes=10)).isoformat()
        end=(self.now-timedelta(minutes=1)).isoformat()
        self.repo={"id":11,"full_name":hosted.REPO}
        self.workflow={"id":22,"path":hosted.WORKFLOW}
        self.run={"id":RUN,"run_attempt":1,"workflow_id":22,"path":hosted.WORKFLOW,
                  "repository":self.repo,"head_repository":self.repo,"head_branch":"main","head_sha":SHA,
                  "event":"workflow_dispatch","status":"completed","conclusion":"success","pull_requests":[],
                  "display_title":f"candidate {self.entry['id']} @ {self.entry['sha']}",
                  "run_started_at":start,"updated_at":end}
        self.jobs=[]
        self.artifacts=[]
        self.downloads={}
        def job(name,runner,steps):
            return {"name":name,"run_id":RUN,"head_sha":SHA,"status":"completed","conclusion":"success",
                    "started_at":start,"completed_at":end,"labels":[runner],
                    "steps":[{"name":s,"status":"completed","conclusion":"success"} for s in steps]}
        self.jobs.append(job("resolve","ubuntu-24.04",[]))
        for index,m in enumerate(hosted.plan.matrix(case.entry)["include"],1):
            self.jobs.append(job("candidate-"+m["arch"],m["runner"],hosted.EXPECTED_STEPS))
            loc=case.evidence/promotion.platform_dir(m["platform"])
            report=promotion.read_json(loc/"grype.json")
            report["descriptor"]["timestamp"]=self.now.isoformat()
            report["descriptor"]["db"]["status"]["built"]=(self.now-timedelta(hours=1)).isoformat()
            case.write(loc/"grype.json",report)
            case.checksums(loc)
            buffer=io.BytesIO()
            with zipfile.ZipFile(buffer,"w") as archive:
                for source in loc.iterdir():
                    archive.write(source,source.name)
            blob=buffer.getvalue()
            self.downloads[index]=blob
            self.artifacts.append({"id":index,"name":f"candidate-{m['arch']}-{RUN}-1","expired":False,
                                   "workflow_run":{"id":RUN,"repository_id":11,"head_repository_id":11,
                                                   "head_branch":"main","head_sha":SHA},
                                   "digest":"sha256:"+hashlib.sha256(blob).hexdigest(),"size_in_bytes":len(blob),
                                   "created_at":end,"expires_at":(self.now+timedelta(days=2)).isoformat()})
    def json(self,path):
        if path=="": return copy.deepcopy(self.repo)
        if path=="/actions/workflows/build-candidate.yml": return copy.deepcopy(self.workflow)
        if path==f"/actions/runs/{RUN}": return copy.deepcopy(self.run)
        if path==f"/actions/runs/{RUN}/attempts/{self.run['run_attempt']}/jobs?per_page=100":
            return {"total_count":len(self.jobs),"jobs":copy.deepcopy(self.jobs)}
        if path==f"/actions/runs/{RUN}/artifacts?per_page=100":
            return {"total_count":len(self.artifacts),"artifacts":copy.deepcopy(self.artifacts)}
        raise AssertionError(path)
    def download(self,artifact,dest):
        hosted.stream_zip(io.BytesIO(self.downloads[artifact["id"]]),artifact,dest)

class HostedTests(unittest.TestCase):
    def setUp(self):
        self.case=fixtures.PromotionTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.api=API(self.case)
        self.root=self.case.root
        self.entry=self.case.entry

    def fetch(self):
        return hosted.fetch(self.api,self.entry,RUN,SHA,self.root/"hosted",self.api.now)

    def reject(self):
        with self.assertRaises((ValueError,KeyError,TypeError)):
            self.fetch()
        self.assertFalse((self.root/"hosted").exists())

    def test_full_hosted_rescan_and_disk_registry_idempotency(self):
        receipt=self.fetch()
        bundle=self.root/"hosted"
        self.assertEqual(receipt["central_sha"],SHA)
        self.assertFalse(receipt["publishable"])
        def scanner(binary,arguments,output,env):
            self.assertNotIn("GITHUB_TOKEN",env)
            self.assertIn(arguments[0].split(":")[0],{"docker-archive","sbom"})
            archived=bundle/"evidence"/output.parent.name/output.name
            # Synthetic scanner response only; CLI argument and evidence checks are real.
            output.write_bytes(archived.read_bytes())
        fresh=rescan.rescan(bundle,self.entry,Path("syft"),Path("grype"),self.root/"fresh",self.api.now,scanner)
        self.assertFalse(fresh["signature_verified"])
        verified=rescan.verify_rescan(bundle,self.entry,self.root/"fresh",self.api.now)
        request=mock.request(self.entry,verified,"1.0.0-hhf.1",{"stable":None})
        mock_root=self.root/"mock"
        mock.initialize(mock_root,request)
        planned=mock.run_mock(mock_root,request,bundle/"oci",self.entry,False)
        self.assertEqual(planned["status"],"planned")
        for registry in mock.REGISTRIES:
            self.assertEqual(promotion.read_json(mock_root/registry/"state.json")["tags"],{})
        state=mock.run_mock(mock_root,request,bundle/"oci",self.entry,True)
        self.assertEqual(state["status"],"verified-mock")
        self.assertEqual(len(state["immutable_verified"]),2)
        self.assertEqual(len(state["alias_updates"]),2)
        retry=mock.run_mock(mock_root,request,bundle/"oci",self.entry,True)
        self.assertEqual(retry["status"],"verified-mock")
        self.assertEqual(retry["alias_updates"],[])
        self.assertFalse(retry["publishable"])
        for registry in mock.REGISTRIES:
            tags=promotion.read_json(mock_root/registry/"state.json")["tags"]
            self.assertEqual(tags["stable"]["digest"],receipt["index_sha256"])
            self.assertEqual(tags["1.0.0-hhf.1"]["digest"],receipt["index_sha256"])
        # A post-rescan evidence mutation cannot reach the mock publisher.
        (self.root/"fresh/linux-amd64/grype.json").write_text("{}")
        with self.assertRaises(ValueError):
            rescan.verify_rescan(bundle,self.entry,self.root/"fresh",self.api.now)

    def test_actual_mock_promotion_cli_and_signing_policy(self):
        receipt=self.fetch()
        bundle=self.root/"hosted"
        def scanner(binary,args,output,env):
            output.write_bytes((bundle/"evidence"/output.parent.name/output.name).read_bytes())
        rescan.rescan(bundle,self.entry,Path("syft"),Path("grype"),self.root/"fresh",self.api.now,scanner)
        tree=self.root/"cli"
        (tree/"scripts").mkdir(parents=True); (tree/"catalog").mkdir()
        for source in sorted(ROOT.glob("*.go")):
            if not source.name.endswith("_test.go"):
                shutil.copyfile(source, tree/source.name)
        shutil.copyfile(ROOT/"go.mod", tree/"go.mod")
        for name in ("mock-promote.py","independent-rescan.py","hosted-candidate.py",
                     "promotion-rehearsal.py","workflow-plan.py","signing-policy.py"):
            shutil.copyfile(ROOT/"scripts"/name,tree/"scripts"/name)
        entry={**self.entry,"context":".","dockerfile":"Dockerfile"}
        (tree/"catalog/workflow-targets.json").write_text(json.dumps({"targets":[entry]}))
        target={"variant":"default","state":"ready","platforms":entry["platforms"],"source_commit":entry["source_commit"],
                "source_sha256":entry["source_sha256"],"recipe_commit":entry["sha"],"recipe_repository":entry["repository"],
                "version":entry["build_args"]["APP_VERSION"],"licenses":["MIT"],"license_review":True,
                "collisions":{"repo":False,"ghcr":False,"dockerhub":False}}
        (tree/"catalog/catalog.json").write_text(json.dumps({"schema":1,"images":[{"slug":"fixture","source":
            "https://github.com/example/fixture","license_signal":"MIT","state":"ready","targets":[target]}]}))
        command=[sys.executable,str(tree/"scripts/mock-promote.py"),"--target",entry["id"],"--sha",entry["sha"],
                 "--tag","1.0.0-hhf.1","--bundle",str(bundle),"--rescan",str(self.root/"fresh"),
                 "--mock-root",str(self.root/"cli-mock")]
        for suffix in (["--initialize","--apply"],["--apply"]):
            completed=subprocess.run(command+suffix,cwd=tree,text=True,capture_output=True,check=True,timeout=90)
            self.assertEqual(json.loads(completed.stdout)["status"],"verified-mock")
        oci=promotion.read_json(bundle/"oci/promotion-receipt.json")
        policy=rescan.SIGNING
        claims={**policy,"repository":hosted.REPO,"central_sha":SHA,"recipe_sha":entry["sha"],
                "subject_digest":oci["index_sha256"],"platforms":{r["platform"]:r["manifest"] for r in oci["platforms"]}}
        claim_file=self.root/"claim.json"
        sign_command=[sys.executable,str(tree/"scripts/signing-policy.py"),"--claim",str(claim_file),
                      "--hosted-receipt",str(bundle/"hosted-receipt.json"),"--oci-receipt",str(bundle/"oci/promotion-receipt.json")]
        claim_file.write_text(json.dumps(claims))
        result=subprocess.run(sign_command,cwd=tree,text=True,capture_output=True,check=True)
        self.assertEqual(json.loads(result.stdout),{"policy_match":True,"signature_verified":False,"publishable":False})
        for key,value in [("issuer","https://evil.invalid"),("identity","other/workflow"),("ref","refs/heads/dev"),
                          ("workflow","anything.yml"),("central_sha","f"*40),("recipe_sha","f"*40),
                          ("subject_digest","sha256:"+"f"*64),("environment","other"),("platforms",{})]:
            bad={**claims,key:value}
            claim_file.write_text(json.dumps(bad))
            self.assertEqual(subprocess.run(sign_command,cwd=tree,text=True,capture_output=True).returncode,1)

    def test_bad_run_metadata_rejected(self):
        original=copy.deepcopy(self.api.run)
        for field,value in [("head_sha","e"*40),("head_branch","dev"),("event","pull_request"),
                            ("conclusion","failure"),("path",".github/workflows/other.yml"),
                            ("display_title","candidate other/default @ "+self.entry["sha"]),
                            ("head_repository",{"id":99,"full_name":"evil/factory"})]:
            with self.subTest(field=field):
                self.api.run=copy.deepcopy(original); self.api.run[field]=value
                self.reject()

    def test_missing_job_or_wrong_runner_and_step_rejected(self):
        original=copy.deepcopy(self.api.jobs)
        self.api.jobs.pop(); self.reject()
        self.api.jobs=copy.deepcopy(original); self.api.jobs[1]["labels"]=["self-hosted","ubuntu-24.04"]; self.reject()
        self.api.jobs=copy.deepcopy(original); self.api.jobs[1]["steps"][0]["conclusion"]="failure"; self.reject()

    def test_missing_duplicated_expired_and_tampered_artifacts_rejected(self):
        original=copy.deepcopy(self.api.artifacts)
        self.api.artifacts.pop(); self.reject()
        self.api.artifacts=copy.deepcopy(original); self.api.artifacts.append(copy.deepcopy(original[0])); self.reject()
        self.api.artifacts=copy.deepcopy(original); self.api.artifacts[0]["expired"]=True; self.reject()
        self.api.artifacts=copy.deepcopy(original); self.api.downloads[1]+=b"tampered"; self.reject()

    def test_full_rerun_excludes_old_attempt_and_partial_rerun_refused(self):
        old=copy.deepcopy(self.api.artifacts)
        self.api.run["run_attempt"]=2
        self.reject() # no current-attempt outputs
        for i,artifact in enumerate(self.api.artifacts):
            artifact["id"]+=10
            self.api.downloads[artifact["id"]]=self.api.downloads[old[i]["id"]]
            artifact["name"]=artifact["name"][:-1]+"2"
        self.api.artifacts.extend(old)
        verified=self.fetch()
        self.assertEqual(verified["run_attempt"],2)
        self.assertTrue(all(a["name"].endswith("-2") for a in verified["artifacts"]))

    def test_zip_traversal_or_symbolic_link_refused(self):
        for unsafe in ("../escape","test.log"):
            path=self.root/(unsafe.replace("/","_")+".zip")
            with zipfile.ZipFile(path,"w") as zipped:
                for name in promotion.FILES|{"SHA256SUMS"}:
                    if name=="test.log":
                        info=zipfile.ZipInfo(unsafe)
                        info.create_system=3
                        info.external_attr=(stat.S_IFLNK|0o777)<<16
                        zipped.writestr(info,b"target")
                    else:
                        zipped.writestr(name,b"")
            with self.assertRaises(ValueError):
                hosted.extract_evidence(path,self.root/"bad-extraction")
        self.assertFalse((self.root/"escape").exists())

    def test_storage_redirect_does_not_accept_arbitrary_host(self):
        for url in ("http://a.blob.core.windows.net/path","https://evil.invalid/","https://a.blob.core.windows.net.evil.invalid/","https://user:secret@a.blob.core.windows.net/"):
            with self.assertRaises(ValueError):
                hosted.storage_url(url)
        self.assertEqual(hosted.storage_url("https://a.blob.core.windows.net/path?signature=opaque"),
                         "https://a.blob.core.windows.net/path?signature=opaque")


    def test_rehashed_oci_layer_cannot_pass_independent_archive_binding(self):
        self.fetch()
        bundle = self.root / "hosted"
        layout = bundle / "oci"
        blobs = layout / "blobs/sha256"
        index = promotion.read_json(layout / "index.json")
        old_descriptor = index["manifests"][0]
        manifest = promotion.read_json(blobs / old_descriptor["digest"][7:])
        old_layer = (blobs / manifest["layers"][0]["digest"][7:]).read_bytes()
        # Same uncompressed content/diffID, but a different exact compressed
        # blob and thus different canonical OCI descriptors.
        changed_bytes = gzip.compress(gzip.decompress(old_layer), mtime=123)
        self.assertNotEqual(changed_bytes,old_layer)
        changed_hash = hashlib.sha256(changed_bytes).hexdigest()
        (blobs / changed_hash).write_bytes(changed_bytes)
        manifest["layers"][0]["digest"] = "sha256:" + changed_hash
        manifest["layers"][0]["size"] = len(changed_bytes)
        manifest_bytes = promotion.json_bytes(manifest)
        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
        (blobs / manifest_hash).write_bytes(manifest_bytes)
        old_descriptor["digest"] = "sha256:" + manifest_hash
        old_descriptor["size"] = len(manifest_bytes)
        index_bytes = promotion.json_bytes(index)
        (layout / "index.json").write_bytes(index_bytes)
        index_digest = "sha256:" + hashlib.sha256(index_bytes).hexdigest()
        oci = promotion.read_json(layout / "promotion-receipt.json")
        oci["index_sha256"] = index_digest
        oci["platforms"][0]["manifest"] = old_descriptor["digest"]
        (layout / "promotion-receipt.json").write_bytes(promotion.json_bytes(oci))
        hosted_receipt = promotion.read_json(bundle / "hosted-receipt.json")
        hosted_receipt["index_sha256"] = index_digest
        (bundle / "hosted-receipt.json").write_bytes(promotion.json_bytes(hosted_receipt))
        # Tested archive, config, scanner reports and evidence checksums remain unchanged.
        with self.assertRaises(ValueError):
            rescan.validate_bundle(bundle, self.entry, self.api.now)

    def test_mock_existing_alias_cannot_satisfy_immutable_tag(self):
        receipt = self.fetch()
        bundle = self.root / "hosted"
        release = mock.request(self.entry, receipt, "1.0.0-hhf.1", {})
        root = self.root / "mock-alias-kind"
        mock.initialize(root, release)
        self.assertEqual(mock.run_mock(root,release,bundle/"oci",self.entry,True)["status"],"verified-mock")
        state_path = root/"ghcr.io/state.json"
        state = promotion.read_json(state_path)
        state["tags"][release["tag"]]["kind"] = "alias"
        state_path.write_bytes(promotion.json_bytes(state))
        report = mock.run_mock(root,release,bundle/"oci",self.entry,True)
        self.assertEqual(report["status"],"hold")

    def test_mock_prior_alias_receipt_cannot_hide_empty_platforms(self):
        receipt = self.fetch()
        bundle = self.root / "hosted"
        release = mock.request(self.entry, receipt, "1.0.0-hhf.1", {"stable":None})
        root = self.root / "mock-prior"
        mock.initialize(root,release)
        self.assertEqual(mock.run_mock(root,release,bundle/"oci",self.entry,True)["status"],"verified-mock")
        # Mark as older digest in the next release's request; verify prior object directly.
        backend = mock.DiskRegistry(root/"ghcr.io",release["registries"][0])
        prior_path = backend.object_path(receipt["index_sha256"])/"promotion-receipt.json"
        prior = promotion.read_json(prior_path)
        with self.assertRaises(ValueError):
            backend.verify_object(receipt["index_sha256"],None,"unrelated/default")
        prior["platforms"] = []
        prior_path.write_bytes(promotion.json_bytes(prior))
        with self.assertRaises(ValueError):
            backend.verify_object(receipt["index_sha256"],None)

class MemoryRegistry:
    def __init__(self,name,events,digest):
        self.name=name; self.events=events; self.digest=digest
        self.tags={"stable":"sha256:"+"0"*64}
        self.fail=None
    def preflight(self):
        if self.fail=="auth": raise mock.Hold("ambiguous 404 or denied authentication")
    def read(self,tag,expected_kind=None): return self.tags.get(tag)
    def verify(self,tag,digest,entry,kind=None,prior_target=None):
        if self.fail=="readback" and tag!="stable": raise mock.Hold("digest rewrite")
        mock.hold(self.tags.get(tag)==digest,"wrong digest")
    def immutable_create(self,tag,digest,layout,entry):
        if self.fail=="write": raise mock.Hold("mirror failed")
        mock.hold(tag not in self.tags,"immutable collision")
        self.tags[tag]=digest; self.events.append((self.name,"immutable",tag))
    def alias_cas(self,alias,expected,value):
        if self.fail=="alias" and value==self.digest: raise mock.Hold("mirror alias write failed")
        if self.fail=="rollback" and value!=self.digest: raise mock.Hold("rollback refused")
        mock.hold(self.tags.get(alias)==expected,"CAS differs")
        if value is None: self.tags.pop(alias,None)
        else: self.tags[alias]=value
        self.events.append((self.name,"alias",alias))

class RegistryFaultTests(unittest.TestCase):
    def setUp(self):
        self.events=[]; self.digest="sha256:"+"a"*64; self.previous="sha256:"+"0"*64
        self.release={"target":"fixture/default","recipe_sha":"c"*40,"index_sha256":self.digest,
                      "tag":"1.0.0-hhf.1","aliases":{"stable":self.previous},"registries":["primary","mirror"],
                      "publishable":False,"mode":"local-mock-only"}
        self.primary=MemoryRegistry("primary",self.events,self.digest)
        self.mirror=MemoryRegistry("mirror",self.events,self.digest)
    def apply(self):
        return mock.reconcile([self.primary,self.mirror],self.release,None,{},True)
    def test_mirror_failure_preserves_alias_then_idempotent_reconcile(self):
        self.mirror.fail="write"
        result=self.apply(); self.assertEqual(result["status"],"hold")
        self.assertEqual(self.primary.tags["stable"],self.previous)
        self.assertEqual(self.mirror.tags["stable"],self.previous)
        self.assertEqual(self.primary.tags[self.release["tag"]],self.digest)
        self.mirror.fail=None
        result=self.apply(); self.assertEqual(result["status"],"verified-mock")
        self.assertEqual([e for e in self.events if e[1]=="immutable"],[("primary","immutable",self.release["tag"]),("mirror","immutable",self.release["tag"])])
        self.assertEqual(self.primary.tags["stable"],self.digest)
        self.assertEqual(self.mirror.tags["stable"],self.digest)
    def test_ambiguous_auth_and_collision_preflight_write_nothing(self):
        self.mirror.fail="auth"; self.assertEqual(self.apply()["status"],"hold")
        self.assertEqual(self.events,[])
        self.mirror.fail=None; self.mirror.tags[self.release["tag"]]="sha256:"+"f"*64
        self.assertEqual(self.apply()["status"],"hold")
        self.assertEqual(self.events,[])
    def test_readback_mismatch_blocks_aliases(self):
        self.mirror.fail="readback"
        self.assertEqual(self.apply()["status"],"hold")
        self.assertFalse(any(e[1]=="alias" for e in self.events))
    def test_partial_alias_failure_is_compensated_or_explicit_hold(self):
        self.mirror.fail="alias"
        result=self.apply()
        self.assertEqual(result["status"],"hold")
        self.assertEqual(self.primary.tags["stable"],self.previous)
        self.assertEqual(self.mirror.tags["stable"],self.previous)
        self.primary.fail="rollback"
        result=self.apply()
        self.assertEqual(result["status"],"hold-partial-alias-manual-reconcile")
        self.assertEqual(self.primary.tags["stable"],self.digest)

    def test_failed_cas_cannot_rollback_concurrent_actor(self):
        original = self.mirror.alias_cas
        def competing(alias, expected, value):
            if value == self.digest:
                # Another actor installed the same desired digest but our CAS failed.
                self.mirror.tags[alias] = value
                raise mock.Hold("CAS lost to another actor")
            return original(alias,expected,value)
        self.mirror.alias_cas = competing
        result = self.apply()
        self.assertEqual(result["status"],"hold-partial-alias-manual-reconcile")
        self.assertEqual(self.primary.tags["stable"],self.previous)
        self.assertEqual(self.mirror.tags["stable"],self.digest)
