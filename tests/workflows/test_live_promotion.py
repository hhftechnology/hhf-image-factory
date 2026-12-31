import base64
import copy
import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("live", ROOT / "scripts/live-promotion.py")
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)
registry = live.registry
D = "sha256:" + "d" * 64


def dump(path, obj):
    path.write_bytes(live.promotion.json_bytes(obj))


class PolicyTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.now = datetime.now(timezone.utc)
        self.entry = {"id": "demo/default", "sha": "a"*40, "repository": "hhftechnology/hhf-image-demo",
                      "source_commit": "b"*40, "source_sha256": "sha256:"+"c"*64,
                      "build_args": {"APP_VERSION": "1.2.3"}, "platforms": ["linux/amd64", "linux/arm64"]}
        self.row = {"target": self.entry["id"], "recipe_sha": self.entry["sha"], "tag": "1.2.3-hhf.1",
                    "candidate_run_id": 123, "candidate_central_sha": "e"*40, "index_digest": D,
                    "recipe_repository_id": 777, "dockerhub_date_registered": self.now.isoformat(),
                    "ghcr_package_id": 888}
        review = dict(self.row, schema=1, source_commit=self.entry["source_commit"],
                      source_sha256=self.entry["source_sha256"], reviewed_at=self.now.isoformat(),
                      license_source_review="complete-corresponding-source-and-required-notices",
                      namespace_review="authenticated-owner-inventory-clear-and-exact-destinations",
                      registry_refusal_proof="dockerhub-immutable-conflict-refused-ghcr-digest-only-proved")
        base = {k: self.row[k] for k in ("target", "recipe_sha", "index_digest")}
        proofs = {
            "license_source": dict(base, source_commit=self.entry["source_commit"], source_sha256=self.entry["source_sha256"],
                                   corresponding_source_manifest_sha256=D, required_notices_manifest_sha256=D),
            "namespace_inventory": dict(base, authenticated_owner="hhftechnology", unrelated_collisions=[],
                                        recipe_repository_id=777, dockerhub_date_registered=self.row["dockerhub_date_registered"],
                                        ghcr_package_id=888, central_main_review_and_no_bypass_confirmed=True,
                                        central_package_write_approved=True),
            "registry_experiment": dict(base, dockerhub_different_digest_refused=True,
                                        dockerhub_original_digest=D, dockerhub_readback_digest=D,
                                        ghcr_digest_only_public_readback=True, experiment_evidence_sha256=D),
        }
        review["proof_sha256"] = {kind: self.proof(dict(obj, schema=1, kind=kind)) for kind, obj in proofs.items()}
        self.row["review_sha256"] = self.proof(review)
        self.doc = {"schema": 1, "enabled": True, "releases": [self.row]}

    def proof(self, doc):
        raw = live.promotion.json_bytes(doc)
        sha = registry.digest(raw)
        (self.root / (sha[7:] + ".json")).write_bytes(raw)
        return sha

    def check(self, **overrides):
        opts = dict(target=self.row["target"], sha=self.row["recipe_sha"], run_id=123, tag=self.row["tag"],
                    entry=self.entry, evidence=self.root, now=self.now)
        opts.update(overrides)
        return live.check_policy(self.doc, **opts)

    def test_disabled_policy_refuses_all(self):
        self.doc["enabled"] = False
        with self.assertRaisesRegex(ValueError, "disabled"):
            self.check()

    def test_exact_reviewed_identity(self):
        self.assertEqual(self.check(), self.row)
        for wrong in ({"run_id":124}, {"sha":"f"*40}, {"tag":"1.2.3-hhf.2"}, {"target":"other/default"}):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError,"not owner-approved"):
                self.check(**wrong)

    def test_missing_or_changed_proof_never_authorizes(self):
        review = live.promotion.read_json(self.root / (self.row["review_sha256"][7:] + ".json"))
        location = self.root / (review["proof_sha256"]["registry_experiment"][7:] + ".json")
        location.write_text("{}")
        with self.assertRaisesRegex(ValueError,"absent or changed"):
            self.check()

    def test_stale_review_and_unsupported_arch(self):
        with self.assertRaisesRegex(ValueError, "stale"):
            self.check(now=self.now+timedelta(days=2))
        self.entry["platforms"].append("linux/arm/v7")
        with self.assertRaisesRegex(ValueError, "native architectures"):
            self.check()

    def test_duplicate_record(self):
        self.doc["releases"].append(copy.deepcopy(self.row))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()

    def test_candidate_approval_only_change(self):
        with patch.object(live, "git", side_effect=["", "catalog/publication-policy.json"]):
            live.compare_candidate("a"*40, "b"*40)
        with patch.object(live, "git", side_effect=["", "catalog/publication-policy.json\nscripts/workflow-build.py"]):
            with self.assertRaisesRegex(ValueError, "changed after"):
                live.compare_candidate("a"*40, "b"*40)

    def test_trusted_context_rejects_wrong_actor_ref_or_checkout(self):
        sha = "a"*40
        env = {"GITHUB_SHA":sha,"GITHUB_REPOSITORY":live.REPO,"GITHUB_REF":"refs/heads/main",
               "GITHUB_WORKFLOW_REF":live.REPO+"/"+live.WORKFLOW+"@refs/heads/main",
               "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"hhftechnology",
               "GITHUB_TRIGGERING_ACTOR":"hhftechnology"}
        with patch.dict(live.os.environ,env,clear=True), patch.object(live,"git",return_value=sha):
            self.assertEqual(live.trusted_context(),sha)
        for key,value in (("GITHUB_ACTOR","outsider"),("GITHUB_REF","refs/heads/unsafe"),
                          ("GITHUB_EVENT_NAME","pull_request"),("GITHUB_TRIGGERING_ACTOR","outsider")):
            with patch.dict(live.os.environ,dict(env,**{key:value}),clear=True), patch.object(live,"git",return_value=sha):
                with self.assertRaisesRegex(ValueError,"owner-dispatched"):
                    live.trusted_context()

    def test_runtime_protected_main_and_environment(self):
        current = "a"*40
        docs = {"/branches/main": {"name":"main","commit":{"sha":current},"protected":True},
                "/environments/production-promotion": {"name":"production-promotion",
                    "deployment_branch_policy":{"custom_branch_policies":True,"protected_branches":False}},
                "/environments/production-promotion/deployment-branch-policies":
                    {"total_count":1,"branch_policies":[{"name":"main","type":"branch"}]}}
        class API:
            def json(self, path):
                return docs[path]
        live.main_current(API(), current)
        docs["/branches/main"]["protected"] = False
        with self.assertRaisesRegex(ValueError, "not protected"):
            live.main_current(API(), current)
        docs["/branches/main"]["protected"] = True
        docs["/environments/production-promotion/deployment-branch-policies"]["branch_policies"][0]["name"] = "*"
        with self.assertRaisesRegex(ValueError, "not restricted"):
            live.main_current(API(), current)

    def test_exact_hub_repository_all_tags_immutable(self):
        doc = {"namespace":"hhftechnology", "name":"demo", "is_private":False, "repository_type":"image",
               "date_registered": self.row["dockerhub_date_registered"],
               "immutable_tags_settings":{"enabled":True, "rules":[]}}
        def fake(*_):
            return 200, {}, json.dumps(doc).encode()
        live.dockerhub_proof("demo", self.row, fake)
        for altered in ({"enabled":False,"rules":[]}, {"enabled":True,"rules":[".*"]}):
            doc["immutable_tags_settings"] = altered
            with self.assertRaisesRegex(ValueError, "immutability"):
                live.dockerhub_proof("demo", self.row, fake)

    def github_docs(self):
        base="repos/"+self.entry["repository"]
        return {base:{"id":777, "full_name":self.entry["repository"], "private":False, "fork":False, "archived":False},
                base+"/immutable-releases":{"enabled":True},
                "users/hhftechnology/packages/container/demo":{"id":888, "name":"demo", "package_type":"container",
                    "visibility":"public", "owner":{"login":"hhftechnology"}, "repository":{"id":777}},
                base+"/releases/tags/"+self.row["tag"]:None, base+"/releases?per_page=100&page=1":[],
                base+"/git/ref/tags/"+self.row["tag"]:None}

    def test_github_package_identity_and_release_collision(self):
        docs = self.github_docs()
        def read(token, path, **kwargs):
            self.assertIn(token, {"app","packages"})
            return docs[path]
        self.assertIsNone(live.github_proof(self.entry,self.row,"app","packages",read))
        p = "users/hhftechnology/packages/container/demo"
        docs[p]["repository"]["id"] = 999
        with self.assertRaisesRegex(ValueError,"package/link"):
            live.github_proof(self.entry,self.row,"app","packages",read)
        docs[p]["repository"]["id"] = 777
        docs["repos/"+self.entry["repository"]+"/git/ref/tags/"+self.row["tag"]] = {"object":{"sha":"f"*40}}
        with self.assertRaisesRegex(ValueError,"already exists"):
            live.github_proof(self.entry,self.row,"app","packages",read)

    def test_partial_release_requires_original_bundle_reconcile(self):
        live.allow_new_release(None)
        live.allow_new_release({"draft":True,"assets":[]})
        with self.assertRaisesRegex(ValueError,"partial"):
            live.allow_new_release({"draft":True,"assets":[{}]})
        with self.assertRaisesRegex(ValueError,"already"):
            live.allow_new_release({"draft":False,"assets":[]})

    def test_signature_requires_exact_signed_statement_and_identity(self):
        candidate=self.root/"candidate/oci"; candidate.mkdir(parents=True)
        raw=b"index"
        (candidate/"index.json").write_bytes(raw)
        predicate={"dockerhub":"docker.io/hhftechnology/demo:"+self.row["tag"],
                   "candidate":{"index_sha256":registry.digest(raw)}}
        statement={"_type":"https://in-toto.io/Statement/v1","predicateType":live.PREDICATE,
                   "predicate":predicate,"subject":[{"name":"docker.io/hhftechnology/demo",
                                                      "digest":{"sha256":registry.digest(raw)[7:]}}]}
        bundle=self.root/"attestation.json"
        def grant():
            dump(bundle,{"dsseEnvelope":{"payload":base64.b64encode(json.dumps(statement).encode()).decode()}})
        grant()
        with patch.object(live,"gh",return_value=b"") as verified:
            live.verify_attestation(self.root,predicate,bundle,"test")
            args=verified.call_args.args
            self.assertIn(live.IDENTITY,args)
            self.assertIn("--deny-self-hosted-runners",args)
            self.assertIn(live.ISSUER,args)
            statement["subject"][0]["name"]="docker.io/hhftechnology/foreign"
            grant()
            with self.assertRaisesRegex(ValueError,"bind exact"):
                live.verify_attestation(self.root,predicate,bundle,"test")

    def test_release_asset_collisions_never_clobbered(self):
        folder=self.root/"assets"; folder.mkdir()
        (folder/"receipt.json").write_bytes(b"approved")
        self.assertEqual(live.asset_state(None,folder),["receipt.json"])
        release={"assets":[{"name":"receipt.json","state":"uploaded","digest":registry.digest(b"approved")}]}
        self.assertEqual(live.asset_state(release,folder),[])
        release["assets"][0]["digest"]=registry.digest(b"foreign")
        with self.assertRaisesRegex(ValueError,"no overwrite"):
            live.asset_state(release,folder)


    def test_immutable_release_finalized_only_after_all_assets_and_readback(self):
        folder=self.root/"release-assets"; folder.mkdir()
        (folder/"receipt.json").write_bytes(b"exact receipt")
        (folder/"SHA256SUMS").write_bytes(b"exact checks")
        state={"release":None}
        commands=[]
        def proof(entry,row,app,packages):
            return copy.deepcopy(state["release"])
        def command(token,*args,**kwargs):
            commands.append(args)
            self.assertEqual(token,"app")
            self.assertNotIn("--clobber",args)
            if args[:2]==("release","create"):
                self.assertIn("--draft",args)
                self.assertIn(self.entry["sha"],args)
                state["release"]={"draft":True,"assets":[]}
            elif args[:2]==("release","upload"):
                path=Path(args[3])
                state["release"]["assets"].append({"name":path.name,"state":"uploaded",
                                                  "digest":registry.digest(path.read_bytes())})
            elif args[:2]==("release","edit"):
                self.assertEqual(len(state["release"]["assets"]),2)
                state["release"]["draft"]=False
                state["release"]["immutable"]=True
            else:
                raise AssertionError(args)
            return b""
        with patch.object(live,"github_proof",side_effect=proof), patch.object(live,"gh",side_effect=command):
            result=live.finish_release(self.entry,self.row,"app","packages",folder)
        self.assertTrue(result["immutable"])
        self.assertEqual([c[1] for c in commands],["create","upload","upload","edit"])

    def test_release_asset_upload_failure_never_finalizes(self):
        folder=self.root/"release-assets"; folder.mkdir()
        (folder/"receipt.json").write_bytes(b"exact receipt")
        state={"draft":True,"assets":[]}
        with patch.object(live,"github_proof",return_value=state), patch.object(live,"gh",side_effect=ValueError("upload failed")) as command:
            with self.assertRaisesRegex(ValueError,"upload failed"):
                live.finish_release(self.entry,self.row,"app","packages",folder)
        self.assertEqual(command.call_count,1)
        self.assertEqual(command.call_args.args[1:3],("release","upload"))


class MockHTTP:
    """Network-free implementation of the OCI HTTP protocol used by Registry."""
    def __init__(self):
        self.manifests = {host:{} for host in ("registry-1.docker.io","ghcr.io")}
        self.blobs = {host:{} for host in self.manifests}
        self.writes = []
        self.bad_location = False
        self.deny_mirror = False
        self.bad_readback = False
        self.unknown_repo = False
        self.base="/v2/hhftechnology/demo"

    def __call__(self, host, method, path, headers, data=None, *args):
        if path.startswith("/token?"):
            return 200, {}, b'{"token":"mock-scoped-token"}'
        assert headers["Authorization"] == "Bearer mock-scoped-token"
        assert method != "DELETE"
        if method in {"POST","PUT"}:
            self.writes.append((host,method,path))
        if path.startswith(self.base+"/manifests/"):
            ref=path.split("/")[-1]
            if method == "GET":
                if ref not in self.manifests[host]:
                    code="NAME_UNKNOWN" if self.unknown_repo else "MANIFEST_UNKNOWN"
                    return 404,{},json.dumps({"errors":[{"code":code}]}).encode()
                raw=self.manifests[host][ref]
                return 200,{"docker-content-digest":D if self.bad_readback else registry.digest(raw)},raw
            if self.deny_mirror and host=="ghcr.io":
                return 400,{},b""
            if ref in self.manifests[host]:
                raise AssertionError("attempted overwrite")
            expect=registry.digest(data)
            self.manifests[host][ref]=data
            self.manifests[host][expect]=data
            return 201,{"docker-content-digest":expect},b""
        if method=="POST" and path==self.base+"/blobs/uploads/":
            location=("https://foreign.example/" if self.bad_location else self.base+"/blobs/uploads/abc?state=x")
            return 202,{"location":location},b""
        if method=="PUT" and path.startswith(self.base+"/blobs/uploads/"):
            raw=data.read_bytes()
            expect=parse_qs(urlsplit(path).query)["digest"][0]
            assert registry.digest(raw)==expect
            self.blobs[host][expect]=raw
            return 201,{"docker-content-digest":expect},b""
        if method=="HEAD" and path.startswith(self.base+"/blobs/"):
            expect=path.split("/")[-1]
            if expect not in self.blobs[host]:
                return 404,{},b""
            return 200,{"docker-content-digest":expect,"content-length":str(len(self.blobs[host][expect]))},b""
        raise AssertionError((host,method,path))


class RegistryTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        self.mock=MockHTTP()
        self.tag="1.2.3-hhf.1"
        self.raw=b"exact index"
        self.md=registry.digest(self.raw)
        child=b"exact platform manifest"
        self.children={registry.digest(child):child}
        cfg=self.root/"blob"; cfg.write_bytes(b"exact blob")
        self.blobs={registry.digest(cfg.read_bytes()):cfg}
        self.primary,self.mirror=[registry.Registry(host,"demo","test","dummy",self.mock)
                                  for host in ("docker.io","ghcr.io")]
        self.public1,self.public2=[registry.Registry(host,"demo",http=self.mock)
                                  for host in ("docker.io","ghcr.io")]

    def publish(self):
        return registry.publish(self.primary,self.mirror,self.public1,self.public2,self.tag,
                                self.raw,self.children,self.blobs,lambda:None)

    def test_exact_bytes_digest_mirror_and_retry_no_write(self):
        self.assertEqual(self.publish(),{"dockerhub":self.md,"ghcr":self.md})
        ghcr_writes=[path for host,method,path in self.mock.writes if host=="ghcr.io" and "/manifests/" in path]
        self.assertTrue(ghcr_writes)
        self.assertTrue(all(path.split("/")[-1].startswith("sha256:") for path in ghcr_writes))
        before=list(self.mock.writes)
        self.assertEqual(self.publish()["ghcr"],self.md)
        self.assertEqual(self.mock.writes,before)

    def test_tag_collision_detected_before_any_writes(self):
        self.mock.manifests["registry-1.docker.io"][self.tag]=b"foreign"
        with self.assertRaisesRegex(ValueError,"collision"):
            self.publish()
        self.assertEqual(self.mock.writes,[])

    def test_mirror_failure_retains_primary_and_exact_retry(self):
        self.mock.deny_mirror=True
        with self.assertRaisesRegex(ValueError,"not acknowledged"):
            self.publish()
        self.assertEqual(self.mock.manifests["registry-1.docker.io"][self.tag],self.raw)
        primary_before=[w for w in self.mock.writes if w[0]=="registry-1.docker.io"]
        self.mock.deny_mirror=False
        self.assertEqual(self.publish()["ghcr"],self.md)
        self.assertEqual([w for w in self.mock.writes if w[0]=="registry-1.docker.io"],primary_before)

    def test_untrusted_session_location_never_receives_upload(self):
        self.mock.bad_location=True
        with self.assertRaisesRegex(ValueError,"untrusted"):
            self.publish()
        self.assertFalse(any(method=="PUT" for _,method,_ in self.mock.writes))

    def test_ambiguous_absence_refused(self):
        self.mock.unknown_repo=True
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            self.publish()
        self.assertEqual(self.mock.writes,[])

    def test_header_digest_mismatch(self):
        self.mock.manifests["registry-1.docker.io"][self.tag]=self.raw
        self.mock.bad_readback=True
        with self.assertRaisesRegex(ValueError,"readback"):
            self.publish()
        self.assertEqual(self.mock.writes,[])


    def test_policy_drift_before_tag_prevents_primary_tag_write(self):
        checks = 0
        def drift():
            nonlocal checks
            checks+=1
            if checks==2:
                raise ValueError("immutable policy drift")
        with self.assertRaisesRegex(ValueError,"policy drift"):
            registry.publish(self.primary,self.mirror,self.public1,self.public2,self.tag,
                             self.raw,self.children,self.blobs,drift)
        self.assertNotIn(self.tag,self.mock.manifests["registry-1.docker.io"])
        self.assertFalse(self.mock.manifests["ghcr.io"])

    def test_graph_exact_index_and_blob_digest(self):
        layout=self.root/"oci"
        (layout/"blobs/sha256").mkdir(parents=True)
        def write(data, media):
            value=registry.digest(data)
            (layout/"blobs/sha256"/value[7:]).write_bytes(data)
            return {"digest":value,"size":len(data),"mediaType":media}
        config=write(b'{}',registry.CONFIG)
        layer=write(b"layer",next(iter(registry.LAYERS)))
        manifest=write(live.promotion.json_bytes({"schemaVersion":2,"mediaType":registry.MANIFEST,
                    "config":config,"layers":[layer]}),registry.MANIFEST)
        index=live.promotion.json_bytes({"schemaVersion":2,"mediaType":registry.INDEX,"manifests":[manifest]})
        (layout/"index.json").write_bytes(index)
        raw, children, blobs=registry.graph(layout,registry.digest(index))
        self.assertEqual(raw,index)
        self.assertEqual(set(children),{manifest["digest"]})
        self.assertEqual(set(blobs),{config["digest"],layer["digest"]})
        (layout/"blobs/sha256"/layer["digest"][7:]).write_bytes(b"other")
        with self.assertRaisesRegex(ValueError,"digest differs"):
            registry.graph(layout,registry.digest(index))


if __name__ == "__main__":
    unittest.main()
