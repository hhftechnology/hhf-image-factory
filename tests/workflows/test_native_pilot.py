import importlib.util
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_promotion_rehearsal as fixtures

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("native",ROOT/"scripts/native-pilot.py")
native=importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
D=lambda c:"sha256:"+c*64

class Fixture:
    def __init__(self,*,fail_smoke=None,substitute=False,mutate=False):
        self.calls=[]; self.images={}; self.fail_smoke=fail_smoke; self.substitute=substitute; self.mutate=mutate
        self.contexts={}
    def proof(self,arch,builder,executor):
        return {"requested":arch,"native":True}
    def fetch(self,name,path,executor):
        path.mkdir()
        sha,file=native.PILOTS[name]
        return {"repository":"hhftechnology/hhf-image-"+name,"sha":sha,"dockerfile":file}
    def context(self,work,name,tag,record,arch,executor):
        self.calls.append(("context",name))
        file=work/(name+".tar"); file.write_bytes(name.encode())
        context={"archive":file,"archive_sha256":native.promotion.file_hash(file),"manifest":D("a" if name=="distroless" else "b"),
                 "uri":"oci-layout://"+str(work/name)+"@"+D("a" if name=="distroless" else "b")}
        self.contexts[name]=context; return context
    def verify_context(self,context,arch):
        native.need(native.promotion.file_hash(context["archive"])==context["archive_sha256"],"foundation mutated")
    def execute(self,*args,cwd=None,env=None,log=None,timeout=90):
        self.calls.append(args)
        if log is not None:
            log.write_text("",encoding="utf-8")
        if args[:3]==("docker","buildx","build"):
            tag=args[args.index("--tag")+1]
            slug=tag.split("/")[1].split(":")[0]
            sha=native.PILOTS[slug][0]
            suffix={"distroless":"a","go":"b","caddy":"c","node":"d"}[slug]
            layers=[D(suffix)]
            if slug in {"caddy","node"}:
                layers=[D("e" if self.substitute else "a"),D(suffix)]
                if self.mutate:
                    self.contexts["go"]["archive"].write_bytes(b"tampered")
            self.images[tag]={"Id":D(suffix),"Os":"linux","Architecture":"amd64",
                              "RootFS":{"Layers":layers},"Config":{"Labels":{
                              "org.opencontainers.image.revision":sha,
                              "org.opencontainers.image.source":"https://github.com/hhftechnology/hhf-image-"+slug}}}
        elif args[:3]==("docker","image","inspect"):
            if "--format" in args:
                return self.images[args[3]]["Id"]
            return json.dumps([self.images[args[3]]])
        elif args[:3]==("docker","image","rm"):
            del self.images[args[3]]
        elif args[:2]==("bash","tests/smoke.sh"):
            name=args[2].split("/")[1].split(":")[0]
            if name==self.fail_smoke:
                raise native.subprocess.CalledProcessError(3,args)
        else:
            raise AssertionError(args)
        return ""

class NativeTests(unittest.TestCase):
    def test_frozen_four_public_pins(self):
        self.assertEqual(native.PILOTS,{
            "distroless":("5cf3bdbfd0ecafbcaca005214c7de0779f352128","Dockerfile"),
            "go":("3fc13f2e2ed1dd4909dfdee475e127c2949d070f","Dockerfile"),
            "caddy":("5fabe5be5f8ed22a918dae5c59b9ae8a4f3db866","arch.dockerfile"),
            "node":("facb7cc29b26438b612e36e88fe8f121db715ac9","arch.dockerfile")})
        self.assertEqual(set(native.NATIVE),{"linux/amd64","linux/arm64"})
    def proof_executor(self,arch,*,context="default",daemon=None,endpoint="default",driver="docker-container",status="running",platforms=None,context_endpoint="unix:///var/run/docker.sock",extra=""):
        machine=native.NATIVE[arch][0]
        def execute(*args):
            if args==("docker","context","show"): return context
            if args[:3]==("docker","context","inspect"): return context_endpoint
            if args[:2]==("docker","info"): return daemon or "linux/"+machine
            if args[:3]==("docker","buildx","inspect"):
                return f"Name: local\nDriver: {driver}\nNodes:\nName: node0\nEndpoint: {endpoint}\nStatus: {status}\nPlatforms: {platforms or arch}\n"+extra
            raise AssertionError(args)
        return execute
    def test_hosted_buildx_explicit_local_socket_matches_default_context(self):
        with patch.dict(os.environ,{"DOCKER_HOST":"","DOCKER_CONTEXT":""}):
            for arch,(machine,runner) in native.NATIVE.items():
                for endpoint in ("default","unix:///var/run/docker.sock"):
                    with self.subTest(arch=arch,endpoint=endpoint):
                        proof=native.native_proof(arch,"local",machine,runner,self.proof_executor(arch,endpoint=endpoint))
                        self.assertTrue(proof["native"])
                        self.assertEqual(proof["endpoint"],"unix:///var/run/docker.sock")

    def test_native_proof_refuses_nonlocal_or_extra_nodes_and_invalid_status(self):
        arch,machine,runner="linux/arm64","aarch64","ARM64"
        with patch.dict(os.environ,{"DOCKER_HOST":"","DOCKER_CONTEXT":""}):
            for overrides in (
                {"endpoint":"tcp://localhost:2375"},
                {"endpoint":"ssh://remote"},
                {"endpoint":"unix:///tmp/docker.sock"},
                {"endpoint":"unix:///var/run/docker.sock","context_endpoint":"tcp://remote:2375"},
                {"endpoint":"unix:///var/run/docker.sock","extra":"Endpoint: unix:///var/run/docker.sock\nStatus: running\n"},
                {"endpoint":"default","extra":"Endpoint: unix:///var/run/docker.sock\nStatus: running\n"},
                {"endpoint":"unix:///var/run/docker.sock","status":"inactive"},
                {"endpoint":"unix:///var/run/docker.sock","platforms":"linux/amd64"},
            ):
                with self.subTest(overrides=overrides),self.assertRaises(ValueError):
                    native.native_proof(arch,"local",machine,runner,self.proof_executor(arch,**overrides))

    def test_native_proof_requires_matching_host_runner_local_daemon_node(self):
        with patch.dict(os.environ,{"DOCKER_HOST":"","DOCKER_CONTEXT":""}):
            for arch,(machine,runner) in native.NATIVE.items():
                self.assertTrue(native.native_proof(arch,"local",machine,runner,self.proof_executor(arch))["native"])
            for executor,host,runner in [
                (self.proof_executor("linux/arm64"),"x86_64","ARM64"),
                (self.proof_executor("linux/arm64"),"aarch64","X64"),
                (self.proof_executor("linux/arm64",daemon="linux/x86_64"),"aarch64","ARM64"),
                (self.proof_executor("linux/arm64",context="remote"),"aarch64","ARM64"),
                (self.proof_executor("linux/arm64",endpoint="remote"),"aarch64","ARM64"),
                (self.proof_executor("linux/arm64",driver="remote"),"aarch64","ARM64"),
                (self.proof_executor("linux/arm64",extra="Endpoint: remote\nStatus: running\n"),"aarch64","ARM64"),
            ]:
                with self.assertRaises(ValueError):
                    native.native_proof("linux/arm64","local",host,runner,executor)
            with self.assertRaises(ValueError):
                native.native_proof("linux/arm/v7","local","aarch64","ARM64",lambda *args:None)
        with patch.dict(os.environ,{"DOCKER_HOST":"tcp://other:2375"}):
            with self.assertRaises(ValueError):
                native.native_proof("linux/amd64","local","x86_64","X64",self.proof_executor("linux/amd64"))
    def execute_case(self,fixture):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"evidence"
            receipt=native.acceptance("linux/amd64","local",path,fixture.execute,fixture.context,fixture.fetch,fixture.proof,fixture.verify_context)
            self.assertEqual(receipt,json.loads((path/"native-pilot-receipt.json").read_text()))
            self.assertFalse(receipt["publishable"])
            self.assertFalse(any(p.suffix in {".tar",".zip"} for p in path.iterdir()))
            return receipt
    def test_build_once_test_exact_foundations_before_apps_and_cleanup(self):
        f=Fixture(); receipt=self.execute_case(f)
        self.assertEqual(receipt["status"],"native-pilot-pass")
        self.assertEqual([r["name"] for r in receipt["pilots"]],["distroless","go","caddy","node"])
        self.assertTrue(all(r["smoke_passed"] for r in receipt["pilots"]))
        builds=[a for a in f.calls if a[:3]==("docker","buildx","build")]
        self.assertEqual(len(builds),4)
        for command in builds[2:]:
            self.assertIn("BASE_IMAGE=hhf_pilot_distroless",command)
            self.assertIn("GO_IMAGE=hhf_pilot_go",command)
            self.assertIn("hhf_pilot_distroless="+f.contexts["distroless"]["uri"],command)
            self.assertIn("hhf_pilot_go="+f.contexts["go"]["uri"],command)
            self.assertEqual(command[command.index("--platform")+1],"linux/amd64")
            self.assertIn("--load",command)
        for name in ("distroless","go"):
            smoke=next(i for i,c in enumerate(f.calls) if c[:2]==("bash","tests/smoke.sh") and "/"+name+":" in c[2])
            context=f.calls.index(("context",name))
            self.assertLess(smoke,context)
        self.assertFalse(any(c[:2] in (("docker","push"),("docker","login")) for c in f.calls))
        self.assertEqual(f.images,{})
    def test_failed_foundation_blocks_apps(self):
        f=Fixture(fail_smoke="go"); receipt=self.execute_case(f)
        self.assertEqual(receipt["status"],"failed")
        self.assertFalse(receipt["pilots"][-1]["smoke_passed"])
        self.assertEqual(len([a for a in f.calls if a[:3]==("docker","buildx","build")]),2)
        self.assertEqual(f.images,{})
    def test_wrong_base_layer_or_mutated_archive_blocks_app_success(self):
        for fixture in (Fixture(substitute=True),Fixture(mutate=True)):
            receipt=self.execute_case(fixture)
            self.assertEqual(receipt["status"],"failed")
            self.assertFalse(receipt["pilots"][-1]["smoke_passed"])
            self.assertEqual(fixture.images,{})
    def test_real_oci_context_conversion_and_blob_mutation_refusal(self):
        fixture=fixtures.PromotionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        evidence=fixture.evidence/"linux-amd64"
        candidate=native.promotion.read_json(evidence/"candidate.json")
        recipe={"sha":candidate["recipe_sha"],"repository":candidate["recipe_repository"]}
        record={"image_id":candidate["image_id"],"recipe":recipe}
        def execute(*args,**kwargs):
            self.assertEqual(args[:2],("docker","save"))
            shutil.copyfile(evidence/"image.tar",Path(args[3]))
        context=native.make_context(fixture.root,"fixture","test:local",record,"linux/amd64",execute)
        native.verify_context(context,"linux/amd64")
        layout=context["layout"]
        manifest=native.promotion.read_json(layout/"blobs"/"sha256"/context["manifest"][7:])
        layer=layout/"blobs"/"sha256"/manifest["layers"][0]["digest"][7:]
        layer.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            native.verify_context(context,"linux/amd64")
    def test_workflow_is_dispatch_only_pinned_and_uploads_no_candidates(self):
        content=(ROOT/".github/workflows/native-pilot.yml").read_text()
        self.assertIn("workflow_dispatch:",content)
        self.assertIn("runner: ubuntu-24.04-arm",content)
        self.assertIn("runner: ubuntu-24.04",content)
        self.assertIn("pilot-evidence-",content)
        self.assertNotIn("candidate-",content)
        self.assertNotIn("image.tar",content)
        self.assertNotIn("pull_request:",content)
        self.assertNotIn("push:",content)
        for pin in re.findall(r"uses:\s*(\S+)",content):
            self.assertRegex(pin,r"^[\w.-]+/[\w./-]+@[a-f0-9]{40}$")
        for forbidden in (r"\bsecrets\.",r"\bpackages:\s*write",r"\bid-token:\s*write",r"\bwrite-all\b",
                          r"docker\s+(push|login)",r"setup-qemu",r"pull_request_target"):
            self.assertNotRegex(content,forbidden)
