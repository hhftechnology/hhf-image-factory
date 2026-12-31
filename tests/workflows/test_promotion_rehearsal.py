import copy
import gzip
import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("promotion", ROOT / "scripts/promotion-rehearsal.py")
promotion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(promotion)

def digest(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()

def archive(path, members):
    with tarfile.open(path, "w") as f:
        for name, blob in members:
            info = tarfile.TarInfo(name)
            info.size = len(blob)
            f.addfile(info, io.BytesIO(blob))

class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.now = datetime(2026, 12, 30, tzinfo=timezone.utc)
        self.entry = {"id":"fixture/default","repository":"hhftechnology/hhf-image-fixture",
                      "sha":"a"*40,"source_commit":"b"*40,"source_sha256":"sha256:"+"c"*64,
                      "build_args":{"APP_VERSION":"1.0.0"},"test":"tests/smoke.sh",
                      "platforms":["linux/amd64","linux/arm64"]}
        self.create("linux/amd64")
        self.create("linux/arm64")

    def create(self, platform):
        loc = self.evidence / promotion.platform_dir(platform)
        loc.mkdir()
        src = io.BytesIO()
        with tarfile.open(fileobj=src, mode="w") as f:
            b = b"fixture payload"
            t = tarfile.TarInfo("payload")
            t.size = len(b)
            f.addfile(t, io.BytesIO(b))
        raw = src.getvalue()
        config = promotion.json_bytes({"architecture":platform.split("/")[1],"os":"linux",
                                        "config":{"Labels":{"org.opencontainers.image.revision":self.entry["sha"],
                                         "org.opencontainers.image.source":"https://github.com/"+self.entry["repository"]}},
                                        "rootfs":{"type":"layers","diff_ids":[digest(raw)]}})
        manifest = promotion.json_bytes([{"Config":"config.json","Layers":["layer.tar.gz"],"RepoTags":["fixture:local"]}])
        archive(loc/"image.tar",[("config.json",config),("layer.tar.gz",gzip.compress(raw,mtime=0)),("manifest.json",manifest)])
        candidate = {"target":self.entry["id"],"recipe_repository":self.entry["repository"],"recipe_sha":self.entry["sha"],
                     "architecture":platform,"image_id":digest(config),"archive_sha256":promotion.file_hash(loc/"image.tar"),
                     "source_commit":self.entry["source_commit"],"source_sha256":self.entry["source_sha256"],
                     "build_args":self.entry["build_args"],"test":self.entry["test"],"integration_passed":True}
        self.write(loc/"candidate.json", candidate)
        (loc/"test.log").write_text("synthetic unit test evidence; not a real scan\n", encoding="utf-8")
        self.write(loc/"sbom.syft.json", {"artifacts":[{"name":"synthetic-package","version":"1.0.0"}],"source":{"metadata":{"imageID":candidate["image_id"]}},
                                          "descriptor":{"name":"syft","version":"1.58.0"}})
        self.write(loc/"grype.json", {"matches":[],"ignoredMatches":[],"source":{"target":{"imageID":candidate["image_id"]}},
                                      "descriptor":{"name":"grype","version":"0.124.0",
                                                    "configuration":{"fail-on-severity":"high"},"timestamp":self.now.isoformat(),"db":{"status":{"valid":True,"built":(self.now-timedelta(hours=1)).isoformat()}}}})
        self.checksums(loc)

    def write(self,path,value):
        path.write_bytes(promotion.json_bytes(value))

    def checksums(self,loc):
        (loc/"SHA256SUMS").write_text("".join(f"{promotion.file_hash(loc/name)}  {name}\n" for name in sorted(promotion.FILES)),encoding="ascii")

    def fail(self):
        out = self.root/"rejected"
        with self.assertRaises((ValueError, KeyError, OSError, TypeError)):
            promotion.assemble(self.entry,self.evidence,out,self.now)
        self.assertFalse(out.exists())
        self.assertFalse(list(self.root.glob(".oci-rehearsal-*")))

    def test_multi_arch_index_deterministic_and_config_exact(self):
        a = self.root/"oci-a"
        b = self.root/"oci-b"
        ra = promotion.assemble(self.entry,self.evidence,a,self.now)
        rb = promotion.assemble(self.entry,self.evidence,b,self.now)
        self.assertFalse(ra["publishable"])
        self.assertEqual(ra,rb)
        self.assertEqual(digest((a/"index.json").read_bytes()),ra["index_sha256"])
        index = promotion.read_json(a/"index.json")
        self.assertEqual([m["platform"]["architecture"] for m in index["manifests"]],["amd64","arm64"])
        for r in ra["platforms"]:
            path = a/"blobs"/"sha256"/r["tested_config"].split(":")[1]
            self.assertEqual(digest(path.read_bytes()),r["tested_config"])
            m = a/"blobs"/"sha256"/r["manifest"].split(":")[1]
            self.assertEqual(digest(m.read_bytes()),r["manifest"])
            man = promotion.read_json(m)
            for layer in man["layers"]:
                self.assertEqual(layer["digest"],digest((a/"blobs"/"sha256"/layer["digest"].split(":")[1]).read_bytes()))

    def test_dependency_context_bound_to_index_and_native_platform(self):
        out=self.root/"oci-dependency"
        receipt=promotion.assemble(self.entry,self.evidence,out,self.now)
        path=promotion.dependency_context(out,self.entry["id"],self.entry["sha"],receipt["index_sha256"],"linux/amd64")
        self.assertTrue(path.startswith("oci-layout://"))
        self.assertTrue(path.endswith(receipt["platforms"][0]["manifest"]))
        with self.assertRaises(ValueError):
            promotion.dependency_context(out,self.entry["id"],self.entry["sha"],"sha256:"+"f"*64,"linux/amd64")
        with self.assertRaises(ValueError):
            promotion.dependency_context(out,self.entry["id"],self.entry["sha"],receipt["index_sha256"],"linux/arm/v7")
        blob=out/"blobs"/"sha256"/receipt["platforms"][0]["tested_config"][7:]
        blob.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            promotion.dependency_context(out,self.entry["id"],self.entry["sha"],receipt["index_sha256"],"linux/amd64")

    def test_empty_sbom_is_not_a_pass(self):
        loc=self.evidence/"linux-amd64"
        sbom=promotion.read_json(loc/"sbom.syft.json")
        sbom["artifacts"]=[]
        self.write(loc/"sbom.syft.json",sbom)
        self.checksums(loc)
        self.fail()

    def test_quiet_successful_integration_is_accepted(self):
        loc = self.evidence/"linux-amd64"
        (loc/"test.log").write_bytes(b"")
        self.checksums(loc)
        candidate, checks = promotion.verify_evidence(loc,self.entry,"linux/amd64",self.now)
        self.assertTrue(candidate["integration_passed"])
        self.assertEqual(checks["test.log"], hashlib.sha256(b"").hexdigest())
        receipt = promotion.assemble(self.entry,self.evidence,self.root/"quiet-oci",self.now)
        self.assertFalse(receipt["publishable"])
        self.assertEqual(receipt["platforms"][0]["evidence_sha256"]["test.log"], checks["test.log"])

    def test_missing_log_or_failed_integration_still_rejected(self):
        loc = self.evidence/"linux-amd64"
        (loc/"test.log").unlink()
        self.fail()
        (loc/"test.log").write_bytes(b"")
        candidate = promotion.read_json(loc/"candidate.json")
        candidate["integration_passed"] = False
        self.write(loc/"candidate.json",candidate)
        self.checksums(loc)
        self.fail()

    def test_checksum_mutation_rejected(self):
        (self.evidence/"linux-amd64"/"test.log").write_text("tampered")
        self.fail()

    def test_wrong_provenance_even_rehashed_rejected(self):
        loc = self.evidence/"linux-amd64"
        c = promotion.read_json(loc/"candidate.json")
        c["recipe_sha"]="d"*40
        self.write(loc/"candidate.json",c)
        self.checksums(loc)
        self.fail()

    def test_wrong_arch_missing_or_extra(self):
        (self.evidence/"linux-s390x").mkdir()
        self.fail()

    def test_critical_and_stale_scan_refused(self):
        loc=self.evidence/"linux-amd64"
        report=promotion.read_json(loc/"grype.json")
        for severity in ["High","Critical","Unknown"]:
            report["matches"]=[{"vulnerability":{"severity":severity}}]
            self.write(loc/"grype.json",report)
            self.checksums(loc)
            self.fail()
        report["matches"]=[]
        report["descriptor"]["db"]["status"]["built"]=(self.now-timedelta(days=6)).isoformat()
        self.write(loc/"grype.json",report)
        self.checksums(loc)
        self.fail()

    def test_wrong_image_sbom_rejected(self):
        loc=self.evidence/"linux-amd64"
        s=promotion.read_json(loc/"sbom.syft.json")
        s["source"]["metadata"]["imageID"]="sha256:"+"a"*64
        self.write(loc/"sbom.syft.json",s)
        self.checksums(loc)
        self.fail()

    def test_modified_layer_even_rehashed_rejected(self):
        loc=self.evidence/"linux-amd64"
        with tarfile.open(loc/"image.tar") as f:
            members=[(m.name,f.extractfile(m).read()) for m in f]
        members=[(name,gzip.compress(b"changed",mtime=0) if name=="layer.tar.gz" else data) for name,data in members]
        archive(loc/"image.tar",members)
        c=promotion.read_json(loc/"candidate.json")
        c["archive_sha256"]=promotion.file_hash(loc/"image.tar")
        self.write(loc/"candidate.json",c)
        self.checksums(loc)
        self.fail()

    def test_tar_path_escape_rejected_even_rehashed(self):
        loc=self.evidence/"linux-amd64"
        with tarfile.open(loc/"image.tar") as f:
            members=[(m.name,f.extractfile(m).read()) for m in f]
        archive(loc/"image.tar",members+[("../escape",b"x")])
        c=promotion.read_json(loc/"candidate.json")
        c["archive_sha256"]=promotion.file_hash(loc/"image.tar")
        self.write(loc/"candidate.json",c)
        self.checksums(loc)
        self.fail()
        self.assertFalse((self.root/"escape").exists())

    def test_no_overwrite_existing_output(self):
        out=self.root/"existing"
        out.mkdir()
        (out/"marker").write_text("preserve")
        with self.assertRaises(ValueError):
            promotion.assemble(self.entry,self.evidence,out,self.now)
        self.assertEqual((out/"marker").read_text(),"preserve")

if __name__=="__main__":
    unittest.main()
