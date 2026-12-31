import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

MODULE = Path(__file__).resolve().parents[2] / "scripts/released-rescan.py"
spec = importlib.util.spec_from_file_location("released_rescan", MODULE)
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)

D = lambda char: "sha256:" + char * 64
SHA = "a" * 40
NOW = datetime(2026, 12, 31, tzinfo=timezone.utc)

def fixture():
    target = "caddy/default"
    record = {
        "target": target, "version": "2.11.9-hhf.1", "repository": "hhftechnology/hhf-image-caddy",
        "recipe_commit": SHA, "source_commit": "b"*40, "source_sha256": D("c"),
        "index_digest": D("d"), "platforms": [
            {"platform":"linux/amd64", "manifest_digest":D("e"), "config_digest":D("f")},
        ],
    }
    receipt = dict(record, schema=1, status="released", publishable=True,
                   central_sha="1"*40, registry_readback={"ghcr":D("d"),"dockerhub":D("d")},
                   signature={"issuer":rs.ISSUER,"identity":rs.IDENTITY,"subject_digest":D("d"),
                              "attestation_sha256":D("2"),"verified":True})
    catalog = {"schema":1,"images":[{"slug":"caddy","source":"https://github.com/caddyserver/caddy",
                "state":"ready","targets":[{"variant":"default","state":"ready",
                "recipe_repository":"hhftechnology/hhf-image-caddy","dependencies":[]}]},
               {"slug":"dependent","state":"pending","targets":[{"variant":"default","state":"pending","dependencies":[target]}]}]}
    return record, receipt, catalog

class TestLedger(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
    def bind(self, record, receipt):
        data=json.dumps(receipt, sort_keys=True).encode()
        digest=hashlib.sha256(data).hexdigest()
        (self.root / (digest+".json")).write_bytes(data)
        return dict(record, receipt_sha256="sha256:"+digest)
    def test_empty_is_noop(self):
        _,_,catalog=fixture()
        plan=rs.plan({"schema":1,"releases":[]},catalog,self.root)
        self.assertEqual(plan["status"],"no-op")
        self.assertEqual(plan["entries"],[])
        self.assertFalse(plan["can_scan"])
    def test_valid_shape_still_not_cryptographic_proof(self):
        record,receipt,catalog=fixture()
        plan=rs.plan({"schema":1,"releases":[self.bind(record,receipt)]},catalog,self.root)
        self.assertEqual(plan["status"],"hold")
        self.assertFalse(plan["can_scan"])
        self.assertFalse(plan["entries"][0]["trusted_release"])
        self.assertEqual(plan["entries"][0]["affected"],["caddy/default","dependent/default"])
        self.assertEqual(plan["entries"][0]["platforms"][0]["ghcr_ref"],"ghcr.io/hhftechnology/caddy@"+D("e"))
    def test_unsafe_identity_and_receipt(self):
        for key,value in [("target","../x"),("repository","hhftechnology/existing"),("index_digest","latest"),
                          ("version","latest"),("recipe_commit","main")]:
            with self.subTest(key=key):
                record,receipt,catalog=fixture()
                record[key]=value
                with self.assertRaises(ValueError):
                    rs.plan({"schema":1,"releases":[self.bind(record,receipt)]},catalog,self.root)
        for changes in [{"publishable":False},{"registry_readback":{"ghcr":D("d"),"dockerhub":D("9")}},
                        {"signature":{"issuer":"untrusted"}},{"central_sha":"main"},{"status":"rehearsal"}]:
            with self.subTest(changes=changes):
                record,receipt,catalog=fixture();receipt.update(changes)
                with self.assertRaises(ValueError):
                    rs.plan({"schema":1,"releases":[self.bind(record,receipt)]},catalog,self.root)
    def test_duplicate_and_receipt_tamper(self):
        record,receipt,catalog=fixture();entry=self.bind(record,receipt)
        with self.assertRaises(ValueError):rs.plan({"schema":1,"releases":[entry,entry]},catalog,self.root)
        (self.root / (entry["receipt_sha256"][7:]+".json")).write_text("{}")
        with self.assertRaises(ValueError):rs.plan({"schema":1,"releases":[entry]},catalog,self.root)
    def test_duplicate_json_and_size(self):
        p=self.root/"f.json";p.write_text('{"schema":1,"schema":1}')
        with self.assertRaises(ValueError):rs.load_json(p,100)
        p.write_text(" "*101)
        with self.assertRaises(ValueError):rs.load_json(p,100)


    def test_pending_catalog_and_bounded_records_refused(self):
        record, receipt, catalog = fixture()
        item = self.bind(record, receipt)
        with self.assertRaises(ValueError):
            rs.plan({"schema":1,"releases":[item]*(rs.MAX_LEDGER+1)},catalog,self.root)
        catalog["images"][0]["state"]="pending"
        with self.assertRaises(ValueError):
            rs.plan({"schema":1,"releases":[item]},catalog,self.root)

    def test_duplicate_platform_and_wrong_signature_identity(self):
        record,receipt,catalog=fixture()
        record["platforms"].append(copy.deepcopy(record["platforms"][0]))
        with self.assertRaises(ValueError):
            rs.plan({"schema":1,"releases":[self.bind(record,receipt)]},catalog,self.root)
        record,receipt,catalog=fixture()
        receipt["signature"]["identity"]="https://github.com/unrelated/repo/.github/workflows/promote.yml@refs/heads/main"
        with self.assertRaises(ValueError):
            rs.plan({"schema":1,"releases":[self.bind(record,receipt)]},catalog,self.root)

class TestScanEvidence(unittest.TestCase):
    def reports(self):
        identity={"imageID":D("f"),"manifestDigest":D("e")}
        sbom={"artifacts":[{"name":"example"}],"descriptor":{"name":"syft","version":"1.58.0"},
              "source":{"metadata":identity}}
        grype={"matches":[],"ignoredMatches":[],"source":{"target":identity},
               "descriptor":{"name":"grype","version":"0.124.0",
               "timestamp":NOW.isoformat(),"configuration":{"fail-on-severity":"high"},
               "db":{"status":{"valid":True,"built":NOW.isoformat()}}}}
        return sbom,grype
    def assess(self,sbom,grype):
        record,_,_=fixture()
        return rs.assess_evidence(sbom,grype,record["platforms"][0],NOW)
    def test_clean_and_actionable(self):
        sbom,grype=self.reports()
        self.assertEqual(self.assess(sbom,grype)["scan_status"],"no-high-critical-matches")
        grype["matches"]=[{"vulnerability":{"id":"CVE-2026-12345","severity":"High"},"artifact":{"name":"example"}}]
        result=self.assess(sbom,grype)
        self.assertEqual(result["scan_status"],"review-rebuild")
        self.assertEqual(result["findings"][0]["id"],"CVE-2026-12345")
        self.assertEqual(result["findings"][0]["severity"],"High")
    def test_invalid_freshness_and_identity(self):
        for change in ("stale-db","future-db","outage","wrong-config","wrong-manifest","no-artifacts","ignored","unknown"):
            with self.subTest(change=change):
                sbom,grype=self.reports()
                if change=="stale-db":grype["descriptor"]["db"]["status"]["built"]=(NOW-timedelta(days=6)).isoformat()
                if change=="future-db":grype["descriptor"]["db"]["status"]["built"]=(NOW+timedelta(days=1)).isoformat()
                if change=="outage":grype["descriptor"]["db"]["status"]["valid"]=False
                if change=="wrong-config":grype["source"]["target"]["imageID"]=D("9")
                if change=="wrong-manifest":grype["source"]["target"]["manifestDigest"]=D("9")
                if change=="no-artifacts":sbom["artifacts"]=[]
                if change=="ignored":grype["ignoredMatches"]=[{"id":"x"}]
                if change=="unknown":grype["matches"]=[{"vulnerability":{"id":"CVE-2026-12345","severity":"Unknown"},"artifact":{"name":"example"}}]
                if change=="unknown":self.assertEqual(self.assess(sbom,grype)["scan_status"],"review-rebuild")
                else:
                    with self.assertRaises(ValueError):self.assess(sbom,grype)

if __name__=="__main__":
    unittest.main()
