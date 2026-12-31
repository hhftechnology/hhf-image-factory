#!/usr/bin/env python3
"""Independent static rescan of the exact downloaded archives; no candidate code runs."""
import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

spec = importlib.util.spec_from_file_location("hosted", Path(__file__).with_name("hosted-candidate.py"))
hosted = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hosted)
promotion = hosted.promotion
plan, need = promotion.plan, promotion.need
SIGNING = {"issuer":"https://token.actions.githubusercontent.com",
           "identity":"https://github.com/hhftechnology/hhf-image-factory/.github/workflows/promote.yml@refs/heads/main",
           "workflow":"promote.yml", "ref":"refs/heads/main", "environment":"production-promotion"}

def validate_bundle(bundle, entry, now):
    need(bundle.is_dir() and not bundle.is_symlink(), "missing hosted candidate bundle")
    receipt = promotion.read_json(bundle/"hosted-receipt.json")
    layout = bundle/"oci"
    oci = promotion.read_json(layout/"promotion-receipt.json")
    need(receipt.get("schema") == 1 and receipt.get("publishable") is False
         and receipt.get("repository") == hosted.REPO and receipt.get("workflow") == hosted.WORKFLOW
         and receipt.get("target") == entry["id"] and receipt.get("recipe_sha") == entry["sha"]
         and receipt.get("source_commit") == entry["source_commit"]
         and receipt.get("source_sha256") == entry["source_sha256"]
         and hosted.identifier(receipt.get("run_id")) and hosted.identifier(receipt.get("run_attempt"))
         and isinstance(receipt.get("central_sha"), str)
         and hosted.re.fullmatch(plan.SHA, receipt["central_sha"])
         and oci.get("publishable") is False and oci.get("index_sha256") == receipt.get("index_sha256"),
         "hosted/OCI receipt identity differs")
    expected = sorted(entry["platforms"])
    records = receipt.get("artifacts")
    need(isinstance(records,list) and sorted(r.get("platform") for r in records) == expected,
         "hosted receipt architecture set differs")
    need(len({r.get("artifact_id") for r in records})==len(expected), "duplicate artifact identity")
    index=promotion.read_json(layout/"index.json")
    manifests=index.get("manifests",[])
    keys=[]
    for item in manifests:
        p=item["platform"]
        keys.append(p["os"]+"/"+p["architecture"]+("/"+p["variant"] if "variant" in p else ""))
    need(sorted(keys)==expected, "OCI index architecture set differs")
    for record in records:
        platform = record["platform"]
        loc = bundle/"evidence"/promotion.platform_dir(platform)
        candidate, checks = promotion.verify_evidence(loc,entry,platform,now)
        need(record["archive_sha256"] == checks["image.tar"] and record["tested_config"] == candidate["image_id"]
             and record.get("name")==f"candidate-{platform[6:].replace('/','-')}-{receipt['run_id']}-{receipt['run_attempt']}"
             and hosted.identifier(record.get("artifact_id"))
             and hosted.re.fullmatch(promotion.DIGEST,record.get("artifact_sha256","")), "hosted artifact differs")
        promotion.dependency_context(layout,entry["id"],entry["sha"],receipt["index_sha256"],platform)
        r = [x for x in oci["platforms"] if x["platform"] == platform]
        need(len(r) == 1 and r[0]["tested_config"] == candidate["image_id"]
             and r[0]["evidence_sha256"] == checks, "OCI receipt differs from exact tested evidence")
    need(sorted(x["platform"] for x in oci["platforms"]) == expected, "OCI platform set differs")
    # Do not trust mutually rehashed layout/receipt files as proof of what was
    # tested. Derive the canonical OCI index and every manifest directly from
    # the original checksum-bound archives, independently of the supplied layout.
    with tempfile.TemporaryDirectory(prefix="hhf-oci-verify-", dir=bundle.parent) as scratch:
        rebuilt = promotion.assemble(entry, bundle/"evidence", Path(scratch)/"canonical", now)
        need(rebuilt == oci and rebuilt["index_sha256"] == receipt["index_sha256"],
             "OCI layout differs from canonical assembly of tested archives")
    return receipt

def command(binary, arguments, output, env):
    # No shell, no candidate execution, no registry login. Only archive parsers.
    with output.open("xb") as stream:
        subprocess.run([str(binary), *arguments], stdout=stream, check=True, timeout=900, env=env)

def rescan(bundle, entry, syft, grype, output, now=None, scan=command):
    evaluation_time = now
    now = evaluation_time or datetime.now(timezone.utc)
    receipt = validate_bundle(bundle, entry, now)
    need(not output.exists() and output.parent.is_dir(), "rescan output must be new")
    output.mkdir()
    state = output/"scanner-home"
    state.mkdir()
    env = {"PATH":os.environ.get("PATH","/usr/bin:/bin"), "HOME":str(state), "XDG_CACHE_HOME":str(state/"cache"),
           "GRYPE_MATCH_GOLANG_USING_CPES":"true", "GRYPE_MATCH_DOTNET_USING_CPES":"true",
           "GRYPE_MATCH_JAVASCRIPT_USING_CPES":"true", "GRYPE_MATCH_PYTHON_USING_CPES":"true"}
    results = []
    for record in receipt["artifacts"]:
        platform = record["platform"]
        archive = bundle/"evidence"/promotion.platform_dir(platform)/"image.tar"
        loc = output/promotion.platform_dir(platform)
        loc.mkdir()
        sbom, report = loc/"sbom.syft.json", loc/"grype.json"
        need(promotion.file_hash(archive) == record["archive_sha256"], "archive changed before independent scan")
        scan(syft, ["docker-archive:"+str(archive), "-o","syft-json"], sbom, env)
        scan(grype, ["sbom:"+str(sbom), "--fail-on","high","-o","json"], report, env)
        promotion.check_reports(promotion.read_json(sbom), promotion.read_json(report), record["tested_config"], evaluation_time or datetime.now(timezone.utc))
        need(promotion.file_hash(archive) == record["archive_sha256"], "archive changed during independent scan")
        results.append({"platform":platform, "tested_config":record["tested_config"],
                        "archive_sha256":record["archive_sha256"],"sbom_sha256":promotion.file_hash(sbom),
                        "grype_sha256":promotion.file_hash(report)})
    # Remove only the isolated scanner cache; not part of the signed/verified candidate data.
    import shutil
    shutil.rmtree(state)
    result = {"schema":1,"publishable":False,"signature_verified":False,"required_signing_policy":SIGNING,
              "hosted_receipt_sha256":promotion.file_hash(bundle/"hosted-receipt.json"),
              "index_sha256":receipt["index_sha256"],"platforms":results}
    (output/"rescan-receipt.json").write_bytes(promotion.json_bytes(result)+b"\n")
    return result

def verify_rescan(bundle, entry, output, now):
    hosted_receipt = validate_bundle(bundle,entry,now)
    result = promotion.read_json(output/"rescan-receipt.json")
    need(result.get("schema")==1 and result.get("publishable") is False and result.get("signature_verified") is False
         and result.get("required_signing_policy")==SIGNING
         and result.get("hosted_receipt_sha256")==promotion.file_hash(bundle/"hosted-receipt.json")
         and result.get("index_sha256")==hosted_receipt["index_sha256"], "independent rescan receipt differs")
    records = result["platforms"]
    need(sorted(r["platform"] for r in records)==sorted(entry["platforms"]), "independent rescan platform set differs")
    for record in records:
        platform=record["platform"]
        original=next(r for r in hosted_receipt["artifacts"] if r["platform"]==platform)
        loc=output/promotion.platform_dir(platform)
        sbom, report=loc/"sbom.syft.json", loc/"grype.json"
        need(record["tested_config"]==original["tested_config"] and record["archive_sha256"]==original["archive_sha256"]
             and promotion.file_hash(sbom)==record["sbom_sha256"] and promotion.file_hash(report)==record["grype_sha256"],
             "independent rescan evidence differs")
        promotion.check_reports(promotion.read_json(sbom),promotion.read_json(report),original["tested_config"],now)
    return hosted_receipt

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",required=True)
    parser.add_argument("--sha",required=True)
    parser.add_argument("--bundle",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--syft",required=True,type=Path)
    parser.add_argument("--grype",required=True,type=Path)
    args=parser.parse_args()
    entry=plan.select(args.target,args.sha)
    plan.verify_catalog(entry)
    result=rescan(args.bundle.resolve(),entry,args.syft.resolve(strict=True),args.grype.resolve(strict=True),args.output.resolve())
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as error:
        print(f"Independent rescan refused: {error}",file=sys.stderr)
        sys.exit(1)
