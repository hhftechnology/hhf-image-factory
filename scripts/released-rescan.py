#!/usr/bin/env python3
"""Validate release inventory and scan evidence without authorizing external scans.

No released signed receipt verifier exists yet. Reports remain review-only.
"""
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "https://token.actions.githubusercontent.com"
IDENTITY = "https://github.com/hhftechnology/hhf-image-factory/.github/workflows/promote.yml@refs/heads/main"
DIGEST = r"sha256:[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"
SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"
VERSION = r"[0-9]+(?:\.[0-9]+){2}-hhf\.[1-9][0-9]*"
PLATFORMS = {"linux/amd64", "linux/arm64", "linux/arm/v7"}
MAX_LEDGER = 512
MAX_JSON = 8 << 20
MAX_SCAN = 32 << 20
MAX_FINDINGS = 50000
RECORD_FIELDS = {"target", "version", "repository", "recipe_commit", "source_commit",
                 "source_sha256", "index_digest", "platforms"}
RECEIPT_FIELDS = RECORD_FIELDS | {"schema", "status", "publishable", "central_sha",
                                  "registry_readback", "signature"}
SIG_FIELDS = {"issuer", "identity", "subject_digest", "attestation_sha256", "verified"}

def need(condition, reason):
    if not condition:
        raise ValueError(reason)

def match(value, pattern, max_length=256):
    return isinstance(value, str) and len(value) <= max_length and re.fullmatch(pattern, value) is not None

def fields(value, keys, reason):
    need(isinstance(value, dict) and set(value) == keys, reason)

def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def read_bytes(path, limit):
    need(not path.is_symlink() and path.is_file(), "expected regular nonsymlink evidence file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    need(0 < len(data) <= limit, "evidence file size invalid")
    return data

def reject_nonfinite(_):
    raise ValueError("nonfinite JSON")

def decode(data):
    try:
        return json.loads(data, object_pairs_hook=no_duplicates,
                          parse_constant=reject_nonfinite)
    except (UnicodeError, RecursionError) as error:
        raise ValueError("invalid JSON encoding or depth") from error

def load_json(path, limit=MAX_JSON):
    return decode(read_bytes(path, limit))

def target_id(value):
    if not match(value, SLUG + "/" + SLUG, 127):
        return False
    return all(len(part) <= 63 for part in value.split("/"))

def distribution_names(catalog):
    need(isinstance(catalog, dict) and catalog.get("schema") == 1 and
         isinstance(catalog.get("images"), list) and 0 < len(catalog["images"]) <= 5000,
         "invalid authoritative catalog")
    names = {}
    slugs = set()
    for image in catalog["images"]:
        need(isinstance(image, dict) and match(image.get("slug"), SLUG, 63)
             and image["slug"] not in slugs, "invalid or duplicate canonical slug")
        slugs.add(image["slug"])
    used = set()
    for image in catalog["images"]:
        slug = image["slug"]
        name = image.get("distribution_name", slug)
        need(match(name, SLUG, 63) and name not in used and
             ("distribution_name" not in image or (name not in slugs and "hhf-image-" + name not in slugs and not name.startswith("hhf-image-"))),
             "invalid or colliding distribution name")
        if "distribution_name" in image:
            need(image.get("state") != "ready" and all(t.get("state") != "ready" for t in image.get("targets", [])),
                 "distribution aliases are source-only; release identity gate unavailable")
        for t in image.get("targets", []):
            need(not t.get("recipe_repository") or t["recipe_repository"] == "hhftechnology/hhf-image-" + name,
                 "catalog recipe repository mismatch")
        used.add(name)
        names[slug] = name
    return names


def graph(catalog):
    distribution_names(catalog)
    need(isinstance(catalog, dict) and catalog.get("schema") == 1 and
         isinstance(catalog.get("images"), list) and len(catalog["images"]) <= 5000,
         "invalid authoritative catalog")
    nodes = {}
    for image in catalog["images"]:
        need(isinstance(image, dict) and match(image.get("slug"), SLUG, 63), "invalid catalog image")
        for target in image.get("targets", []):
            item = image["slug"] + "/" + target.get("variant", "")
            need(target_id(item) and item not in nodes and len(nodes) < 20000, "invalid catalog target")
            deps = target.get("dependencies", [])
            need(isinstance(deps, list) and all(target_id(d) for d in deps)
                 and len(set(deps)) == len(deps), "invalid catalog dependencies")
            nodes[item] = (image, target, deps)
    downstream = {item: [] for item in nodes}
    indegree = {}
    for item, (_, _, deps) in nodes.items():
        indegree[item] = len(deps)
        for dep in deps:
            need(dep in nodes, "unknown catalog dependency")
            downstream[dep].append(item)
    import heapq
    ready = [item for item in nodes if indegree[item] == 0]
    heapq.heapify(ready)
    order = []
    while ready:
        item = heapq.heappop(ready)
        order.append(item)
        for child in downstream[item]:
            indegree[child] -= 1
            if indegree[child] == 0:
                heapq.heappush(ready, child)
    need(len(order) == len(nodes), "catalog dependency cycle")
    return nodes, downstream, order

def affected(item, downstream, order):
    seen = set()
    stack = [item]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        stack.extend(downstream[current])
    return [node for node in order if node in seen]

def validate_record(record, nodes):
    fields(record, RECORD_FIELDS | {"receipt_sha256"}, "invalid release ledger fields")
    item = record["target"]
    need(target_id(item) and item in nodes, "release target not in authoritative catalog")
    slug = item.split("/")[0]
    expected_repo = "hhftechnology/hhf-image-" + slug
    image, target, _ = nodes[item]
    need("distribution_name" not in image, "distribution aliases are source-only; release identity gate unavailable")
    need(record["repository"] == expected_repo == target.get("recipe_repository"),
         "release recipe repository does not identify catalog target")
    need(image.get("state") == "ready" and target.get("state") == "ready",
         "release inventory requires an approved catalog target")
    need(match(record["version"], VERSION, 128), "invalid immutable HHF release version")
    need(all(match(record[key], COMMIT) for key in ("recipe_commit", "source_commit")),
         "release requires immutable Git commits")
    need(all(match(record[key], DIGEST) for key in ("source_sha256", "index_digest", "receipt_sha256")),
         "release requires immutable digests")
    platforms = record["platforms"]
    need(isinstance(platforms, list) and 1 <= len(platforms) <= len(PLATFORMS),
         "invalid released platform set")
    seen = set()
    manifests = set()
    for p in platforms:
        fields(p, {"platform", "manifest_digest", "config_digest"}, "invalid platform identity fields")
        need(isinstance(p["platform"], str) and p["platform"] in PLATFORMS and p["platform"] not in seen,
             "invalid or duplicate platform")
        need(match(p["manifest_digest"], DIGEST) and match(p["config_digest"], DIGEST)
             and p["manifest_digest"] not in manifests and p["manifest_digest"] != record["index_digest"],
             "invalid or duplicate platform digest")
        seen.add(p["platform"])
        manifests.add(p["manifest_digest"])
    return slug

def validate_receipt(record, receipts):
    digest = record["receipt_sha256"][7:]
    need(not receipts.is_symlink() and receipts.is_dir(), "missing or unsafe release receipt directory")
    path = receipts / (digest + ".json")
    raw = read_bytes(path, MAX_JSON)
    need(hashlib.sha256(raw).hexdigest() == digest, "release receipt checksum mismatch")
    receipt = decode(raw)
    fields(receipt, RECEIPT_FIELDS, "invalid final release receipt fields")
    need(type(receipt["schema"]) is int and receipt["schema"] == 1 and
         receipt["status"] == "released" and receipt["publishable"] is True,
         "rehearsal or unapproved release receipt refused")
    need(all(receipt[k] == record[k] for k in RECORD_FIELDS), "receipt does not bind exact release identity")
    need(match(receipt["central_sha"], COMMIT), "invalid release workflow commit")
    fields(receipt["registry_readback"], {"ghcr", "dockerhub"}, "missing registry readback")
    need(all(value == record["index_digest"] for value in receipt["registry_readback"].values()),
         "registry index readback mismatch")
    signature = receipt["signature"]
    fields(signature, SIG_FIELDS, "missing signature evidence")
    need(signature["issuer"] == ISSUER and signature["identity"] == IDENTITY and
         signature["subject_digest"] == record["index_digest"] and
         match(signature["attestation_sha256"], DIGEST) and signature["verified"] is True,
         "receipt signature claim does not match release policy")
    # Shape and hash verification is deliberately not cryptographic verification.
    # No signed production release exists; the live verification contract is not established.
    return receipt

def plan(ledger, catalog, receipts):
    fields(ledger, {"schema", "releases"}, "invalid ledger schema")
    need(type(ledger["schema"]) is int and ledger["schema"] == 1
         and isinstance(ledger["releases"], list) and len(ledger["releases"]) <= MAX_LEDGER,
         "invalid or oversized release ledger")
    nodes, downstream, order = graph(catalog)
    entries = []
    seen = set()
    indexes = set()
    for record in ledger["releases"]:
        slug = validate_record(record, nodes)
        key = (record["target"], record["version"])
        need(key not in seen and record["index_digest"] not in indexes, "duplicate release or index digest")
        seen.add(key)
        indexes.add(record["index_digest"])
        validate_receipt(record, receipts)
        platforms = []
        for p in sorted(record["platforms"], key=lambda x: x["platform"]):
            platforms.append(dict(p, ghcr_ref=f"ghcr.io/hhftechnology/{slug}@{p['manifest_digest']}",
                                  dockerhub_ref=f"docker.io/hhftechnology/{slug}@{p['manifest_digest']}"))
        entries.append({"target":record["target"],"version":record["version"],
                        "index_digest":record["index_digest"],"receipt_sha256":record["receipt_sha256"],
                        "platforms":platforms,"affected":affected(record["target"],downstream,order),
                        "trusted_release":False,"status":"hold",
                        "reason":"Live signing and registry identity verification unavailable; no external scan authorized"})
    entries.sort(key=lambda e:(e["target"],e["version"]))
    return {"schema":1,"dry_run":True,"publishable":False,"can_scan":False,
            "status":"hold" if entries else "no-op","entries":entries}

def time_check(value, now, age, reason):
    need(isinstance(value, str) and len(value) <= 80, reason)
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(reason) from error
    need(stamp.tzinfo is not None and now-age <= stamp <= now+timedelta(minutes=5), reason)

def object_at(value, key):
    need(isinstance(value, dict) and isinstance(value.get(key), dict), "missing scanner evidence structure")
    return value[key]

def verify_identity(identity, platform):
    need(identity.get("imageID") == platform["config_digest"], "scanner image config mismatch")
    need(identity.get("manifestDigest") == platform["manifest_digest"], "scanner manifest mismatch")

def assess_evidence(sbom, report, platform, now):
    need(isinstance(sbom, dict) and isinstance(sbom.get("artifacts"), list)
         and 0 < len(sbom["artifacts"]) <= MAX_FINDINGS, "empty or invalid SBOM")
    syft = object_at(sbom, "descriptor")
    grype = object_at(report, "descriptor")
    need(syft.get("name") == "syft" and syft.get("version") == "1.58.0"
         and grype.get("name") == "grype" and grype.get("version") == "0.124.0",
         "unexpected scanner tool version")
    verify_identity(object_at(object_at(sbom, "source"),"metadata"),platform)
    verify_identity(object_at(object_at(report, "source"),"target"),platform)
    need(object_at(grype,"configuration").get("fail-on-severity") == "high", "scanner policy mismatch")
    db = object_at(object_at(grype,"db"),"status")
    need(db.get("valid") is True, "scanner database invalid or unavailable")
    time_check(db.get("built"),now,timedelta(days=5),"stale or future-dated vulnerability database")
    time_check(grype.get("timestamp"),now,timedelta(days=1),"stale or future-dated scan")
    need(isinstance(report.get("ignoredMatches"),list) and not report["ignoredMatches"],
         "ignored vulnerability matches require review")
    matches = report.get("matches")
    need(isinstance(matches,list) and len(matches)<=MAX_FINDINGS,"invalid vulnerability match count")
    findings = set()
    for m in matches:
        advisory=object_at(m,"vulnerability")
        severity=advisory.get("severity")
        need(severity in {"Negligible","Low","Medium","High","Critical","Unknown"},"invalid vulnerability severity")
        ident=advisory.get("id")
        package=object_at(m,"artifact").get("name")
        need(match(ident,r"[A-Za-z0-9_.:-]+",128) and isinstance(package,str) and
             0<len(package)<=256 and package.isprintable(),"invalid vulnerability finding")
        if severity in {"High","Critical","Unknown"}:
            findings.add((severity,ident,package))
    result=[{"severity":s,"id":i,"package":p} for s,i,p in sorted(findings)]
    return {"scan_status":"review-rebuild" if result else "no-high-critical-matches",
            "findings":result,"trusted_release":False,"publishable":False,
            "database_built":db["built"],"scan_timestamp":grype["timestamp"]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("plan","assess"))
    parser.add_argument("--ledger",type=Path,default=ROOT/"catalog/released-ledger.json")
    parser.add_argument("--catalog",type=Path,default=ROOT/"catalog/catalog.json")
    parser.add_argument("--receipts",type=Path,default=ROOT/"catalog/release-receipts")
    parser.add_argument("--target")
    parser.add_argument("--version")
    parser.add_argument("--platform")
    parser.add_argument("--sbom",type=Path)
    parser.add_argument("--grype",type=Path)
    args=parser.parse_args()
    result=plan(load_json(args.ledger),load_json(args.catalog),args.receipts)
    if args.command=="assess":
        selected=[e for e in result["entries"] if e["target"]==args.target and e["version"]==args.version]
        need(len(selected)==1 and args.sbom is not None and args.grype is not None,"assessment requires one ledger release and both reports")
        selected_platforms=[p for p in selected[0]["platforms"] if p["platform"]==args.platform]
        need(len(selected_platforms)==1,"assessment requires exact released platform")
        sbom_raw=read_bytes(args.sbom,MAX_SCAN);grype_raw=read_bytes(args.grype,MAX_SCAN)
        assessment=assess_evidence(decode(sbom_raw),decode(grype_raw),selected_platforms[0],datetime.now(timezone.utc))
        assessment.update({"schema":1,"dry_run":True,"target":args.target,"version":args.version,
                           "platform":args.platform,"affected":selected[0]["affected"],
                           "sbom_sha256":"sha256:"+hashlib.sha256(sbom_raw).hexdigest(),
                           "grype_sha256":"sha256:"+hashlib.sha256(grype_raw).hexdigest(),
                           "status":"hold","reason":"Offline evidence only; production release trust not verified"})
        result=assessment
    print(json.dumps(result,indent=2,sort_keys=True))

if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as error:
        print(f"Released digest review refused: {error}",file=sys.stderr)
        raise SystemExit(1) from error
