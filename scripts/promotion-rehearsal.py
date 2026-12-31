#!/usr/bin/env python3
"""Create a non-publishable OCI layout from the exact tested candidate archives.

This is a local evidence rehearsal, not a registry writer or a signature verifier.
Production promotion additionally requires trusted Actions run/artifact provenance
and an independent current scan on a protected release runner.
"""
import argparse
import gzip
import hashlib
import importlib.util
import json
import re
import shutil
import sys
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

spec = importlib.util.spec_from_file_location("workflow_plan", Path(__file__).with_name("workflow-plan.py"))
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)

FILES = {"image.tar", "candidate.json", "test.log", "sbom.syft.json", "grype.json"}
MAX_ARCHIVE = 16 * 1024**3
MAX_JSON = 128 * 1024**2
MAX_LAYER = 8 * 1024**3
DIGEST = r"sha256:[a-f0-9]{64}"
OCI = "application/vnd.oci.image."
CANDIDATE_FIELDS = {"target", "recipe_repository", "recipe_sha", "architecture", "image_id",
                    "archive_sha256", "source_commit", "source_sha256", "build_args", "test",
                    "integration_passed"}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode()

def json_load(data):
    need(len(data) <= MAX_JSON, "JSON exceeds size limit")
    return json.loads(data, object_pairs_hook=plan.unique_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON number")))

def file_hash(path, maximum=MAX_ARCHIVE):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum,
         f"invalid evidence file: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def read_json(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_JSON,
         f"invalid JSON evidence: {path.name}")
    return json_load(path.read_bytes())

def bounded_hash(stream, maximum):
    hashes = hashlib.sha256()
    length = 0
    while True:
        block = stream.read(1024 * 1024)
        if not block:
            break
        length += len(block)
        need(length <= maximum, "uncompressed layer exceeds limit")
        hashes.update(block)
    return "sha256:" + hashes.hexdigest(), length

def verify_evidence(directory, entry, platform, now):
    need(directory.is_dir() and not directory.is_symlink(), "missing platform evidence")
    names = {file.name for file in directory.iterdir()}
    need(names == FILES | {"SHA256SUMS"}, "unexpected or missing evidence files")
    sums = directory / "SHA256SUMS"
    file_hash(sums, 4096)
    recorded = {}
    for line in sums.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_.-]+)", line)
        need(match is not None, "invalid SHA256SUMS entry")
        expected, name = match.groups()
        need(name in FILES and name not in recorded, "duplicate or unexpected checksum path")
        need(file_hash(directory / name, MAX_ARCHIVE if name == "image.tar" else MAX_JSON) == expected,
             f"checksum mismatch: {name}")
        recorded[name] = expected
    need(set(recorded) == FILES, "incomplete evidence checksums")
    candidate = read_json(directory / "candidate.json")
    need(isinstance(candidate, dict) and set(candidate) == CANDIDATE_FIELDS, "invalid candidate schema")
    expected = {"target": entry["id"], "recipe_repository": entry["repository"], "recipe_sha": entry["sha"],
                "architecture": platform, "archive_sha256": recorded["image.tar"],
                "source_commit": entry["source_commit"], "source_sha256": entry["source_sha256"],
                "build_args": entry["build_args"], "test": entry["test"]}
    need(all(candidate.get(k) == v for k, v in expected.items()), "candidate differs from reviewed target")
    need(candidate["integration_passed"] is True, "candidate integration did not pass")
    need(isinstance(candidate["image_id"], str) and re.fullmatch(DIGEST, candidate["image_id"]),
         "invalid candidate config digest")
    # A successful smoke test may be silent. The log is still required and checksum-verified above.
    sbom = read_json(directory / "sbom.syft.json")
    report = read_json(directory / "grype.json")
    check_reports(sbom, report, candidate["image_id"], now)
    return candidate, recorded

def check_reports(sbom, report, image_id, now):
    need(isinstance(sbom, dict) and isinstance(sbom.get("artifacts"), list)
         and len(sbom["artifacts"]) > 0
         and sbom.get("descriptor", {}).get("name") == "syft"
         and sbom["descriptor"].get("version") == "1.58.0", "invalid Syft evidence")
    need(sbom.get("source", {}).get("metadata", {}).get("imageID") == image_id,
         "SBOM does not identify the tested image")
    need(isinstance(report, dict) and isinstance(report.get("matches"), list)
         and report.get("descriptor", {}).get("name") == "grype"
         and report["descriptor"].get("version") == "0.124.0", "invalid Grype evidence")
    need(report.get("source", {}).get("target", {}).get("imageID") == image_id,
         "Grype report does not identify the tested image")
    need(report["descriptor"].get("configuration", {}).get("fail-on-severity") == "high",
         "scanner severity cutoff differs from reviewed policy")
    need(not report.get("ignoredMatches"), "ignored vulnerability matches require separate approval")
    for match in report["matches"]:
        severity = match.get("vulnerability", {}).get("severity")
        need(severity in {"Negligible", "Low", "Medium"}, "unapproved vulnerability severity")
    database = report["descriptor"].get("db", {})
    status = database.get("status", {})
    need(status.get("valid") is True, "vulnerability database is not valid")
    built = status.get("built")
    need(isinstance(built, str), "missing scanner database build time")
    stamp = datetime.fromisoformat(built.replace("Z", "+00:00"))
    need(stamp.tzinfo is not None and now - timedelta(days=5) <= stamp <= now + timedelta(minutes=5),
         "stale or future-dated vulnerability database")
    scanned = report["descriptor"].get("timestamp")
    need(isinstance(scanned, str), "missing scan timestamp")
    scanned_at = datetime.fromisoformat(scanned.replace("Z", "+00:00"))
    need(scanned_at.tzinfo is not None and now - timedelta(days=1) <= scanned_at <= now + timedelta(minutes=5),
         "stale or future-dated scan")

def tar_members(archive):
    members = {}
    for member in archive:
        name = member.name
        need(len(members) < 10000, "too many archive entries")
        parts = name.rstrip("/").split("/")
        need(len(name) <= 512 and all(re.fullmatch(r"[A-Za-z0-9_.-]+", part)
                                      and part not in {".", ".."} for part in parts),
             "unsafe archive member path")
        need(name not in members and (member.isfile() or member.isdir()) and not member.issparse(),
             "duplicate or non-regular archive entry")
        need(0 <= member.size <= MAX_LAYER, "invalid member size")
        members[name] = member
    return members

def member_file(archive, entries, name):
    need(isinstance(name, str) and name in entries and entries[name].isfile(),
         "missing regular archive member")
    return archive.extractfile(entries[name])

def blob_bytes(layout, data, media):
    digest = hashlib.sha256(data).hexdigest()
    path = layout / "blobs" / "sha256" / digest
    if not path.exists():
        path.write_bytes(data)
    return {"mediaType": media, "size": len(data), "digest": "sha256:" + digest}

def copy_layer(archive, entries, name, expected, layout):
    need(isinstance(expected, str) and re.fullmatch(DIGEST, expected), "invalid rootfs diffID")
    with tempfile.NamedTemporaryFile(dir=layout, delete=False) as tmp:
        with member_file(archive, entries, name) as stream:
            shutil.copyfileobj(stream, tmp, 1024*1024)
        temp = Path(tmp.name)
    try:
        size = temp.stat().st_size
        need(size > 0 and size <= MAX_LAYER, "invalid layer size")
        raw = file_hash(temp, MAX_LAYER)
        with temp.open("rb") as fp:
            compressed = fp.read(2) == b"\x1f\x8b"
        opener = gzip.open if compressed else open
        with opener(temp, "rb") as fp:
            actual, _ = bounded_hash(fp, MAX_LAYER)
        need(actual == expected, "layer bytes do not match tested config diffID")
        dest = layout / "blobs" / "sha256" / raw
        if dest.exists():
            need(file_hash(dest, MAX_LAYER) == raw, "existing blob digest mismatch")
        else:
            temp.rename(dest)
        return {"mediaType": OCI + ("layer.v1.tar+gzip" if compressed else "layer.v1.tar"),
                "size": size, "digest": "sha256:" + raw}
    finally:
        if temp.exists():
            temp.unlink()

def convert_archive(path, candidate, platform, layout):
    need(file_hash(path) == candidate["archive_sha256"], "archive changed after evidence verification")
    with tarfile.open(path, mode="r:") as archive:
        entries = tar_members(archive)
        with member_file(archive, entries, "manifest.json") as fp:
            manifest = json_load(fp.read(MAX_JSON + 1))
        need(isinstance(manifest, list) and len(manifest) == 1, "archive must contain one image")
        one = manifest[0]
        need(isinstance(one, dict) and isinstance(one.get("Layers"), list)
             and 0 < len(one["Layers"]) <= 128, "invalid image manifest")
        with member_file(archive, entries, one.get("Config")) as fp:
            config = fp.read(4*1024*1024 + 1)
        need(len(config) <= 4*1024*1024, "oversize config")
        cfg_desc = blob_bytes(layout, config, OCI + "config.v1+json")
        need(cfg_desc["digest"] == candidate["image_id"], "image config bytes differ from tested identity")
        cfg = json_load(config)
        parts = platform.split("/")
        need(len(parts) in {2,3} and parts[0] == cfg.get("os") and parts[1] == cfg.get("architecture"),
             "image architecture mismatch")
        variant = cfg.get("variant")
        if len(parts) == 3:
            need(variant == parts[2], "image variant mismatch")
        elif parts[1] == "arm64":
            need(variant in {None,"v8"}, "unexpected ARM64 variant")
        else:
            need(variant is None, "unexpected architecture variant")
        labels = cfg.get("config", {}).get("Labels", {})
        need(labels.get("org.opencontainers.image.revision") == candidate["recipe_sha"]
             and labels.get("org.opencontainers.image.source") == "https://github.com/" + candidate["recipe_repository"],
             "image provenance labels differ")
        rootfs = cfg.get("rootfs", {})
        diffids = rootfs.get("diff_ids")
        need(rootfs.get("type") == "layers" and isinstance(diffids, list)
             and len(diffids) == len(one["Layers"]), "layer config mismatch")
        layers = [copy_layer(archive, entries, n, d, layout) for n, d in zip(one["Layers"], diffids)]
        desc = blob_bytes(layout, json_bytes({"schemaVersion":2, "mediaType":OCI+"manifest.v1+json",
                                               "config":cfg_desc,"layers":layers}), OCI+"manifest.v1+json")
        desc["platform"] = {"os":parts[0],"architecture":parts[1]}
        if len(parts) == 3:
            desc["platform"]["variant"] = parts[2]
        return desc

def platform_dir(platform):
    return platform.replace("/", "-")

def assemble(entry, evidence, output, now=None):
    now = now or datetime.now(timezone.utc)
    need(not output.exists() and not output.is_symlink() and output.parent.is_dir(), "output must be new")
    need(evidence.is_dir() and not evidence.is_symlink(), "invalid evidence root")
    platforms = sorted(entry["platforms"])
    need(bool(platforms) and len(platforms) == len(set(platforms)), "invalid platform set")
    need({f.name for f in evidence.iterdir()} == {platform_dir(p) for p in platforms},
         "missing or extra platform evidence")
    if output.resolve().is_relative_to(evidence.resolve()):
        raise ValueError("output cannot reside inside evidence")
    stage = Path(tempfile.mkdtemp(prefix=".oci-rehearsal-", dir=output.parent))
    try:
        (stage/"blobs"/"sha256").mkdir(parents=True)
        manifests = []
        receipts = []
        for platform in platforms:
            directory = evidence / platform_dir(platform)
            candidate, checks = verify_evidence(directory, entry, platform, now)
            desc = convert_archive(directory/"image.tar", candidate, platform, stage)
            need(file_hash(directory/"image.tar") == checks["image.tar"], "archive mutated during conversion")
            manifests.append(desc)
            receipts.append({"platform":platform, "tested_config":candidate["image_id"],
                             "manifest":desc["digest"], "evidence_sha256":checks})
        index = json_bytes({"schemaVersion":2,"mediaType":OCI+"index.v1+json","manifests":manifests})
        (stage/"index.json").write_bytes(index)
        (stage/"oci-layout").write_bytes(json_bytes({"imageLayoutVersion":"1.0.0"}))
        receipt = {"schema":1,"publishable":False,"target":entry["id"],"recipe_commit":entry["sha"],
                   "index_sha256":"sha256:"+hashlib.sha256(index).hexdigest(),"platforms":receipts}
        (stage/"promotion-receipt.json").write_bytes(json_bytes(receipt)+b"\n")
        output.mkdir()
        try:
            for member in ("blobs", "index.json", "oci-layout", "promotion-receipt.json"):
                (stage/member).rename(output/member)
        except BaseException:
            shutil.rmtree(output)
            raise
        return receipt
    finally:
        if stage.exists():
            shutil.rmtree(stage)

def dependency_context(layout, target, recipe_sha, index_digest, platform):
    """Resolve a local verified candidate to a native platform OCI build context.

    The expected index digest must come from the trusted predecessor assembly;
    a user-selected receipt alone is not an authority.
    """
    need(layout.is_dir() and not layout.is_symlink(), "invalid dependency layout")
    need(all(d.is_dir() and not d.is_symlink() for d in (layout/"blobs",layout/"blobs"/"sha256")), "invalid dependency blob directory")
    need(re.fullmatch(DIGEST,index_digest) is not None, "invalid expected dependency index")
    receipt = read_json(layout/"promotion-receipt.json")
    need(receipt.get("publishable") is False and receipt.get("target") == target
         and receipt.get("recipe_commit") == recipe_sha and receipt.get("index_sha256") == index_digest,
         "dependency receipt identity mismatch")
    need("sha256:"+file_hash(layout/"index.json", MAX_JSON) == index_digest,
         "dependency index digest mismatch")
    index = read_json(layout/"index.json")
    expected = platform.split("/")
    need(len(expected) in {2,3}, "invalid platform")
    def same_platform(v):
        p=v.get("platform",{})
        return p.get("os")==expected[0] and p.get("architecture")==expected[1] and p.get("variant")==(
            expected[2] if len(expected)==3 else None)
    found = [m for m in index["manifests"] if same_platform(m)]
    need(len(found)==1, "dependency platform missing or duplicated")
    record = [m for m in receipt["platforms"] if m.get("platform")==platform]
    need(len(record)==1 and record[0]["manifest"]==found[0]["digest"], "dependency manifest receipt mismatch")
    def checked_blob(desc):
        d=desc.get("digest")
        need(isinstance(d,str) and re.fullmatch(DIGEST,d), "invalid dependency blob digest")
        path=layout/"blobs"/"sha256"/d[7:]
        need(path.is_file() and not path.is_symlink() and path.stat().st_size==desc.get("size")
             and "sha256:"+file_hash(path)==d, "dependency blob digest mismatch")
        return path
    manifest=read_json(checked_blob(found[0]))
    config=read_json(checked_blob(manifest["config"]))
    need(manifest["config"]["digest"]==record[0]["tested_config"], "dependency config receipt mismatch")
    labels=config.get("config",{}).get("Labels",{})
    need(labels.get("org.opencontainers.image.revision")==recipe_sha
         and labels.get("org.opencontainers.image.source")=="https://github.com/hhftechnology/hhf-image-"+target.split("/")[0],
         "dependency recipe identity differs")
    # The config digest alone does not prove actual layer bytes. Recompute
    # every uncompressed diffID whenever verifying an OCI dependency or old
    # mock alias; merely rehashing a changed compressed blob must not pass.
    rootfs=config.get("rootfs",{})
    diffids=rootfs.get("diff_ids")
    layers=manifest["layers"]
    need(rootfs.get("type")=="layers" and isinstance(layers,list) and
         isinstance(diffids,list) and 0<len(layers)==len(diffids)<=128,
         "dependency layer config mismatch")
    for layer, expected_diffid in zip(layers,diffids):
        need(isinstance(expected_diffid,str) and re.fullmatch(DIGEST,expected_diffid),
             "invalid dependency layer diffID")
        raw_path=checked_blob(layer)
        media=layer.get("mediaType")
        need(media in {OCI+"layer.v1.tar+gzip", OCI+"layer.v1.tar"},
             "unsupported dependency layer media type")
        opener=gzip.open if media.endswith("+gzip") else open
        with opener(raw_path,"rb") as stream:
            actual,_=bounded_hash(stream,MAX_LAYER)
        need(actual==expected_diffid,"dependency layer bytes differ from tested config")
    return "oci-layout://"+layout.resolve().as_posix()+"@"+found[0]["digest"]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--evidence", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify-platform", choices=tuple(plan.RUNNERS))
    args = parser.parse_args()
    entry = plan.select(args.target,args.sha)
    plan.verify_catalog(entry)
    if args.verify_platform:
        need(args.verify_platform in entry["platforms"], "unreviewed platform")
        candidate, checks = verify_evidence(args.evidence, entry, args.verify_platform, datetime.now(timezone.utc))
        result = {"publishable": False, "tested_config": candidate["image_id"], "evidence_sha256": checks}
    else:
        result = assemble(entry,args.evidence,args.output)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError) as error:
        print(f"Promotion rehearsal rejected: {error}", file=sys.stderr)
        sys.exit(1)
