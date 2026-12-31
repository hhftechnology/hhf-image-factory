#!/usr/bin/env python3
"""Owner-authorized, non-publishable hosted native intake for staged source-only recipes."""
import argparse
import copy
import hashlib
import importlib.util
import importlib.machinery
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FACTORY = "hhftechnology/hhf-image-factory"
OWNER = "hhftechnology"
SLUG = r"[a-z0-9][a-z0-9-]{0,62}"
SHA = r"[a-f0-9]{40}"
DIGEST = r"[a-f0-9]{64}"
MAX_FILES = 100
MAX_FILE = 512 * 1024
MAX_RECIPE = 8 * 1024 * 1024
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
MAX_REPORT = 32 * 1024 * 1024
SCANNER_ARCHIVES = {
    "linux/amd64": {"syft": "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8",
                    "grype": "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe"},
    "linux/arm64": {"syft": "3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2",
                    "grype": "aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145"},
}


def module(name, filename):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / "scripts" / filename))
    spec = importlib.util.spec_from_loader(name, loader)
    value = importlib.util.module_from_spec(spec)
    loader.exec_module(value)
    return value


fleet = module("intake_fleet", "fleet-rollout.py")
native = module("intake_native", "native-pilot.py")
scanner = module("intake_scanner", "native-pr-proof.py.template")
scaffold = module("intake_scaffold", "recipe-scaffold.py")
need = fleet.need
exact = fleet.exact


def relpath(path):
    need(isinstance(path, str) and len(path) <= 240 and
         all(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", part) and part not in {".", "..", ".git"}
             for part in path.split("/")), "invalid intake relative path")
    return path


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def owner_context(pr_number, commit, slug):
    need(exact(str(pr_number), r"[1-9][0-9]{0,9}") and exact(commit, SHA) and exact(slug, SLUG),
         "invalid intake PR, commit or canonical slug")
    fields = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": FACTORY,
              "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
              "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER}
    need(all(os.environ.get(k) == value for k, value in fields.items()),
         "intake requires owner-dispatched central main, never a PR trigger")
    central = os.environ.get("GITHUB_SHA")
    need(exact(central, SHA) and subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
         text=True, env=fleet.child_env(), timeout=10).strip() == central, "trusted central checkout differs")
    return central


def review_pr(api, number, commit, slug, central):
    info = api.request("/repos/" + FACTORY)
    need(info["full_name"] == FACTORY and info["owner"]["login"] == OWNER and
         info["default_branch"] == "main" and info["private"] is False and info["fork"] is False,
         "factory identity mismatch")
    branch = api.request("/repos/" + FACTORY + "/branches/main")
    need(branch["commit"]["sha"] == central, "factory main advanced; redispatch exact current gate")
    pr = api.request(f"/repos/{FACTORY}/pulls/{number}")
    need(pr["number"] == number and pr["state"] == "open" and pr["user"]["login"] == OWNER and
         pr["head"]["sha"] == commit and exact(pr["head"]["ref"], r"intake/[a-z0-9][a-z0-9-]{0,80}") and
         pr["head"]["repo"]["id"] == pr["base"]["repo"]["id"] == info["id"] and
         pr["head"]["repo"]["full_name"] == pr["base"]["repo"]["full_name"] == FACTORY and
         pr["base"]["ref"] == "main", "untrusted or stale intake PR")
    count = pr["changed_files"]
    need(type(count) is int and 0 < count <= 500, "intake PR diff exceeds limit")
    names, slugs = set(), set()
    for page in range(1, 6):
        rows = api.request(f"/repos/{FACTORY}/pulls/{number}/files?per_page=100&page={page}")
        need(isinstance(rows, list) and len(rows) <= 100, "invalid intake PR diff")
        for row in rows:
            path = row["filename"]
            parts = relpath(path).split("/")
            need(row["status"] == "added" and len(parts) >= 3 and parts[0] == "intake" and
                 exact(parts[1], SLUG) and path not in names and
                 (len(parts) == 3 and parts[2] in {"manifest.json", "metadata.json", "review.json"} or
                  len(parts) >= 4 and parts[2] == "recipe"), "PR may only add source intake files, never workflow/control changes")
            names.add(path)
            slugs.add(parts[1])
        if len(names) == count:
            break
        need(len(rows) == 100 and len(names) < count, "intake PR diff incomplete")
    need(len(names) == count and 0 < len(slugs) <= 5 and slug in slugs, "invalid intake candidate cohort")
    return {p for p in names if p.startswith("intake/" + slug + "/")}


def tree_files(api, commit, slug, changed):
    _, tree = fleet.repo_tree(api, FACTORY, commit)
    prefix = "intake/" + slug + "/"
    selected = {p: v for p, v in tree.items() if p.startswith(prefix) and v[1] != "tree"}
    need(set(selected) == changed and 4 <= len(selected) <= MAX_FILES + 3, "staged files differ from exact PR diff")
    for path, (mode, kind, blob) in selected.items():
        relpath(path)
        need(mode in {"100644", "100755"} and kind == "blob" and exact(blob, SHA),
             "intake may contain only regular tracked Git blobs")
        if path in {prefix + "manifest.json", prefix + "metadata.json", prefix + "review.json"}:
            need(mode == "100644", "intake control records must be nonexecutable")
    return selected


def download(commit):
    endpoint = f"https://codeload.github.com/{FACTORY}/tar.gz/{commit}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), fleet.NoRedirect())
    req = urllib.request.Request(endpoint, headers={"User-Agent": "HHF-native-intake/1", "Accept-Encoding": "identity"})
    with opener.open(req, timeout=60) as response:
        length = response.headers.get("Content-Length")
        need(length is None or int(length) <= MAX_ARCHIVE, "intake archive exceeds limit")
        data = response.read(MAX_ARCHIVE + 1)
    need(0 < len(data) <= MAX_ARCHIVE, "intake archive exceeds limit")
    return data


def archive_files(data, commit, selected, slug):
    need(len(data) <= MAX_ARCHIVE, "intake archive exceeds limit")
    base = "hhf-image-factory-" + commit + "/"
    prefix = "intake/" + slug + "/"
    result, expanded, count, source_bytes = {}, 0, 0, 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as archive:
        for member in archive:
            count += 1
            expanded += member.size
            need(count <= 10000 and expanded <= MAX_EXPANDED and member.size >= 0, "expanded archive exceeds limit")
            if member.name == base.rstrip("/"):
                continue
            need(member.name.startswith(base), "unexpected archive root")
            path = member.name.removeprefix(base)
            if not path.startswith(prefix) or member.isdir():
                continue
            need(path in selected and path not in result and member.isfile() and member.size <= MAX_FILE,
                 "missing, nonregular or oversized selected archive file")
            mode, _, blob = selected[path]
            need(bool(member.mode & 0o111) == (mode == "100755"), "archive executable mode differs from Git")
            stream = archive.extractfile(member)
            need(stream is not None, "archive member unreadable")
            with stream:
                contents = stream.read(MAX_FILE + 1)
            need(len(contents) == member.size and fleet.blob_sha(contents) == blob,
                 "archive member differs from exact tracked Git blob")
            need(b"\0" not in contents, "binary files not admitted to source-only intake")
            contents.decode("utf-8", "strict")
            need(not re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", contents), "private key material refused")
            source_bytes += len(contents)
            need(source_bytes <= MAX_RECIPE, "recipe source bytes exceed limit")
            result[path] = contents
    need(set(result) == set(selected), "selected archive is incomplete")
    return result


def validate_recipe(slug, raw, selected, catalog):
    prefix = "intake/" + slug + "/"
    manifest = fleet.decode(raw[prefix + "manifest.json"])
    metadata_bytes = raw[prefix + "metadata.json"]
    review_bytes = raw[prefix + "review.json"]
    fleet.fields(manifest, "schema slug distribution_name original_recipe_commit metadata_sha256 review_sha256 files")
    need(manifest["schema"] == 1 and manifest["slug"] == slug and exact(manifest["original_recipe_commit"], SHA) and
         manifest["metadata_sha256"] == sha256(metadata_bytes) and manifest["review_sha256"] == sha256(review_bytes),
         "intake manifest identity or metadata evidence hash differs")
    names = scaffold.rescan.distribution_names(catalog)
    need(slug in names and manifest["distribution_name"] == names[slug] and names[slug] != "factory",
         "canonical or distribution alias not authorized")
    image = [i for i in catalog["images"] if i["slug"] == slug]
    need(len(image) == 1 and image[0]["state"] != "blocked" and
         not any(t.get("recipe_commit") for t in image[0].get("targets", [])),
         "blocked or already registered recipe is not eligible for source-only intake")
    meta, review = fleet.decode(metadata_bytes), fleet.decode(review_bytes)
    fleet.fields(review, "schema source verification_method signature_evidence_sha256 notice_paths")
    need(review["schema"] == 1 and review["source"] == meta["source"] and
         review["verification_method"] in {"signed-git-commit", "gpg-release-signature", "signed-checksum", "sigstore-attestation"} and
         isinstance(review["signature_evidence_sha256"], list) and 0 < len(review["signature_evidence_sha256"]) <= 20 and
         all(exact(h, DIGEST) for h in review["signature_evidence_sha256"]),
         "source review must bind exact independently verified signature evidence")
    need(meta["slug"] == slug and (not image[0].get("source") or image[0]["source"] == meta["source"]["url"]) and
         len(meta["variants"]) == 1, "unknown or multiple recipe variants/source mismatch")
    variant = meta["variants"][0]
    need(variant["name"] == "default" and set(variant["platforms"]) == set(native.NATIVE) and
         variant["dependencies"] == [] and variant["dockerfile"] in {"Dockerfile", "arch.dockerfile"},
         "intake supports self-contained native amd64 and arm64 default recipe only")
    # Temporary pending-only overlay for deterministic documentation; no central registration.
    overlay = copy.deepcopy(catalog)
    pending = next(i for i in overlay["images"] if i["slug"] == slug)
    known = pending.get("targets", [])
    need(not known or len(known) == 1 and known[0]["variant"] == "default" and
         known[0]["state"] != "blocked" and (not known[0].get("version") or known[0]["version"] == variant["version"]) and
         (not known[0].get("source_commit") or known[0]["source_commit"] == meta["source"]["revision"]) and
         (not known[0].get("source_sha256") or known[0]["source_sha256"] ==
          (meta["source"].get("source_archive", {}).get("digest") or
           (meta["source"]["digest"] if meta["source"]["artifact"] == "source-built" else None))) and
         set(known[0].get("platforms", [])) == set(native.NATIVE) and not known[0].get("dependencies"),
         "staged metadata contradicts reviewed target")
    target = {"variant": "default", "state": "pending", "recipe_repository": f"{OWNER}/hhf-image-{names[slug]}",
              "version": variant["version"], "recipe_commit": meta["recipe_commit"], "platforms": variant["platforms"],
              "dependencies": [], "source_commit": meta["source"]["revision"]}
    if meta["source"].get("source_archive"):
        target["source_sha256"] = meta["source"]["source_archive"]["digest"]
    pending["targets"] = [target]
    docs = scaffold.generate(meta, overlay)
    recipe = {k.removeprefix(prefix + "recipe/"): data for k, data in raw.items() if k.startswith(prefix + "recipe/")}
    need(isinstance(manifest["files"], dict) and 0 < len(recipe) <= MAX_FILES and set(recipe) == set(manifest["files"]),
         "recipe file manifest incomplete")
    folded = set()
    for path, data in recipe.items():
        relpath(path)
        basename = path.rsplit("/", 1)[-1].lower()
        need(basename not in {".env", ".netrc", ".npmrc", "id_rsa", "id_ed25519", "credentials.json"} and
             (not basename.startswith(".env.") or basename in {".env.example", ".env.sample", ".env.template"}),
             "possible credential file refused from source intake")
        need(path.lower() not in folded, "case-colliding recipe paths")
        folded.add(path.lower())
        entry = manifest["files"][path]
        fleet.fields(entry, "mode sha256")
        need(entry["mode"] == selected[prefix + "recipe/" + path][0] and entry["sha256"] == sha256(data),
             "recipe file mode/hash differs")
    need(all(name in recipe and recipe[name] == data.encode("utf-8") for name, data in docs.items()) and
         ("compose.yml" in recipe) == ("compose.yml" in docs), "generated recipe documents differ")
    notices = review["notice_paths"]
    need(isinstance(notices, list) and 0 < len(notices) <= 30 and len(notices) == len(set(notices)) and
         {"LICENSE", "PROVENANCE.md"} <= set(notices) <= set(recipe), "required reviewed license/provenance files missing")
    for protected in scaffold.protected_licenses(meta):
        path = protected["path"]
        need(path in notices and protected["sha256"] == "sha256:" + sha256(recipe[path]), "protected license bytes differ")
    dockerfile = variant["dockerfile"]
    need(dockerfile in recipe and "tests/smoke.sh" in recipe, "missing reviewed build/runtime test")
    # Only reviewed source; reject obvious write/privileged modes and mutable external foundations.
    forbidden = rb"(?im)\bdocker\s+(?:buildx\s+)?(?:push|login|imagetools\s+create)\b|--push\b|type=registry\b|push=true\b|\b(?:oras|crane|podman)\s+push\b|\bskopeo\s+copy\b|--privileged\b|--security=insecure\b"
    need(not re.search(forbidden, recipe[dockerfile] + recipe["tests/smoke.sh"]), "unsafe build/test capability")
    stages = set()
    from_count = 0
    for line in recipe[dockerfile].decode().splitlines():
        if not re.match(r"^\s*FROM\s+", line, re.I):
            continue
        from_count += 1
        match = re.fullmatch(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+([A-Za-z0-9_-]+))?\s*", line, re.I)
        need(match is not None, "unsupported FROM syntax")
        base, alias = match.groups()
        need(base == "scratch" or base.lower() in stages or re.fullmatch(r"[A-Za-z0-9._:/-]+@sha256:[a-f0-9]{64}", base),
             "external base must be pinned by immutable OCI digest")
        if alias:
            stages.add(alias.lower())
    need(from_count > 0, "missing reviewed Dockerfile foundation")
    return manifest, meta, review, recipe, dockerfile


def stage(api, number, commit, slug, central, fetch=download):
    changed = review_pr(api, number, commit, slug, central)
    selected = tree_files(api, commit, slug, changed)
    raw = archive_files(fetch(commit), commit, selected, slug)
    catalog = fleet.decode(fleet.control_bytes(ROOT, "catalog/catalog.json", True))
    # Recheck exact same-repo PR identity after immutable source download.
    need(review_pr(api, number, commit, slug, central) == changed, "intake PR changed during source acquisition")
    return (*validate_recipe(slug, raw, selected, catalog), sha256(raw["intake/" + slug + "/manifest.json"]))


def no_docker_credentials():
    home = Path(os.environ["HOME"])
    configured = os.environ.get("DOCKER_CONFIG", "")
    need(not configured or Path(configured).resolve() == (home / ".docker").resolve(), "unexpected Docker credential path")
    config = home / ".docker/config.json"
    if config.is_file():
        info = fleet.decode(config.read_bytes())
        need(not info.get("auths") and not info.get("credsStore") and not info.get("credHelpers"),
             "intake runner must have no registry credentials")


def verified_scanners(scanners, arch, destination):
    """Reverify the immutable scanner archives/executables after candidate runtime."""
    need(scanners.is_dir() and not scanners.is_symlink() and {p.name for p in scanners.iterdir()} == {"syft", "grype"},
         "missing exact scanner binaries")
    destination.mkdir()
    for name, expected in SCANNER_ARCHIVES[arch].items():
        binary, archive = scanners / name, scanners.parent / (name + ".tgz")
        need(binary.is_file() and not binary.is_symlink() and archive.is_file() and not archive.is_symlink() and
             native.promotion.file_hash(archive) == expected, "scanner archive identity changed")
        with tarfile.open(archive, "r:gz") as tar:
            members = [m for m in tar.getmembers() if m.name == name]
            need(len(members) == 1 and members[0].isfile() and 0 < members[0].size <= 256 * 1024 * 1024,
                 "invalid pinned scanner executable")
            stream = tar.extractfile(members[0])
            need(stream is not None, "scanner executable unreadable")
            with stream:
                expected_binary = hashlib.file_digest(stream, "sha256").hexdigest()
        need(native.promotion.file_hash(binary) == expected_binary, "scanner executable changed")
        target = destination / name
        shutil.copyfile(binary, target)
        target.chmod(0o755)
        need(native.promotion.file_hash(target) == expected_binary, "copied scanner executable changed")


def run_intake(number, commit, slug, central, arch, builder, output, scanners,
               stager=stage, executor=native.run, proof=native.native_proof, inspect=native.inspect, scan=scanner.scan_exact_image):
    output.mkdir()
    receipt = {"schema": 1, "publishable": False, "source_only": True, "factory_main": central,
               "intake_pr": number, "intake_commit": commit, "slug": slug, "platform": arch,
               "run_id": os.environ.get("GITHUB_RUN_ID"), "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
               "runtime_passed": False, "scan_passed": False, "status": "hold", "stage": "preflight"}
    tag, image_id = None, None
    try:
        no_docker_credentials()
        manifest, meta, review, recipe, dockerfile, manifest_raw_sha = stager(fleet.GitHub(), number, commit, slug, central)
        receipt.update({"distribution_name": manifest["distribution_name"], "original_recipe_commit": manifest["original_recipe_commit"],
                        "manifest_sha256": manifest_raw_sha,
                        "manifest_canonical_sha256": sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()),
                        "metadata_sha256": manifest["metadata_sha256"], "source_review_sha256": manifest["review_sha256"],
                        "recipe_files": manifest["files"], "source_review_bound_not_certified": True})
        receipt["native_proof"] = proof(arch, builder, executor=executor)
        with tempfile.TemporaryDirectory(prefix="hhf-intake-", dir=output.parent) as directory:
            work = Path(directory)
            source = work / "recipe"
            source.mkdir()
            for path, data in recipe.items():
                dest = source / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                if manifest["files"][path]["mode"] == "100755":
                    dest.chmod(0o755)
            tag = "hhf-staged-native/" + slug + ":" + uuid.uuid4().hex
            receipt["stage"] = "build"
            executor("docker", "buildx", "build", "--builder", builder, "--platform", arch, "--pull", "--load",
                     "--progress", "plain", "--provenance=false", "--sbom=false", "--label",
                     "org.opencontainers.image.source=https://github.com/" + FACTORY, "--label",
                     "org.opencontainers.image.revision=" + commit, "--file", dockerfile, "--tag", tag, ".",
                     cwd=source, log=output / "build.log", timeout=1800)
            identity = {"sha": commit, "repository": FACTORY}
            tested = inspect(tag, arch, identity, executor=executor)
            image_id = tested["image_id"]
            receipt["image_id"] = image_id
            receipt["stage"] = "runtime"
            executor("bash", "tests/smoke.sh", tag, cwd=source, log=output / "smoke.log", timeout=480)
            need(inspect(tag, arch, identity, executor=executor) == tested, "tested image identity changed")
            receipt["runtime_passed"] = True
            receipt["stage"] = "security"
            scan_dir = work / "scan"
            scan_dir.mkdir()
            verified_scanners(scanners, arch, scan_dir / "scanners")
            try:
                scan(tag, receipt, scan_dir)
                receipt["scan_passed"] = True
            finally:
                for name in ("sbom.syft.json", "grype.json"):
                    report = scan_dir / name
                    if report.is_file() and not report.is_symlink() and 0 < report.stat().st_size <= MAX_REPORT:
                        shutil.copyfile(report, output / name)
            need(inspect(tag, arch, identity, executor=executor) == tested, "image changed after scan")
            receipt["stage"] = "complete"
            receipt["status"] = "runtime-and-scan-pass"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError, tarfile.TarError) as error:
        receipt["error_type"] = type(error).__name__
        if type(error) is ValueError:
            receipt["hold_reason"] = str(error)[:300]
        receipt["status"] = "runtime-pass-security-hold" if receipt["runtime_passed"] else "hold"
    finally:
        if tag and image_id:
            try:
                need(executor("docker", "image", "inspect", tag, "--format", "{{.Id}}") == image_id, "cleanup image identity changed")
                executor("docker", "image", "rm", tag)
            except (OSError, ValueError, subprocess.SubprocessError):
                receipt["status"] = "hold"
                receipt["cleanup_hold"] = True
        receipt["evidence_sha256"] = {p.name: native.promotion.file_hash(p) for p in output.iterdir()
                                      if p.is_file() and not p.is_symlink()}
        (output / "intake-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--slug", required=True)
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--platform", choices=tuple(native.NATIVE))
    parser.add_argument("--builder")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--scanners", type=Path)
    args = parser.parse_args()
    central = owner_context(args.pr, args.sha, args.slug)
    if args.validate_only:
        manifest, _, _, _, _, manifest_raw_sha = stage(fleet.GitHub(), args.pr, args.sha, args.slug, central)
        print(json.dumps({"schema": 1, "publishable": False, "status": "reviewed-source-preflight",
                          "intake_commit": args.sha, "slug": args.slug,
                          "manifest_sha256": manifest_raw_sha,
                          "manifest_canonical_sha256": sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())}))
        return 0
    need(args.platform is not None and args.builder and args.output and args.scanners, "native runner inputs required")
    receipt = run_intake(args.pr, args.sha, args.slug, central, args.platform, args.builder,
                         args.output.resolve(), args.scanners.resolve())
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["status"] == "runtime-and-scan-pass" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        print("Native intake refused: " + type(error).__name__, file=sys.stderr)
        sys.exit(1)
