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
import stat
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
MAX_IMAGE = 2 * 1024 * 1024 * 1024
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
         info["default_branch"] == "main" and info["private"] is False and info["fork"] is False and
         info["archived"] is False and info["disabled"] is False,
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
                  len(parts) >= 4 and parts[2] == "recipe" or
                  len(parts) == 4 and parts[2] == "evidence"), "PR may only add source intake files, never workflow/control changes")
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
    need(set(selected) == changed and 4 <= len(selected) <= MAX_FILES + 23, "staged files differ from exact PR diff")
    for path, (mode, kind, blob) in selected.items():
        relpath(path)
        need(mode in {"100644", "100755"} and kind == "blob" and exact(blob, SHA),
             "intake may contain only regular tracked Git blobs")
        if path.startswith(prefix + "evidence/") or path in {prefix + "manifest.json", prefix + "metadata.json", prefix + "review.json"}:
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
    fleet.fields(manifest, "schema slug distribution_name original_recipe_commit staged_tree_commit fixture_images metadata_sha256 review_sha256 files")
    need(manifest["schema"] == 1 and manifest["slug"] == slug and exact(manifest["original_recipe_commit"], SHA) and
         exact(manifest["staged_tree_commit"], SHA) and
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
    need(meta["recipe_commit"] == manifest["original_recipe_commit"], "metadata recipe commit differs from manifest")
    need(manifest["fixture_images"] == [], "unsupported fixture contract; separately reviewed adapter required")
    need(meta["compose"] is None and all(e["status"] in {"pending", "hold"} for e in meta["evidence"]),
         "untested intake requires pending/HOLD evidence and no Compose")
    fleet.fields(review, "schema source verification_method signature_evidence notice_paths")
    need(review["schema"] == 1 and review["source"] == meta["source"] and
         review["verification_method"] in {"signed-git-commit", "gpg-release-signature", "signed-checksum", "sigstore-attestation"} and
         isinstance(review["signature_evidence"], list) and 0 < len(review["signature_evidence"]) <= 20,
         "source review must bind exact independently verified signature evidence")
    proofs = set()
    for proof in review["signature_evidence"]:
        fleet.fields(proof, "path sha256")
        path = relpath(proof["path"])
        full = prefix + path
        need(re.fullmatch(r"evidence/[A-Za-z0-9_.-]{1,100}", path) and path not in proofs and
             full in raw and selected[full][0] == "100644" and
             proof["sha256"] == sha256(raw[full]) and bool(raw[full]),
             "signature evidence missing or differs from reviewed bytes")
        proofs.add(path)
    need(proofs == {p.removeprefix(prefix) for p in raw if p.startswith(prefix + "evidence/")},
         "unbound signature evidence")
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
    validate_build(recipe[dockerfile], meta["source"])
    return manifest, meta, review, recipe, dockerfile


def validate_build(data, source):
    # Deliberately narrow Dockerfile subset. No alternative frontend, dynamic stage,
    # remote context/mount, or mutable RUN fetch. Reviewed local shell code is trusted.
    lines = data.decode().splitlines()
    need(not any(re.match(r"^\s*#\s*(syntax|escape|check)\s*=", line, re.I) for line in lines),
         "unsupported Dockerfile parser directive")
    instructions, pending = [], ""
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        pending += line.strip().rstrip("\\") + " "
        if not line.rstrip().endswith("\\"):
            instructions.append(pending.strip())
            pending = ""
    need(not pending, "incomplete Dockerfile instruction")
    stages, foundations, archives = [], set(), set()
    allowed_archives = set()
    if source.get("source_archive"):
        allowed_archives.add((source["source_archive"]["url"], source["source_archive"]["digest"]))
    if source["artifact"] == "source-built" and source.get("digest") and source.get("revision"):
        allowed_archives.add(("https://codeload.github.com/" + source["url"].removeprefix("https://github.com/") +
                              "/tar.gz/" + source["revision"], source["digest"]))
    allowed_archives.update((entry["url"], entry["digest"]) for entry in source["archives"])
    def named_stage(value, available):
        # BuildKit resolves FROM and RUN mount sources by stage name, not index.
        return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", value)) and value.lower() in available

    def copy_stage(value):
        # COPY alone supports numeric stage indices. Current stage never qualifies.
        return named_stage(value, stages[:-1]) or bool(re.fullmatch(r"[0-9]+", value)) and int(value) < len(stages) - 1
    for line in instructions:
        need("<<" not in line, "unsupported Dockerfile heredoc")
        command, _, body = line.partition(" ")
        command = command.upper()
        need(command in {"FROM", "ARG", "LABEL", "ENV", "RUN", "COPY", "ADD", "WORKDIR", "USER",
                         "ENTRYPOINT", "CMD", "EXPOSE", "VOLUME", "HEALTHCHECK", "STOPSIGNAL", "SHELL"},
             "unsupported Dockerfile instruction")
        if command == "FROM":
            match = re.fullmatch(r"(?:--platform=(\S+)\s+)?(\S+)(?:\s+AS\s+([A-Za-z][A-Za-z0-9_-]*))?", body, re.I)
            need(match is not None, "unsupported FROM syntax")
            platform, base, alias = match.groups()
            need(platform in {None, "$BUILDPLATFORM", "${BUILDPLATFORM}", "$TARGETPLATFORM", "${TARGETPLATFORM}"},
                 "unsupported explicit build platform")
            if base != "scratch" and not named_stage(base, stages):
                need(re.fullmatch(r"[A-Za-z0-9._:/-]+@sha256:[a-f0-9]{64}", base),
                     "external base must be pinned by immutable OCI digest")
                foundations.add(base.rsplit("@", 1)[1])
            need(alias is None or alias.lower() not in stages, "duplicate local stage")
            stages.append(alias.lower() if alias else "")
        elif command == "COPY":
            for value in re.findall(r"(?:^|\s)--from(?:=|\s+)(\S+)", body):
                need(copy_stage(value), "COPY external/unknown source stage refused")
            need(not re.search(r"--from(?:\s|=)", body) or
                 re.match(r"^(?:--[\w-]+=[^\s]+\s+)*--from=[A-Za-z0-9_-]+\s+", body),
                 "unsupported COPY source syntax")
        elif command == "RUN":
            need(not re.search(r"--(?:network|security|device)(?:=|\s|$)", body),
                 "RUN entitlement override refused")
            for mount in re.findall(r"(?:^|\s)--mount=(\S+)", body):
                fields = dict(item.split("=", 1) for item in mount.split(",") if "=" in item)
                need(not any(c in mount for c in ("\'", '"', "$")), "unsupported dynamic or quoted mount")
                need(fields.get("type", "bind") in {"bind", "cache", "tmpfs"} and
                     ("from" not in fields or named_stage(fields["from"], stages[:-1])), "unsupported RUN mount")
            need(not re.search(r"--mount\s", body), "unsupported RUN mount syntax")
        elif command == "ADD":
            # Local ADD is unnecessary here: use COPY. Remote sources must be exact literal
            # checksum-verified official archive downloads performed by trusted BuildKit.
            match = re.fullmatch(r"--checksum=(sha256:[a-f0-9]{64})\s+(https://[^\s]+)\s+(/[A-Za-z0-9_./-]+)", body)
            need(match is not None and (match[2], match[1]) in allowed_archives,
                 "ADD requires exact approved source archive URL and checksum")
            archives.add((match[2], match[1]))
    need(stages, "missing reviewed Dockerfile foundation")
    if source["artifact"] == "official-base-derived":
        need(source["digest"] in foundations, "reviewed OCI source not used in executable FROM")
    else:
        need(bool(allowed_archives) and archives == allowed_archives,
             "reviewed archive source not used in executable checksum ADD")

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


EVIDENCE = {"build.log", "smoke.log", "sbom.syft.json", "grype.json"}


def safe_read(path):
    need(not path.is_symlink() and all(not p.is_symlink() for p in path.parents), "unsafe evidence path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_REPORT and info.st_nlink == 1, "invalid evidence file")
        data = stream.read(MAX_REPORT + 1)
        need(len(data) == info.st_size and len(data) <= MAX_REPORT and b"\0" not in data,
             "invalid evidence bytes")
    need(not re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", data), "private key material refused")
    data.decode("utf-8", "strict")
    if path.suffix == ".json":
        need(isinstance(json.loads(data, object_pairs_hook=fleet.pairs), dict), "invalid evidence JSON")
    return data


def verify_checkout(central):
    env = fleet.child_env()
    need(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, env=env, timeout=10).strip() == central and
         subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT,
                                 text=True, env=env, timeout=20) == "", "trusted checkout changed")


def secure_run(*args, cwd=None, log=None, timeout=60):
    if log is None:
        return native.run(*args, cwd=cwd, timeout=timeout)
    # Open exclusively; never reopen a candidate-controlled path to truncate.
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        subprocess.run(args, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT,
                       env=fleet.child_env(), timeout=timeout, check=True)
        need(os.fstat(stream.fileno()).st_size <= MAX_REPORT, "candidate log exceeded evidence limit")


def check_evidence(output, number, commit, slug, central, arch):
    verify_checkout(central)
    need(output.is_dir() and not output.is_symlink(), "unsafe evidence directory")
    receipt = fleet.decode(safe_read(output / "intake-receipt.json"))
    need(receipt["schema"] == 1 and receipt["publishable"] is False and receipt["source_only"] is True and
         receipt["factory_main"] == central and receipt["intake_pr"] == number and
         receipt["intake_commit"] == commit and receipt["slug"] == slug and receipt["platform"] == arch and
         receipt["run_id"] == os.environ.get("GITHUB_RUN_ID") and receipt["run_attempt"] == os.environ.get("GITHUB_RUN_ATTEMPT"),
         "evidence receipt identity differs")
    hashes = receipt["evidence_sha256"]
    need(isinstance(hashes, dict) and set(hashes) <= EVIDENCE and
         {p.name for p in output.iterdir()} == set(hashes) | {"intake-receipt.json"},
         "unexpected evidence files")
    need(receipt["status"] in {"hold", "runtime-pass-security-hold", "runtime-and-scan-pass"} and
         type(receipt["runtime_passed"]) is bool and type(receipt["scan_passed"]) is bool and
         (not receipt["runtime_passed"] or {"build.log", "smoke.log"} <= set(hashes)) and
         (not receipt["scan_passed"] or receipt["runtime_passed"] and
          {"sbom.syft.json", "grype.json"} <= set(hashes)) and
         (receipt["status"] != "runtime-and-scan-pass" or receipt["runtime_passed"] and receipt["scan_passed"]),
         "receipt status or required evidence inconsistent")
    if receipt["scan_passed"]:
        need(all(hashes[name] == receipt["scan"][key] for name, key in
                 (("sbom.syft.json", "sbom_sha256"), ("grype.json", "grype_sha256"))),
             "scanner evidence hash differs from proof")
    for name, digest in hashes.items():
        need(sha256(safe_read(output / name)) == digest, "evidence hash differs")
    return receipt



def run_intake(number, commit, slug, central, arch, builder, output, scanners,
               stager=stage, executor=secure_run, proof=native.native_proof, inspect=native.inspect, scan=scanner.scan_exact_image):
    need(not output.exists() and not output.is_symlink(), "evidence output already exists")
    retained, log_hashes = {}, {}
    receipt = {"schema": 1, "publishable": False, "source_only": True, "factory_main": central,
               "intake_pr": number, "intake_commit": commit, "slug": slug, "platform": arch,
               "run_id": os.environ.get("GITHUB_RUN_ID"), "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
               "runtime_passed": False, "scan_passed": False, "status": "hold", "stage": "preflight"}
    scratch = tempfile.TemporaryDirectory(prefix="hhf-intake-evidence-", dir=output.parent)
    transient = Path(scratch.name)
    tag, image_id = None, None
    try:
        no_docker_credentials()
        manifest, meta, review, recipe, dockerfile, manifest_raw_sha = stager(fleet.GitHub(), number, commit, slug, central)
        receipt.update({"distribution_name": manifest["distribution_name"], "original_recipe_commit": manifest["original_recipe_commit"],
                        "staged_tree_commit": manifest["staged_tree_commit"],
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
                     "--network", "none", "--progress", "plain", "--provenance=false", "--sbom=false", "--label",
                     "org.opencontainers.image.source=https://github.com/" + FACTORY, "--label",
                     "org.opencontainers.image.revision=" + commit, "--file", dockerfile, "--tag", tag, ".",
                     cwd=source, log=transient / "build.log", timeout=1800)
            log_hashes["build.log"] = sha256(safe_read(transient / "build.log"))
            identity = {"sha": commit, "repository": FACTORY}
            tested = inspect(tag, arch, identity, executor=executor)
            image_id = tested["image_id"]
            receipt["image_id"] = image_id
            size = executor("docker", "image", "inspect", tag, "--format", "{{.Size}}")
            need(exact(size, r"[1-9][0-9]{0,12}") and int(size) <= MAX_IMAGE, "built local image exceeds size limit")
            receipt["image_size_bytes"] = int(size)
            receipt["stage"] = "runtime"
            executor("bash", "tests/smoke.sh", tag, cwd=source, log=transient / "smoke.log", timeout=480)
            log_hashes["smoke.log"] = sha256(safe_read(transient / "smoke.log"))
            need(inspect(tag, arch, identity, executor=executor) == tested, "tested image identity changed")
            receipt["runtime_passed"] = True
            receipt["stage"] = "security"
            scan_dir = work / "scan"
            scan_dir.mkdir()
            verified_scanners(scanners, arch, scan_dir / "scanners")
            try:
                scan(tag, receipt, scan_dir)
            finally:
                for name in ("sbom.syft.json", "grype.json"):
                    report = scan_dir / name
                    if report.exists() or report.is_symlink():
                        with (transient / name).open("xb") as evidence_file:
                            evidence_file.write(safe_read(report))
            archive = scan_dir / "local-image.tar"
            need(archive.is_file() and 0 < archive.stat().st_size <= MAX_IMAGE + 128 * 1024 * 1024,
                 "local scan archive exceeds limit")
            need(all((transient / name).is_file() and sha256(safe_read(transient / name)) == receipt["scan"][key]
                     for name, key in (("sbom.syft.json", "sbom_sha256"), ("grype.json", "grype_sha256"))),
                 "complete exact scanner evidence not retained")
            need(inspect(tag, arch, identity, executor=executor) == tested, "image changed after scan")
            receipt["scan_passed"] = True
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
        try:
            verify_checkout(central)
            need(not transient.is_symlink() and {p.name for p in transient.iterdir()} <= EVIDENCE,
                 "unexpected candidate evidence files")
            for path in transient.iterdir():
                retained[path.name] = safe_read(path)
            need(all(name in retained and sha256(retained[name]) == digest for name, digest in log_hashes.items()),
                 "runtime log mutated after execution")
            need(not output.exists() and not output.is_symlink(), "candidate modified evidence destination")
            output.mkdir()
            for name, data in retained.items():
                with (output / name).open("xb") as stream:
                    stream.write(data)
            receipt["evidence_sha256"] = {name: sha256(data) for name, data in retained.items()}
            with (output / "intake-receipt.json").open("x", encoding="utf-8") as stream:
                json.dump(receipt, stream, indent=2)
            check_evidence(output, number, commit, slug, central, arch)
            receipt["evidence_ready"] = True
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            receipt.update({"status": "hold", "runtime_passed": False, "scan_passed": False,
                            "evidence_integrity_hold": True})
            # No verified receipt means upload remains disabled; don't follow arbitrary paths.
        finally:
            scratch.cleanup()
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--slug", required=True)
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--check-evidence", action="store_true")
    parser.add_argument("--platform", choices=tuple(native.NATIVE))
    parser.add_argument("--builder")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--scanners", type=Path)
    args = parser.parse_args()
    central = owner_context(args.pr, args.sha, args.slug)
    if args.check_evidence:
        need(args.output is not None and args.platform is not None, "evidence arguments required")
        check_evidence(args.output.absolute(), args.pr, args.sha, args.slug, central, args.platform)
        return 0
    if args.validate_only:
        manifest, _, _, _, _, manifest_raw_sha = stage(fleet.GitHub(), args.pr, args.sha, args.slug, central)
        print(json.dumps({"schema": 1, "publishable": False, "status": "reviewed-source-preflight",
                          "intake_commit": args.sha, "slug": args.slug,
                          "manifest_sha256": manifest_raw_sha,
                          "manifest_canonical_sha256": sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())}))
        return 0
    need(args.platform is not None and args.builder and args.output and args.scanners, "native runner inputs required")
    receipt = run_intake(args.pr, args.sha, args.slug, central, args.platform, args.builder,
                         args.output.absolute(), args.scanners.absolute())
    if receipt.get("evidence_ready") and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            stream.write("evidence_ready=true\n")
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["status"] == "runtime-and-scan-pass" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        print("Native intake refused: " + type(error).__name__, file=sys.stderr)
        sys.exit(1)
