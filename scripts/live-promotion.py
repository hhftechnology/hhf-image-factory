#!/usr/bin/env python3
"""Owner-reviewed central-only promotion. The committed policy is disabled.

The reviewed policy binds an earlier candidate commit (only approval files may
change since it), candidate run, version tag and exact canonical OCI digest.
No release is emitted from a rehearsal or from an unauthenticated receipt.
"""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rescan = load("independent-rescan")
registry = load("registry-publish")
hosted, plan, promotion, need = rescan.hosted, rescan.plan, rescan.promotion, rescan.need
POLICY = ROOT / "catalog/publication-policy.json"
EVIDENCE = ROOT / "catalog/publication-evidence"
REPO = hosted.REPO
OWNER = "hhftechnology"
WORKFLOW = ".github/workflows/promote.yml"
IDENTITY = "https://github.com/" + REPO + "/" + WORKFLOW + "@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://hhf.technology/attestations/container-promotion/v1"
FIELDS = {"target", "recipe_sha", "tag", "candidate_run_id", "candidate_central_sha",
          "index_digest", "recipe_repository_id", "dockerhub_date_registered",
          "ghcr_package_id", "review_sha256"}
REVIEW_FIELDS = {"schema", "target", "recipe_sha", "tag", "candidate_run_id", "candidate_central_sha",
                 "index_digest", "source_commit", "source_sha256", "recipe_repository_id",
                 "dockerhub_date_registered", "ghcr_package_id", "reviewed_at",
                 "license_source_review", "namespace_review", "registry_refusal_proof", "proof_sha256"}


def write_json(path, value):
    with path.open("xb") as output:
        output.write(promotion.json_bytes(value) + b"\n")


def matched(text, pattern):
    return isinstance(text, str) and re.fullmatch(pattern, text) is not None


def proof_path(review_sha, evidence):
    need(matched(review_sha, promotion.DIGEST), "invalid review digest")
    return evidence / (review_sha[7:] + ".json")


def check_policy(doc, target, sha, run_id, tag, entry, evidence, now):
    need(isinstance(doc, dict) and set(doc) == {"schema", "enabled", "releases"}
         and type(doc["schema"]) is int and doc["schema"] == 1 and doc["enabled"] is True,
         "publication disabled by committed policy")
    rows = doc["releases"]
    need(isinstance(rows, list) and 0 < len(rows) <= 135
         and all(isinstance(r, dict) and set(r) == FIELDS for r in rows), "invalid approval records")
    keys = [(r["target"], r["tag"]) for r in rows]
    need(len(set(keys)) == len(rows), "duplicate release authorization")
    selected = [r for r in rows if (r["target"], r["recipe_sha"], r["candidate_run_id"], r["tag"]) ==
                (target, sha, run_id, tag)]
    need(len(selected) == 1, "exact target/recipe/run/tag not owner-approved")
    row = selected[0]
    slug, variant = target.split("/")
    # Current release naming is unambiguous only for the default variant.
    # Future variants require an independently reviewed destination naming policy.
    need(variant == "default" and matched(slug, registry.SLUG), "non-default release destination not authorized")
    platforms = sorted(entry["platforms"])
    need(platforms == ["linux/amd64", "linux/arm64"], "publication requires both native architectures")
    version = entry["build_args"].get("APP_VERSION", "")
    need(matched(version, r"[0-9]+\.[0-9]+\.[0-9]+") and
         matched(tag, re.escape(version) + r"-hhf\.[1-9][0-9]{0,8}"), "invalid version-revision tag")
    need(entry["id"] == target and entry["sha"] == sha and entry["repository"] == OWNER + "/hhf-image-" + slug,
         "approval differs from workflow entry")
    need(matched(row["candidate_central_sha"], plan.SHA) and matched(row["index_digest"], promotion.DIGEST)
         and all(hosted.identifier(row[k]) for k in ("candidate_run_id", "recipe_repository_id", "ghcr_package_id")),
         "invalid approved artifact or repository identity")
    need(isinstance(row["dockerhub_date_registered"], str) and
         hosted.timestamp(row["dockerhub_date_registered"]) <= now, "invalid Docker Hub repository identity")
    need(evidence.is_dir() and not evidence.is_symlink(), "unsafe review evidence directory")
    location = proof_path(row["review_sha256"], evidence)
    need("sha256:" + promotion.file_hash(location, promotion.MAX_JSON) == row["review_sha256"],
         "review evidence digest mismatch")
    review = promotion.read_json(location)
    need(isinstance(review, dict) and set(review) == REVIEW_FIELDS and type(review["schema"]) is int
         and review["schema"] == 1 and all(review[k] == row[k] for k in FIELDS - {"review_sha256"})
         and review["source_commit"] == entry["source_commit"] and review["source_sha256"] == entry["source_sha256"],
         "owner review evidence differs from exact approved release")
    stamp = hosted.timestamp(review["reviewed_at"])
    need(now - timedelta(days=1) <= stamp <= now + timedelta(minutes=5), "owner review evidence stale")
    # This is an explicit human review record, not a cryptographic scanner or
    # a substitute for the runtime registry/repository verification.
    need(review["license_source_review"] == "complete-corresponding-source-and-required-notices"
         and review["namespace_review"] == "authenticated-owner-inventory-clear-and-exact-destinations"
         and review["registry_refusal_proof"] == "dockerhub-immutable-conflict-refused-ghcr-digest-only-proved"
         and isinstance(review["proof_sha256"], dict)
         and set(review["proof_sha256"]) == {"license_source", "namespace_inventory", "registry_experiment"}
         and all(matched(p, promotion.DIGEST) for p in review["proof_sha256"].values()),
         "missing reviewed license/source, namespace or registry experiment evidence")
    # All three proof documents belong to the reviewed central commit, not
    # merely arbitrary hash strings. They are sanitized owner-reviewed records.
    for kind, expected in review["proof_sha256"].items():
        path = proof_path(expected, evidence)
        need("sha256:" + promotion.file_hash(path, promotion.MAX_JSON) == expected,
             "review supporting proof is absent or changed")
        proof = promotion.read_json(path)
        need(isinstance(proof, dict) and proof.get("schema") == 1 and proof.get("kind") == kind
             and all(proof.get(k) == row[k] for k in ("target", "recipe_sha", "index_digest")),
             "review supporting proof identity differs")
        if kind == "license_source":
            need(proof.get("source_commit") == entry["source_commit"] and
                 proof.get("source_sha256") == entry["source_sha256"] and
                 matched(proof.get("corresponding_source_manifest_sha256"), promotion.DIGEST) and
                 matched(proof.get("required_notices_manifest_sha256"), promotion.DIGEST),
                 "missing reviewed corresponding source and required notices manifest")
        elif kind == "namespace_inventory":
            need(proof.get("authenticated_owner") == OWNER and proof.get("unrelated_collisions") == []
                 and proof.get("recipe_repository_id") == row["recipe_repository_id"]
                 and proof.get("dockerhub_date_registered") == row["dockerhub_date_registered"]
                 and proof.get("ghcr_package_id") == row["ghcr_package_id"]
                 and proof.get("central_main_review_and_no_bypass_confirmed") is True
                 and proof.get("central_package_write_approved") is True,
                 "missing reviewed owner inventory or protection/permission proof")
        else:
            need(proof.get("dockerhub_different_digest_refused") is True
                 and matched(proof.get("dockerhub_original_digest"), promotion.DIGEST)
                 and proof.get("dockerhub_original_digest") == proof.get("dockerhub_readback_digest")
                 and proof.get("ghcr_digest_only_public_readback") is True
                 and matched(proof.get("experiment_evidence_sha256"), promotion.DIGEST),
                 "missing reviewed registry experiment and readback proof")
    return row


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, text=True,
                          stdout=subprocess.PIPE, timeout=60).stdout.strip()


def trusted_context():
    sha = os.environ.get("GITHUB_SHA", "")
    need(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main"
         and os.environ.get("GITHUB_WORKFLOW_REF") == REPO + "/" + WORKFLOW + "@refs/heads/main"
         and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
         and os.environ.get("GITHUB_ACTOR") == OWNER and os.environ.get("GITHUB_TRIGGERING_ACTOR") == OWNER
         and matched(sha, plan.SHA) and git("rev-parse", "HEAD") == sha, "requires owner-dispatched central main")
    return sha


def compare_candidate(sha, candidate):
    # Candidate run already existed on trusted main when approval was merged.
    # A policy-only approval commit avoids circular run ID/index authorization.
    git("merge-base", "--is-ancestor", candidate, sha)
    changed = git("diff", "--name-only", "--no-renames", candidate, sha).splitlines()
    need(all(p == "catalog/publication-policy.json" or
             re.fullmatch(r"catalog/publication-evidence/[0-9a-f]{64}\.json", p) for p in changed),
         "candidate build/control plane changed after tested run; rerun candidate and re-review")


def request(args):
    current = trusted_context()
    policy = promotion.read_json(POLICY)
    need(isinstance(policy, dict) and policy.get("enabled") is True, "publication disabled by committed policy")
    entry = plan.select(args.target, args.sha)
    plan.verify_catalog(entry)
    row = check_policy(policy, args.target, args.sha, args.run_id, args.tag,
                       entry, EVIDENCE, datetime.now(timezone.utc))
    compare_candidate(current, row["candidate_central_sha"])
    return current, entry, row


def main_current(api, current):
    branch = api.json("/branches/main")
    need(branch.get("name") == "main" and branch.get("commit", {}).get("sha") == current
         and branch.get("protected") is True, "central main changed or is not protected; hold")
    env = api.json("/environments/production-promotion")
    branch_policy = env.get("deployment_branch_policy", {})
    need(env.get("name") == "production-promotion" and branch_policy.get("custom_branch_policies") is True
         and branch_policy.get("protected_branches") is False, "main-only promotion environment not proved")
    allowed = api.json("/environments/production-promotion/deployment-branch-policies")
    rules = allowed.get("branch_policies")
    need(allowed.get("total_count") == 1 and isinstance(rules, list) and len(rules) == 1
         and rules[0].get("name") == "main" and rules[0].get("type") == "branch",
         "promotion environment is not restricted to main")


def prepare(args, current, entry, row):
    api = hosted.GitHub(os.environ.get("GITHUB_TOKEN", ""))
    main_current(api, current)
    base = args.work
    need(not base.exists() and base.parent.is_dir(), "promotion work directory must be new")
    base.mkdir()
    receipt = hosted.fetch(api, entry, row["candidate_run_id"], row["candidate_central_sha"],
                           base / "candidate", datetime.now(timezone.utc))
    need(receipt["index_sha256"] == row["index_digest"], "candidate index differs from reviewed digest")
    rescan.rescan(base / "candidate", entry, args.syft, args.grype, base / "rescan")
    verify_prepared(base, current, entry, row, generate=True)


def evidence_hashes(base, entry):
    result = {"hosted-receipt.json": promotion.file_hash(base / "candidate/hosted-receipt.json"),
              "oci-receipt.json": promotion.file_hash(base / "candidate/oci/promotion-receipt.json"),
              "rescan-receipt.json": promotion.file_hash(base / "rescan/rescan-receipt.json")}
    for platform in sorted(entry["platforms"]):
        name = promotion.platform_dir(platform)
        for filename in ("sbom.syft.json", "grype.json"):
            result[name + "-" + filename] = promotion.file_hash(base / "rescan" / name / filename)
    return result


def verify_prepared(base, central, entry, row, generate=False):
    now = datetime.now(timezone.utc)
    receipt = rescan.verify_rescan(base / "candidate", entry, base / "rescan", now)
    need(receipt["central_sha"] == row["candidate_central_sha"] and receipt["run_id"] == row["candidate_run_id"]
         and receipt["index_sha256"] == row["index_digest"], "prepared artifact identity changed")
    slug = entry["id"].split("/")[0]
    predicate = {"schema": 1, "central_sha": central, "review_sha256": row["review_sha256"],
                 "candidate": receipt, "version": row["tag"], "recipe_repository_id": row["recipe_repository_id"],
                 "dockerhub": "docker.io/" + OWNER + "/" + slug + ":" + row["tag"],
                 "ghcr": "ghcr.io/" + OWNER + "/" + slug + "@" + row["index_digest"],
                 "evidence_sha256": evidence_hashes(base, entry)}
    if generate:
        write_json(base / "predicate.json", predicate)
    else:
        need(promotion.read_json(base / "predicate.json") == predicate, "prepared signing predicate changed")
    return predicate


def gh(token, *args, absent=False, limit=8 * 1024**2):
    need(bool(token) and not any(c.isspace() for c in token), "missing scoped GitHub token")
    # No inherited credentials or debug output; CLI sends credentials via env.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "SYSTEMROOT", "LANG", "LC_ALL") if k in os.environ}
    env.update({"GH_TOKEN": token, "GH_PROMPT_DISABLED": "1", "GH_HOST": "github.com",
                "GH_NO_UPDATE_NOTIFIER": "1"})
    proc = subprocess.run(["gh", *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
    if proc.returncode:
        if absent and re.search(rb"\(HTTP 404\)", proc.stderr):
            return None
        raise ValueError("GitHub request refused; check scoped permissions and immutable release settings")
    need(len(proc.stdout) <= limit, "oversized GitHub response")
    return proc.stdout


def api_json(token, path, absent=False):
    data = gh(token, "api", "--method", "GET", "-H", "X-GitHub-Api-Version: 2026-03-10", path, absent=absent)
    return None if data is None else promotion.json_load(data)


def dockerhub_proof(slug, approved, http=registry.https):
    status, _, data = http("hub.docker.com", "GET", "/v2/namespaces/" + OWNER + "/repositories/" + slug,
                           {"Accept": "application/json"})
    need(status == 200, "Docker Hub repository identity unavailable")
    obj = promotion.json_load(data)
    settings = obj.get("immutable_tags_settings", {})
    need(obj.get("namespace") == OWNER and obj.get("name") == slug and obj.get("is_private") is False
         and obj.get("repository_type") == "image" and obj.get("date_registered") == approved["dockerhub_date_registered"]
         and settings.get("enabled") is True and settings.get("rules") == [],
         "Docker Hub exact repository/all-tags immutability not proved")


def release_body(entry, row):
    slug = entry["id"].split("/")[0]
    digest = row["index_digest"]
    return ("\n".join([
        "HHF verified multi-platform container release.", "",
        "Recipe: " + entry["repository"] + "@" + entry["sha"],
        "Source commit: " + entry["source_commit"],
        "Source archive: " + entry["source_sha256"],
        "Docker Hub immutable tag: docker.io/" + OWNER + "/" + slug + ":" + row["tag"],
        "Docker Hub digest: docker.io/" + OWNER + "/" + slug + "@" + digest,
        "GHCR mirror (digest only): ghcr.io/" + OWNER + "/" + slug + "@" + digest,
        "Platforms: " + ", ".join(sorted(entry["platforms"])),
        "Candidate run: https://github.com/" + REPO + "/actions/runs/" + str(row["candidate_run_id"]),
        "Owner review: " + row["review_sha256"], "",
        "SBOM, independent vulnerability reports, signed promotion predicate and checksums are release assets.",
        "GHCR tags are not an immutability guarantee. Pin the digest.", "",
    ]))


def github_proof(entry, row, app, packages, read=api_json):
    repo = entry["repository"]
    slug = entry["id"].split("/")[0]
    info = read(app, "repos/" + repo)
    need(info.get("id") == row["recipe_repository_id"] and info.get("full_name") == repo
         and info.get("private") is False and info.get("fork") is False and not info.get("archived"),
         "exact public recipe repository identity not proved")
    immutable = read(app, "repos/" + repo + "/immutable-releases")
    need(immutable.get("enabled") is True, "GitHub immutable releases not enabled")
    package = read(packages, "users/" + OWNER + "/packages/container/" + slug)
    need(package.get("id") == row["ghcr_package_id"] and package.get("name") == slug
         and package.get("package_type") == "container" and package.get("visibility") == "public"
         and package.get("owner", {}).get("login") == OWNER
         and package.get("repository", {}).get("id") == row["recipe_repository_id"],
         "GHCR exact public package/link not proved; bootstrap needs separate approval")
    release = read(app, "repos/" + repo + "/releases/tags/" + row["tag"], absent=True)
    # GitHub's tag release endpoint may omit drafts, so list all releases as well;
    # refuse incomplete pagination instead of inferring a missing draft.
    releases, identifiers = [], set()
    for page in range(1, 21):
        values = read(app, "repos/" + repo + "/releases?per_page=100&page=" + str(page))
        need(isinstance(values, list) and len(values) <= 100 and
             all(hosted.identifier(v.get("id")) and v["id"] not in identifiers for v in values),
             "release inventory incomplete or changed")
        releases.extend(values)
        identifiers.update(v["id"] for v in values)
        need(len(identifiers) == len(releases), "release inventory duplicate")
        if len(values) < 100:
            break
    else:
        raise ValueError("release inventory exceeds safe inspection limit")
    matches = [r for r in releases if r.get("tag_name") == row["tag"]]
    need(len(matches) <= 1, "ambiguous release identity")
    if release is None and matches:
        release = matches[0]
    elif release is not None:
        need(len(matches) == 1 and matches[0].get("id") == release.get("id"), "release inventory drift")
    tag = read(app, "repos/" + repo + "/git/ref/tags/" + row["tag"], absent=True)
    if release is None:
        need(tag is None, "Git tag already exists without matching owned release")
    else:
        need(release.get("tag_name") == row["tag"] and release.get("target_commitish") == entry["sha"]
             and release.get("name") == row["tag"] and release.get("body") == release_body(entry, row)
             and type(release.get("draft")) is bool and
             (release["draft"] or release.get("immutable") is True), "existing release collision or drift")
        if not release["draft"]:
            need(tag is not None, "published release tag missing")
        if tag is not None:
            need(tag.get("object", {}).get("sha") == entry["sha"] and
                 tag.get("object", {}).get("type") == "commit", "Git tag points to another object")
    return release


def allow_new_release(release):
    # A fresh scan/signature may differ from old draft assets. Never overwrite
    # them or publish a partial prior draft with stale/mismatched evidence.
    need(release is None or (release.get("draft") is True and release.get("assets") == []),
         "release already exists or has partial assets; reconcile original verified bundle without overwrite")


def verify_attestation(base, predicate, bundle, packages):
    index = base / "candidate/oci/index.json"
    gh(packages, "attestation", "verify", str(index), "--repo", REPO, "--bundle", str(bundle),
       "--cert-identity", IDENTITY, "--cert-oidc-issuer", ISSUER,
       "--deny-self-hosted-runners", "--predicate-type", PREDICATE)
    # The CLI cryptographically verified this one bundle, exact index digest and certificate.
    # Check the signed statement itself, including the entire approved predicate.
    data = promotion.read_json(bundle)
    payload = data.get("dsseEnvelope", {}).get("payload")
    need(isinstance(payload, str) and len(payload) <= 8 * 1024**2, "unexpected attestation envelope")
    statement = promotion.json_load(base64.b64decode(payload, validate=True))
    subject = predicate["dockerhub"].rsplit(":", 1)[0]
    need(statement.get("_type") == "https://in-toto.io/Statement/v1"
         and statement.get("predicateType") == PREDICATE and statement.get("predicate") == predicate
         and statement.get("subject") == [{"name": subject,
                                            "digest": {"sha256": predicate["candidate"]["index_sha256"][7:]}}],
         "verified attestation does not bind exact promotion")


def assets(base, entry, row, predicate, bundle, readback):
    output = base / "assets"
    output.mkdir()
    names = {"hosted-receipt.json": base / "candidate/hosted-receipt.json",
             "oci-receipt.json": base / "candidate/oci/promotion-receipt.json",
             "rescan-receipt.json": base / "rescan/rescan-receipt.json",
             "predicate.json": base / "predicate.json", "promotion-attestation.json": bundle,
             "index.json": base / "candidate/oci/index.json"}
    for p in sorted(entry["platforms"]):
        name = promotion.platform_dir(p)
        for filename in ("sbom.syft.json", "grype.json"):
            names[name + "-" + filename] = base / "rescan" / name / filename
    for name, src in names.items():
        promotion.file_hash(src)
        shutil.copyfile(src, output / name)
    write_json(output / "registry-receipt.json", {"schema": 1, "status": "registries-verified-release-pending",
                                                   "publishable": False, "index_digest": row["index_digest"],
                                                   "registry_readback": readback, "review_sha256": row["review_sha256"]})
    checks = {f.name: promotion.file_hash(f) for f in output.iterdir()}
    (output / "SHA256SUMS").write_text("".join(f"{value}  {name}\n" for name, value in sorted(checks.items())),
                                      encoding="ascii", newline="\n")
    return output


def asset_state(release, local):
    expected = {"sha256:" + promotion.file_hash(f): f.name for f in local.iterdir()}
    need(len(expected) == len(list(local.iterdir())), "duplicate release asset content")
    expected = {name: key for key, name in expected.items()}
    seen = set()
    if release is not None:
        items = release.get("assets")
        need(isinstance(items, list) and len(items) <= len(expected), "unexpected release assets")
        for a in items:
            name = a.get("name")
            need(name in expected and name not in seen and a.get("state") == "uploaded"
                 and a.get("digest") == expected[name], "existing release asset collision; manual reconcile, no overwrite")
            seen.add(name)
    return sorted(set(expected) - seen)


def finish_release(entry, row, app, packages, output):
    repo, tag = entry["repository"], row["tag"]
    release = github_proof(entry, row, app, packages)
    missing = asset_state(release, output)
    if release is None:
        # Draft first; exact tag and target, no clobber of a foreign release.
        gh(app, "release", "create", tag, "--repo", repo, "--target", entry["sha"], "--title", tag,
           "--notes", release_body(entry, row), "--draft")
        release = github_proof(entry, row, app, packages)
        need(release is not None and release["draft"] is True, "owned draft not created")
        missing = asset_state(release, output)
    if release["draft"]:
        for name in missing:
            # CLI refuses existing asset names without --clobber. Never use --clobber.
            gh(app, "release", "upload", tag, str(output / name), "--repo", repo)
        release = github_proof(entry, row, app, packages)
        need(release is not None and release["draft"] is True and not asset_state(release, output),
             "incomplete draft assets")
        gh(app, "release", "edit", tag, "--repo", repo, "--draft=false", "--latest=false")
    release = github_proof(entry, row, app, packages)
    need(release is not None and not release["draft"] and release.get("immutable") is True
         and not asset_state(release, output), "immutable release readback not proved")
    return release


def apply(args, current, entry, row):
    packages = os.environ.get("GITHUB_TOKEN", "")
    app = os.environ.get("RECIPE_APP_TOKEN", "")
    slug = entry["id"].split("/")[0]
    username = os.environ.get("DOCKERHUB_USERNAME", "")
    need(username == OWNER, "unexpected Docker Hub owner")
    api = hosted.GitHub(packages)
    predicate = verify_prepared(args.work, current, entry, row)
    receipt = predicate["candidate"]
    # Re-read run metadata immediately before production; exact attempt/IDs and digests.
    attempt, records = hosted.verify_run(api, entry, row["candidate_run_id"], row["candidate_central_sha"],
                                         datetime.now(timezone.utc))
    need(attempt == receipt["run_attempt"] and all(r["artifact_id"] == records[r["platform"]]["id"]
         and r["artifact_sha256"] == records[r["platform"]]["digest"] for r in receipt["artifacts"]),
         "candidate attempt changed after preparation")
    verify_attestation(args.work, predicate, args.attestation, packages)
    graph = registry.graph(args.work / "candidate/oci", row["index_digest"])
    def verify_policy():
        main_current(api, current)
        dockerhub_proof(slug, row)
        github_proof(entry, row, app, packages)
    verify_policy()
    allow_new_release(github_proof(entry, row, app, packages))
    primary = registry.Registry("docker.io", slug, username, os.environ.get("DOCKERHUB_TOKEN", ""))
    mirror = registry.Registry("ghcr.io", slug, OWNER, packages)
    public_primary, public_mirror = registry.Registry("docker.io", slug), registry.Registry("ghcr.io", slug)
    readback = registry.publish(primary, mirror, public_primary, public_mirror, row["tag"], *graph, verify_policy)
    output = assets(args.work, entry, row, predicate, args.attestation, readback)
    finish_release(entry, row, app, packages, output)
    verify_policy()
    public_primary.verify(row["tag"], *graph)
    public_mirror.verify(row["index_digest"], *graph)
    oci = promotion.read_json(args.work / "candidate/oci/promotion-receipt.json")
    platforms = [{"platform": p["platform"], "manifest_digest": p["manifest"],
                  "config_digest": p["tested_config"]} for p in oci["platforms"]]
    result = {"schema": 1, "status": "released", "publishable": True, "target": entry["id"],
              "version": row["tag"], "repository": entry["repository"], "recipe_commit": entry["sha"],
              "source_commit": entry["source_commit"], "source_sha256": entry["source_sha256"],
              "index_digest": row["index_digest"], "platforms": platforms, "central_sha": current,
              "registry_readback": readback, "signature": {"issuer": ISSUER, "identity": IDENTITY,
                  "subject_digest": row["index_digest"],
                  "attestation_sha256": "sha256:" + promotion.file_hash(args.attestation), "verified": True}}
    path = args.work / "released-receipt.json"
    write_json(path, result)
    ledger = {k: result[k] for k in ("target","version","repository","recipe_commit","source_commit","source_sha256","index_digest","platforms")}
    ledger["receipt_sha256"] = "sha256:" + promotion.file_hash(path)
    write_json(args.work / "ledger-entry.json", ledger)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command", choices=("authorize", "prepare", "preflight", "apply"))
    cli.add_argument("--target", required=True)
    cli.add_argument("--sha", required=True)
    cli.add_argument("--run-id", type=int, required=True)
    cli.add_argument("--tag", required=True)
    cli.add_argument("--work", type=Path)
    cli.add_argument("--syft", type=Path)
    cli.add_argument("--grype", type=Path)
    cli.add_argument("--attestation", type=Path)
    args = cli.parse_args()
    current, entry, row = request(args)
    if args.command == "authorize":
        # Strictly validated fields safe for GitHub output protocol.
        print("authorized=true")
        print("recipe_repository=" + entry["repository"].split("/")[1])
        print("subject_name=docker.io/" + OWNER + "/" + entry["id"].split("/")[0])
        print("subject_digest=" + row["index_digest"])
    elif args.command == "prepare":
        need(args.work and args.syft and args.grype, "prepare requires bundle and pinned scanner paths")
        prepare(args, current, entry, row)
    elif args.command == "preflight":
        need(args.work, "preflight requires prepared bundle")
        verify_prepared(args.work, current, entry, row)
        main_current(hosted.GitHub(os.environ.get("GITHUB_TOKEN", "")), current)
        dockerhub_proof(entry["id"].split("/")[0], row)
        allow_new_release(github_proof(entry, row, os.environ.get("RECIPE_APP_TOKEN", ""), os.environ.get("GITHUB_TOKEN", "")))
        # Preflight collisions before issuing the custom signing attestation.
        graph = registry.graph(args.work / "candidate/oci", row["index_digest"])
        slug = entry["id"].split("/")[0]
        username = os.environ.get("DOCKERHUB_USERNAME", "")
        need(username == OWNER, "unexpected Docker Hub owner")
        primary = registry.Registry("docker.io", slug, username, os.environ.get("DOCKERHUB_TOKEN", ""))
        mirror = registry.Registry("ghcr.io", slug, OWNER, os.environ.get("GITHUB_TOKEN", ""))
        primary.check_collision(row["tag"], graph[0])
        mirror.check_collision(row["index_digest"], graph[0])
    else:
        need(args.work and args.attestation, "apply requires prepared bundle and verified attestation")
        apply(args, current, entry, row)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as error:
        # Subprocess stderr and registry error bodies can contain sensitive material.
        # Explicit ValueErrors are fixed gate messages except JSON decoder diagnostics.
        detail = str(error) if type(error) is ValueError else "unexpected malformed evidence or command failure"
        print("Promotion refused: " + detail, file=sys.stderr)
        raise SystemExit(1) from None
