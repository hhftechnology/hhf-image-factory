#!/usr/bin/env python3
"""Factory-owned release discovery and immutable, PR-only fleet reconciliation."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import time
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FACTORY = "hhftechnology/hhf-image-factory"
OWNER = "hhftechnology"
SLUG = r"[a-z0-9][a-z0-9-]{0,80}"
SHA = r"[a-f0-9]{40}"
DIGEST = r"sha256:[a-f0-9]{64}"
MAX_JSON = 8 * 1024 * 1024
MAX_FILE = 256 * 1024
MAX_TARGETS = 135
CENTRAL_WORKFLOWS = {"Validate factory gate": (".github/workflows/validate-workflows.yml", {"push"}),
                     "Validate fleet rollout": (".github/workflows/fleet-rollout.yml", {"push", "schedule", "workflow_dispatch"})}
SAFE_SOURCE = {"Dockerfile", "arch.dockerfile", "PROVENANCE.md", "source.json",
               "build-lock.json", ".json"}
SAFE_DOCS = {"README.md", "compose.yml", ".gitignore", ".gitattributes", ".dockerignore"}
SAFE_WORKFLOW = r"\.github/workflows/[a-z0-9][a-z0-9-]{0,79}\.yml"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pairs(items):
    result = {}
    for k, v in items:
        need(k not in result, "duplicate JSON key")
        result[k] = v
    return result


def decode(raw):
    need(len(raw) <= MAX_JSON, "JSON response exceeds limit")
    return json.loads(raw, object_pairs_hook=pairs)


def load(path):
    with path.open("rb") as stream:
        return decode(stream.read(MAX_JSON + 1))


def exact(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def fields(obj, names):
    need(isinstance(obj, dict) and set(obj) == set(names.split()), "invalid manifest fields")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def blob_sha(data):
    return hashlib.sha1(("blob %d\0" % len(data)).encode() + data, usedforsecurity=False).hexdigest()


def stable(value):
    need(exact(value, r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"),
         "not strict stable SemVer")
    return tuple(map(int, value.split(".")))


def locked(obj):
    fields(obj, "version source_commit source_sha256")
    stable(obj["version"])
    need(exact(obj["source_commit"], SHA) and exact(obj["source_sha256"], DIGEST), "invalid source lock")
    return obj


def child_env():
    """Deliberately do not inherit GitHub/App/registry credentials into child processes."""
    allowed = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR",
               "GOPATH", "GOROOT", "GOCACHE", "GOMODCACHE", "LANG", "LC_ALL")
    result = {k: os.environ[k] for k in allowed if k in os.environ}
    result["GOTOOLCHAIN"] = "local"
    return result


def verify_tracked_bytes(root, path, data):
    tree = subprocess.check_output(["git", "ls-tree", "HEAD", "--", path], cwd=root, env=child_env(), timeout=10)
    expected = ("100644 blob " + blob_sha(data) + "\t" + path + "\n").encode()
    need(tree == expected, "reviewed input is not exact tracked regular blob at HEAD")
    tracked = subprocess.check_output(["git", "cat-file", "blob", blob_sha(data)], cwd=root, env=child_env(), timeout=10)
    need(tracked == data, "reviewed input bytes differ from tracked blob")


CONTROL_PATHS = ("catalog/catalog.json", "catalog/poll-policy.json", "catalog/fleet-rollout.json",
                 "catalog/publication-policy.json", "catalog/repository-docs/ash.json")


def control_bytes(root, path, require_tracked=False):
    need(path in CONTROL_PATHS and root.is_dir() and not root.is_symlink() and root.resolve() == root.absolute(),
         "reviewed control path/root is not canonical")
    file = root / path
    need(file.parent.is_dir() and not file.parent.is_symlink() and file.is_file() and not file.is_symlink() and
         file.resolve() == file.absolute(), "reviewed control must be a regular nonsymlink file")
    with file.open("rb") as stream:
        data = stream.read(MAX_JSON + 1)
    need(0 < len(data) <= MAX_JSON, "reviewed control size outside limit")
    if require_tracked:
        verify_tracked_bytes(root, path, data)
    return data


def read_asset(root, name, require_tracked=False):
    need(root.is_dir() and not root.is_symlink() and root.resolve() == root.absolute(), "asset root is not canonical")
    need(exact(name, r"[a-z0-9][a-z0-9-]{0,80}/[a-z0-9][a-z0-9.-]{0,120}"), "invalid asset path")
    asset_root = root / "fleet-assets"
    asset = asset_root / name
    need(asset_root.is_dir() and not asset_root.is_symlink() and asset.parent.is_dir() and
         not asset.parent.is_symlink() and asset.is_file() and not asset.is_symlink() and
         asset.resolve() == asset.absolute(), "asset path must be regular and nonsymlink")
    with asset.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    need(0 < len(data) <= MAX_FILE and b"\0" not in data, "invalid asset bytes")
    data.decode("utf-8", "strict")
    if require_tracked:
        verify_tracked_bytes(root, "fleet-assets/" + name, data)
    return data


def version_change_id(targets):
    key = [{"target": item["target"], "upstream": item["upstream"], "files": item["files"]}
           for item in sorted(targets, key=lambda item: item["target"])]
    return "upstream-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def exact_codeload_pin(data, repository, lock):
    url = "https://codeload.github.com/" + repository.removeprefix("https://github.com/") + "/tar.gz/" + lock["source_commit"]
    pattern = rb"(?m)^[ \t]*ADD[ \t]+--checksum=" + re.escape(lock["source_sha256"].encode()) + rb"[ \t]+" + re.escape(url.encode()) + rb"[ \t]+[A-Za-z0-9_./-]+[ \t]*$"
    need(len(re.findall(pattern, data)) == 1, "automatic renderer requires exact executable checksum-pinned upstream ADD")


def catalog_targets(doc):
    need(doc.get("schema") == 1 and isinstance(doc.get("images"), list), "invalid authoritative catalog")
    result, names = {}, set()
    for image in doc["images"]:
        slug = image["slug"]
        name = image.get("distribution_name", slug)
        need(exact(slug, SLUG) and exact(name, SLUG) and name not in names, "invalid or colliding distribution name")
        names.add(name)
        for target in image.get("targets", []):
            item = slug + "/" + target["variant"]
            need(exact(item, SLUG + "/" + SLUG) and item not in result, "duplicate or invalid target")
            result[item] = (image, target, OWNER + "/hhf-image-" + name)
    return result


def validate(root, require_tracked=False):
    catalog_document = decode(control_bytes(root, "catalog/catalog.json", require_tracked))
    catalog = catalog_targets(catalog_document)
    policy = decode(control_bytes(root, "catalog/poll-policy.json", require_tracked))
    need(policy.get("schema") == 1 and isinstance(policy.get("entries"), list) and len(policy["entries"]) <= 5, "invalid source poll policy")
    approved = {e["target"]: e for e in policy["entries"]}
    need(len(approved) == len(policy["entries"]), "duplicate source poll target")
    manifest = decode(control_bytes(root, "catalog/fleet-rollout.json", require_tracked))
    fields(manifest, "schema apply_enabled auto_on_merge active_change central_proposals_enabled central_repository_id central_required_checks bot_login bot_id managed changes")
    need(type(manifest["schema"]) is int and manifest["schema"] == 1 and type(manifest["apply_enabled"]) is bool and type(manifest["auto_on_merge"]) is bool, "invalid fleet schema")
    need(not manifest["auto_on_merge"] or manifest["apply_enabled"], "automatic rollout requires write activation")
    need(type(manifest["central_proposals_enabled"]) is bool and type(manifest["central_repository_id"]) is int
         and manifest["central_repository_id"] >= 0, "invalid central proposal policy")
    need(not (manifest["central_proposals_enabled"] or manifest["apply_enabled"]) or manifest["central_repository_id"] > 0,
         "enabled writer requires verified factory repository identity")
    checks = manifest["central_required_checks"]
    need(isinstance(checks, list) and len(checks) <= 20, "invalid central required check policy")
    check_names = set()
    for check in checks:
        fields(check, "context app_id workflow_id workflow_path")
        need(exact(check["context"], r"[A-Za-z0-9][A-Za-z0-9_. /:-]{0,119}") and
             type(check["app_id"]) is int and check["app_id"] > 0 and check["context"] not in check_names,
             "invalid or duplicate trusted central check")
        context = check["context"]
        if context in CENTRAL_WORKFLOWS:
            need(check["app_id"] == 15368 and type(check["workflow_id"]) is int and check["workflow_id"] > 0 and
                 check["workflow_path"] == CENTRAL_WORKFLOWS[context][0], "mandatory central check workflow identity mismatch")
        else:
            need(check["workflow_id"] is None and check["workflow_path"] is None, "unapproved central workflow identity")
        check_names.add(context)
    need(not (manifest["central_proposals_enabled"] or manifest["apply_enabled"]) or
         set(CENTRAL_WORKFLOWS) <= check_names, "enabled writer requires pinned central full and fleet checks")

    need(exact(manifest["bot_login"], r"[a-z0-9-]{1,80}\[bot\]"), "invalid bot login")
    need(type(manifest["bot_id"]) is int and manifest["bot_id"] >= 0, "invalid bot identity")
    need(not (manifest["apply_enabled"] or manifest["central_proposals_enabled"]) or manifest["bot_id"] > 0, "enabled writer requires exact bot identity")
    need(isinstance(manifest["managed"], list) and len(manifest["managed"]) <= 135, "invalid managed fleet")
    managed, repos = {}, set()
    for row in manifest["managed"]:
        need(isinstance(row, dict), "invalid managed row")
        docs_only = row.get("docs_only", False)
        fields(row, "target repository repository_id base_sha render" + (" docs_only" if "docs_only" in row else ""))
        need(type(docs_only) is bool and ("docs_only" not in row or docs_only), "invalid explicit docs-only enrollment")
        tid = row["target"]
        need(tid in catalog and tid not in managed, "unknown or duplicate managed target")
        image, target, expected_repo = catalog[tid]
        blocked = image["state"] == "blocked" or target["state"] == "blocked"
        need(not blocked or docs_only, "blocked managed target")
        if docs_only:
            need(tid == "ash/default" and row["repository"] == OWNER + "/hhf-image-ash"
                 and row["repository_id"] == 1519239698 and row["render"] == [],
                 "docs-only enrollment is restricted to exact Ash pilot without source renderer")
            publication = decode(control_bytes(root, "catalog/publication-policy.json", require_tracked))
            need(publication.get("enabled") is False and publication.get("releases") == [],
                 "docs-only pilot requires disabled publication")
        need(row["repository"] == target.get("recipe_repository") == expected_repo and expected_repo != FACTORY, "managed repository mismatch")
        need(row["repository"] not in repos, "one enrolled target per recipe repository")
        need(type(row["repository_id"]) is int and row["repository_id"] > 0, "invalid repository identity")
        need(exact(row["base_sha"], SHA) and row["base_sha"] == target.get("recipe_commit"), "managed base not catalog lock")
        render = row["render"]
        need(isinstance(render, list) and len(render) <= 6, "invalid source renderer")
        paths = set()
        for r in render:
            fields(r, "path before version_count commit_count digest_count")
            need(r["path"] in SAFE_SOURCE and r["path"] not in paths and exact(r["before"], DIGEST), "invalid renderer preimage or path")
            paths.add(r["path"])
            counts = [r[key] for key in ("version_count", "commit_count", "digest_count")]
            need(all(type(n) is int and 0 <= n <= 30 for n in counts) and sum(counts) > 0, "invalid source token counts")
        if render:
            need(bool(paths & {"Dockerfile", "arch.dockerfile"}), "renderer requires reviewed Dockerfile")
            need(tid in approved and approved[tid]["repository"] == image.get("source") and approved[tid]["adapter"] == "github-release-semver",
                 "renderer source not explicitly allowed")
            locked({key: target.get(key) for key in ("version", "source_commit", "source_sha256")})
        managed[tid] = row
        repos.add(row["repository"])
    need(isinstance(manifest["changes"], list) and len(manifest["changes"]) <= 30, "invalid rollout list")
    changes, source_targets = {}, set()
    for change in manifest["changes"]:
        fields(change, "id kind scope workflow_review targets")
        cid = change["id"]
        kind, scope = change["kind"], change["scope"]
        need(exact(cid, SLUG) and cid not in changes, "invalid or duplicate rollout id")
        need(kind in {"source", "docs", "workflow"} and scope in {"single", "selected", "fleet"}, "unsupported rollout scope")
        need(type(change["workflow_review"]) is bool and change["workflow_review"] == (kind == "workflow"),
             "workflow changes need separately reviewed authorization")
        rows = change["targets"]
        need(isinstance(rows, list) and 0 < len(rows) <= MAX_TARGETS, "rollout exceeds batch limit")
        seen = set()
        for row in rows:
            fields(row, "target upstream files")
            tid = row["target"]
            need(tid in managed and tid not in seen, "unknown or repeated rollout target")
            seen.add(tid)
            image, target, _ = catalog[tid]
            docs_only = managed[tid].get("docs_only", False)
            if docs_only:
                need(kind == "docs" and scope == "single" and len(rows) == 1,
                     "docs-only target cannot receive source/workflow/fleet rollout")
            if kind == "source":
                need(tid not in source_targets, "unretired competing source plan for target")
                source_targets.add(tid)
                need(tid in approved and approved[tid]["repository"] == image.get("source") and
                     approved[tid]["adapter"] == "github-release-semver", "source update lacks approved stable feed")
                fields(row["upstream"], "from to")
                old, new = locked(row["upstream"]["from"]), locked(row["upstream"]["to"])
                need(old == {key: target.get(key) for key in old}, "stale catalog source lock")
                need(stable(new["version"]) > stable(old["version"]) and new["source_commit"] != old["source_commit"]
                     and new["source_sha256"] != old["source_sha256"], "downgrade, no-op or mutable source lock")
            else:
                need(row["upstream"] is None, "upstream lock allowed only for source updates")
            files = row["files"]
            need(isinstance(files, list) and 0 < len(files) <= 12, "invalid replacement list")
            if docs_only:
                need(len(files) == 1 and isinstance(files[0], dict) and files[0].get("path") == "README.md",
                     "docs-only target requires exact README")
            paths = set()
            for f in files:
                fields(f, "path before after asset")
                path = f["path"]
                allowed = (exact(path, SAFE_WORKFLOW) if kind == "workflow" else
                           path in (SAFE_DOCS if kind == "docs" else SAFE_SOURCE))
                need(allowed and path not in paths, "unapproved or duplicate destination path")
                paths.add(path)
                need(f["before"] is None or exact(f["before"], DIGEST), "invalid preimage")
                need(exact(f["after"], DIGEST), "invalid replacement digest")
                need(exact(f["asset"], r"[a-z0-9][a-z0-9-]{0,80}/[a-z0-9][a-z0-9.-]{0,120}"), "invalid asset path")
                data = read_asset(root, f["asset"], require_tracked)
                need(digest(data) == f["after"], "replacement bytes mismatch")
                if docs_only:
                    need(exact(f["before"], DIGEST) and f["before"] != f["after"]
                         and f["asset"].split("/", 1)[0] == cid, "docs-only replacement requires exact changed preimage")
                    meta = decode(control_bytes(root, "catalog/repository-docs/ash.json", require_tracked))
                    spec = importlib.util.spec_from_file_location("recipe_scaffold", ROOT / "scripts/recipe-scaffold.py")
                    scaffold = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(scaffold)
                    need(meta["slug"] == "ash" and meta["recipe_commit"] == managed[tid]["base_sha"]
                         and data == scaffold.generate(meta, catalog_document)["README.md"].encode(),
                         "docs-only bytes differ from reviewed renderer or base")
                if kind == "source":
                    need(f["before"] is not None, "source rollout cannot introduce new file")
                    if path in {"Dockerfile", "arch.dockerfile"}:
                        executable = b"\\n".join(line for line in data.splitlines() if not line.lstrip().startswith(b"#"))
                        need(row["upstream"]["to"]["source_commit"].encode() in executable and
                             row["upstream"]["to"]["source_sha256"].split(":")[1].encode() in executable,
                             "Dockerfile must bind exact source commit and archive digest")
            if kind == "source":
                need(bool(paths & {"Dockerfile", "arch.dockerfile"}), "source rollout requires reviewed exact Dockerfile")
        need(scope != "single" or len(seen) == 1, "single rollout must name exactly one target")
        need(scope != "fleet" or seen == set(managed), "fleet rollout must explicitly enumerate every enrolled target")
        if cid.startswith("upstream-"):
            need(kind == "source" and cid == version_change_id(rows), "reserved generated source plan identity mismatch")
        changes[cid] = change
    need(manifest["active_change"] is None or manifest["active_change"] in changes, "unknown active change")
    need(not manifest["auto_on_merge"] or (manifest["active_change"] in changes and changes[manifest["active_change"]]["kind"] != "workflow"), "automatic workflow rollout forbidden")
    return manifest, managed, changes, catalog, approved


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    def __init__(self, token=None):
        self.token = token
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        self.calls = 0
        self.refused = False

    def request(self, path, method="GET", payload=None, missing=False):
        need(not self.refused and self.calls < 4000, "GitHub request budget exhausted or access refused")
        need(path.startswith("/") and not path.startswith("//") and
             not any(c in path for c in ("\r", "\n", "#", "\\")), "invalid GitHub API path")
        need(method in {"GET", "POST"}, "unsupported HTTP method")
        self.calls += 1
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "HHF-fleet-rollout/1",
                   "X-GitHub-Api-Version": "2022-11-28", "Accept-Encoding": "identity"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else None
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request("https://api.github.com" + path, data=body, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=15) as rsp:
                if rsp.headers.get("X-RateLimit-Remaining") == "0":
                    self.refused = True
                    raise ValueError("GitHub rate limit reached")
                return decode(rsp.read(MAX_JSON + 1))
        except urllib.error.HTTPError as exc:
            if missing and exc.code == 404:
                return None
            if exc.code in (403, 429):
                self.refused = True
                raise ValueError("GitHub permission or rate-limit refusal") from None
            raise ValueError(f"GitHub returned HTTP {exc.code}") from None
        except urllib.error.URLError:
            raise ValueError("GitHub transport failed") from None


def installation_repos(api):
    seen, total = {}, None
    for page in range(1, 6):
        obj = api.request(f"/installation/repositories?per_page=100&page={page}")
        rows = obj["repositories"]
        need(type(obj["total_count"]) is int and 0 <= obj["total_count"] <= 500 and isinstance(rows, list) and len(rows) <= 100,
             "invalid installation inventory")
        total = obj["total_count"] if total is None else total
        need(obj["total_count"] == total, "installation inventory changed during pagination")
        for r in rows:
            need(exact(r["full_name"], OWNER + r"/hhf-image-" + SLUG) and type(r["id"]) is int and
                 r["full_name"] not in seen, "unexpected or duplicate installation repository")
            seen[r["full_name"]] = r["id"]
        if len(seen) >= total:
            need(len(seen) == total, "installation inventory count mismatch")
            return seen
        need(len(rows) == 100, "incomplete installation pagination")
    raise ValueError("installation pagination budget exceeded")


def verify_signature(api, repository, commit):
    need(exact(repository, r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+") and
         exact(commit, SHA), "invalid official GitHub source")
    result = api.request("/repos/" + repository.removeprefix("https://github.com/") + "/commits/" + commit)
    verification = result["commit"]["verification"]
    need(result["sha"] == commit and verification.get("verified") is True and verification.get("reason") == "valid",
         "upstream commit signature is not independently GitHub-verified")


def observed(root, catalog, approved, api, raw=None):
    # Only the existing pinned, bounded Go poll performs upstream discovery and archive hashing.
    if raw is None:
        proc = subprocess.run(["go", "run", ".", "poll", "--catalog", "catalog/catalog.json",
                               "--policy", "catalog/poll-policy.json"], cwd=root, check=True,
                              stdout=subprocess.PIPE, timeout=180, env=child_env())
        raw = decode(proc.stdout)
    need(raw.get("schema") == 1 and raw.get("dry_run") is True and raw.get("publishable") is False and
         isinstance(raw.get("results"), list) and len(raw["results"]) <= 5, "invalid upstream poll report")
    result, seen = [], set()
    for row in raw["results"]:
        tid = row["target"]
        need(tid in approved and tid in catalog and tid not in seen, "poll report target not approved")
        seen.add(tid)
        image, target, _ = catalog[tid]
        need(row["repository"] == image.get("source") == approved[tid]["repository"], "poll source mismatch")
        old = row["current"]
        need(old == {key: target.get(key) for key in ("version", "source_commit", "source_sha256")}, "poll source baseline mismatch")
        status = row["status"]
        need(status in {"proposal", "hold", "no-op"}, "unknown poll status")
        entry = {"target": tid, "status": status, "source": image["source"], "current": old,
                 "proposed": None, "eligible_for_review": False}
        if status == "proposal":
            try:
                new = locked(row["observed"])
                old = locked(old)
                need(approved[tid]["adapter"] == "github-release-semver" and stable(new["version"]) > stable(old["version"])
                     and new["source_commit"] != old["source_commit"] and new["source_sha256"] != old["source_sha256"],
                     "nonmonotonic or unsupported signed update")
                verify_signature(api, row["repository"], new["source_commit"])
                entry["proposed"] = new
                entry["eligible_for_review"] = True
            except (ValueError, KeyError, TypeError):
                entry["status"] = "hold"
        result.append(entry)
    need(seen == set(approved), "poll results missing approved sources")
    return sorted(result, key=lambda x: x["target"])


def protected(api, repo, base, require_settings=False):
    branch = api.request(f"/repos/{repo}/branches/main")
    need(branch["name"] == "main" and branch["protected"] is True and branch["commit"]["sha"] == base,
         "main unprotected or stale")
    if require_settings:
        p = api.request(f"/repos/{repo}/branches/main/protection")
        reviews = p.get("required_pull_request_reviews") or {}
        bypass = reviews.get("bypass_pull_request_allowances") or {}
        checks = p.get("required_status_checks") or {}
        need(p.get("enforce_admins", {}).get("enabled") is True and
             reviews.get("required_approving_review_count", 0) >= 1 and reviews.get("dismiss_stale_reviews") is True and
             all(not bypass.get(k) for k in ("users", "teams", "apps")) and checks.get("strict") is True and
             bool(checks.get("checks") or checks.get("contexts")) and
             p.get("allow_force_pushes", {}).get("enabled") is False and
             p.get("allow_deletions", {}).get("enabled") is False,
             "strict branch protection cannot be established")
        return p
    return None


def repo_tree(api, repo, commit):
    obj = api.request(f"/repos/{repo}/git/commits/{commit}")
    need(obj["sha"] == commit and exact(obj["tree"]["sha"], SHA), "commit/tree mismatch")
    root = obj["tree"]["sha"]
    return root, read_tree(api, repo, root)


def read_tree(api, repo, root):
    obj = api.request(f"/repos/{repo}/git/trees/{root}?recursive=1")
    need(obj["sha"] == root and obj["truncated"] is False and len(obj["tree"]) <= 20000, "tree truncated or mismatched")
    items = {}
    for entry in obj["tree"]:
        path = entry["path"]
        need(path not in items and exact(entry["sha"], SHA), "malformed tree entry")
        items[path] = (entry["mode"], entry["type"], entry["sha"])
    return items


def blob_data(api, repo, file, max_size=MAX_FILE):
    mode, kind, sha = file
    need(mode == "100644" and kind == "blob", "destination not a regular nonexecutable file")
    obj = api.request(f"/repos/{repo}/git/blobs/{sha}")
    need(obj["sha"] == sha and obj["encoding"] == "base64" and 0 <= obj["size"] <= max_size, "invalid blob metadata")
    data = base64.b64decode("".join(obj["content"].split()), validate=True)
    need(len(data) == obj["size"] and blob_sha(data) == sha, "Git blob hash mismatch")
    return data


def current_blob(api, repo, file):
    return digest(blob_data(api, repo, file))


def render_lock(data, old, new, rule):
    need(digest(data) == rule["before"] and b"\0" not in data, "renderer preimage mismatch")
    data.decode("utf-8", "strict")
    # Simultaneous literals, exact counted occurrences: no arbitrary regex, shell, or upstream text.
    replacements = [
        (old["version"].encode(), new["version"].encode(), rule["version_count"], b"[0-9.]"),
        (old["source_commit"].encode(), new["source_commit"].encode(), rule["commit_count"], b"[a-f0-9]"),
        (old["source_sha256"].split(":")[1].encode(), new["source_sha256"].split(":")[1].encode(), rule["digest_count"], b"[a-f0-9]")]
    mapping = {}
    patterns = []
    for before, after, count, bound in replacements:
        pattern = b"(?<!" + bound + b")" + re.escape(before) + b"(?!" + bound + b")"
        need(len(re.findall(pattern, data)) == count, "source token occurrence count changed")
        patterns.append(pattern)
        mapping[before] = after
    rendered = re.sub(b"|".join(patterns), lambda m: mapping[m.group()], data)
    need(rendered != data and len(rendered) <= MAX_FILE, "source renderer produced no change or oversized result")
    return rendered


def open_rollout_refs(api, repo):
    """Bounded inventory of reserved open factory recipe PRs; no branch adoption."""
    result = []
    for page in range(1, 6):
        rows = api.request(f"/repos/{repo}/pulls?state=open&base=main&per_page=100&page={page}")
        need(isinstance(rows, list) and len(rows) <= 100, "invalid recipe PR inventory")
        for pr in rows:
            branch = pr["head"]["ref"]
            if branch.startswith("factory/rollout-"):
                need(exact(branch, r"factory/rollout-[a-f0-9]{32}") and pr["head"]["repo"]["full_name"] == repo and
                     pr["base"]["repo"]["full_name"] == repo and pr["base"]["ref"] == "main" and
                     pr["state"] == "open", "reserved recipe PR identity not verified")
                result.append(branch)
        if len(rows) < 100:
            return result
    raise ValueError("recipe PR inventory pagination limit")


def generate_updates(api, managed, observed_rows):
    """Produce a review bundle for a central PR; never write a recipe or enroll a repo."""
    result = []
    for obs in observed_rows:
        if obs["status"] != "proposal" or not obs["eligible_for_review"]:
            continue
        tid = obs["target"]
        target = managed.get(tid)
        if not target or not target["render"]:
            result.append({"target": tid, "status": "hold", "reason": "renderer not enrolled"})
            continue
        try:
            repo = target["repository"]
            meta = api.request(f"/repos/{repo}")
            need(meta["id"] == target["repository_id"] and meta["full_name"] == repo and meta["owner"]["login"] == OWNER
                 and meta["default_branch"] == "main" and meta["private"] is False and meta["fork"] is False and
                 meta["archived"] is False and meta["disabled"] is False, "recipe identity/collision hold")
            protected(api, repo, target["base_sha"])
            need(not open_rollout_refs(api, repo), "prior reserved recipe rollout remains open")
            _, entries = repo_tree(api, repo, target["base_sha"])
            short = hashlib.sha256((tid + obs["proposed"]["version"]).encode()).hexdigest()[:24]
            cid = "source-" + short
            files, assets = [], []
            for index, rule in enumerate(target["render"]):
                path = rule["path"]
                data = blob_data(api, repo, entries[path])
                rendered = render_lock(data, obs["current"], obs["proposed"], rule)
                if path in {"Dockerfile", "arch.dockerfile"}:
                    exact_codeload_pin(data, obs["source"], obs["current"])
                    exact_codeload_pin(rendered, obs["source"], obs["proposed"])
                    need(obs["proposed"]["source_commit"].encode() in rendered and
                         obs["proposed"]["source_sha256"].split(":")[1].encode() in rendered and
                         obs["proposed"]["version"].encode() in rendered, "rendered Dockerfile lacks source lock")
                asset = cid + "/file-" + str(index) + ".txt"
                files.append({"path": path, "before": digest(data), "after": digest(rendered), "asset": asset})
                assets.append({"path": "fleet-assets/" + asset, "sha256": digest(rendered),
                               "base64": base64.b64encode(rendered).decode()})
            change = {"id": cid, "kind": "source", "scope": "single", "workflow_review": False,
                      "targets": [{"target": tid, "upstream": {"from": obs["current"], "to": obs["proposed"]},
                                   "files": files}]}
            result.append({"target": tid, "status": "review", "change": change, "assets": assets})
        except (ValueError, KeyError, TypeError):
            result.append({"target": tid, "status": "hold", "reason": "recipe preimage, lock renderer, or branch changed"})
    return result


def preflight_target(root, api, change, managed, signed_observations, row, apply):
    target = managed[row["target"]]
    repo, base = target["repository"], target["base_sha"]
    meta = api.request(f"/repos/{repo}")
    need(meta["id"] == target["repository_id"] and meta["full_name"] == repo and meta["owner"]["login"] == OWNER
         and meta["default_branch"] == "main" and meta["private"] is False and meta["fork"] is False and
         meta["archived"] is False and meta["disabled"] is False, "recipe identity/collision hold")
    protected(api, repo, base, require_settings=apply)
    tree, entries = repo_tree(api, repo, base)
    if change["kind"] == "source":
        need(any(o["target"] == row["target"] and o["status"] == "proposal" and o["eligible_for_review"] is True
                 and o["proposed"] == row["upstream"]["to"] and o["current"] == row["upstream"]["from"]
                 for o in signed_observations), "approved source change does not match freshly signed release observation")
    if change["kind"] == "source" and change["id"].startswith("upstream-"):
        rules = {rule["path"]: rule for rule in target["render"]}
        need(set(rules) == {f["path"] for f in row["files"]}, "generated source plan renderer coverage changed")
        obs = next(o for o in signed_observations if o["target"] == row["target"] and o["eligible_for_review"] is True)
        for f in row["files"]:
            original = blob_data(api, repo, entries[f["path"]])
            rendered = render_lock(original, row["upstream"]["from"], row["upstream"]["to"], rules[f["path"]])
            if f["path"] in {"Dockerfile", "arch.dockerfile"}:
                exact_codeload_pin(original, obs["source"], row["upstream"]["from"])
                exact_codeload_pin(rendered, obs["source"], row["upstream"]["to"])
            need(digest(original) == f["before"] and digest(rendered) == f["after"] and
                 read_asset(root, f["asset"], root == ROOT) == rendered, "generated source bytes differ from exact renderer")
    replacements = []
    for f in row["files"]:
        path = f["path"]
        parts = path.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            need(parent not in entries or entries[parent][:2] == ("040000", "tree"), "destination parent collides")
        actual = current_blob(api, repo, entries[path]) if path in entries else None
        if actual == f["after"]:
            continue
        need(actual == f["before"], "destination preimage drift or collision")
        data = read_asset(root, f["asset"], root == ROOT)
        need(digest(data) == f["after"], "replacement changed after validation")
        replacements.append({"path": path, "digest": f["after"], "data": data, "blob": blob_sha(data)})
    return {"target": row["target"], "repository": repo, "base_sha": base, "tree": tree,
            "entries": entries, "replacements": replacements}


def preflight(root, api, change, managed, signed_observations, apply=False):
    out = []
    for row in change["targets"]:
        try:
            out.append(preflight_target(root, api, change, managed, signed_observations, row, apply))
        except (OSError, ValueError, KeyError, TypeError):
            target = managed[row["target"]]
            out.append({"target": row["target"], "repository": target["repository"], "base_sha": target["base_sha"],
                        "hold": True})
    return out


def semantic_id(change, row):
    # Existing PR branch deterministically binds reviewed payload and target base, not run attempt.
    data = {"id": change["id"], "kind": change["kind"], "target": row["target"], "base": row["base_sha"],
            "files": [(f["path"], f["digest"]) for f in row["replacements"]]}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def verify_pr(pr, manifest, repo, branch, commit, base):
    need(pr["state"] == "open" and pr["draft"] is False and pr["user"]["login"] == manifest["bot_login"]
         and pr["user"]["id"] == manifest["bot_id"] and pr["head"]["repo"]["full_name"] == repo
         and pr["base"]["repo"]["full_name"] == repo and pr["head"]["ref"] == branch
         and pr["head"]["sha"] == commit and pr["base"]["ref"] == "main" and pr["base"]["sha"] == base
         and type(pr["number"]) is int and pr["number"] > 0, "PR not exact factory App ref/base")
    return {"repository": repo, "number": pr["number"], "head_sha": commit, "base_sha": base,
            "branch": branch, "draft": False, "publishable": False}


def verify_delta(api, row, new_tree):
    new = read_tree(api, row["repository"], new_tree)
    old = dict(row["entries"])
    # Ignore directory tree object hashes; compare every leaf, including symlinks and submodules.
    before = {k: v for k, v in old.items() if v[1] != "tree"}
    after = {k: v for k, v in new.items() if v[1] != "tree"}
    for file in row["replacements"]:
        before[file["path"]] = ("100644", "blob", file["blob"])
    need(before == after, "resulting tree includes unexpected changes")


class CentralAuthorityHold(RuntimeError):
    """Global stop when central protection or current authority drifts."""


def create_pr(api, manifest, change, row, authority, central=False):
    need(callable(authority), "central mutation guard required")
    authority()
    if not row["replacements"]:
        return {"repository": row["repository"], "status": "no-op", "publishable": False}
    repo, base = row["repository"], row["base_sha"]
    protected(api, repo, base, True)
    prefix = f"/repos/{repo}"
    need((repo == FACTORY) == central, "central and managed rollout paths cannot be interchanged")
    branch = ("factory/upstream-" if central else "factory/rollout-") + semantic_id(change, row)
    if not central and change["kind"] == "source":
        need(all(ref == branch for ref in open_rollout_refs(api, repo)), "conflicting reserved source rollout PR still open")
    ref = api.request(prefix + "/git/ref/heads/" + branch, missing=True)
    if ref is not None:
        need(ref["ref"] == "refs/heads/" + branch and ref["object"]["type"] == "commit" and
             exact(ref["object"]["sha"], SHA), "existing branch identity mismatch")
        commit = ref["object"]["sha"]
        tree, _ = repo_tree(api, repo, commit)
        obj = api.request(prefix + "/git/commits/" + commit)
        need([r["sha"] for r in obj["parents"]] == [base], "existing branch has unexpected parent")
        verify_delta(api, row, tree)
        prs = api.request(prefix + "/pulls?state=open&base=main&head=" + OWNER + ":" + branch + "&per_page=100")
        need(len(prs) == 1, "existing branch has no unique verified PR; manual reconciliation required")
        return verify_pr(prs[0], manifest, repo, branch, commit, base)
    changes = []
    for f in row["replacements"]:
        authority()
        blob = api.request(prefix + "/git/blobs", "POST", {"content": base64.b64encode(f["data"]).decode(), "encoding": "base64"})
        need(blob["sha"] == f["blob"], "created blob hash mismatch")
        changes.append({"path": f["path"], "mode": "100644", "type": "blob", "sha": blob["sha"]})
    authority()
    tree = api.request(prefix + "/git/trees", "POST", {"base_tree": row["tree"], "tree": changes})["sha"]
    need(exact(tree, SHA), "created tree hash invalid")
    verify_delta(api, row, tree)
    authority()
    commit = api.request(prefix + "/git/commits", "POST", {"message": ("chore: central upstream proposal " if central else "chore: factory rollout ") + change["id"],
                                                          "tree": tree, "parents": [base]})["sha"]
    need(exact(commit, SHA), "created commit invalid")
    created = api.request(prefix + "/git/commits/" + commit)
    need(created["sha"] == commit and created["tree"]["sha"] == tree and [p["sha"] for p in created["parents"]] == [base], "created commit identity mismatch")
    protected(api, repo, base, True)
    authority()
    ref = api.request(prefix + "/git/refs", "POST", {"ref": "refs/heads/" + branch, "sha": commit})
    need(ref["ref"] == "refs/heads/" + branch and ref["object"]["sha"] == commit, "created branch mismatch")
    protected(api, repo, base, True)
    authority()
    pr = api.request(prefix + "/pulls", "POST", {"title": ("Review upstream lock proposal: " if central else "Factory rollout: ") + change["id"],
                                                 "head": branch, "base": "main", "draft": False,
                                                 "body": ("Generated from fresh signed source observations and exact reviewed renderers; review the central manifest and bytes before merging. No image publication or merge is authorized." if central else "Central reviewed immutable rollout. Review and run exact candidate tests. No image publication or merge is authorized by this PR.")})
    return verify_pr(pr, manifest, repo, branch, commit, base)


def selected_merge_assets(prior, manifest):
    need(set(prior) == set(manifest) and all(prior[key] == manifest[key]
         for key in manifest if key not in {"active_change","changes"})
         and prior.get("apply_enabled") is True and prior.get("auto_on_merge") is True,
         "automatic rollout cannot change activation, App identity or fleet enrollment in same merge")
    def changes(document):
        rows = document["changes"]
        need(type(rows) is list and all(type(r) is dict and exact(r.get("id"),SLUG) for r in rows),
             "invalid prior/current rollout manifest")
        indexed = {r["id"]: r for r in rows}
        need(len(indexed) == len(rows), "ambiguous prior/current rollout change")
        return indexed
    old, new = changes(prior), changes(manifest)
    active = manifest["active_change"]
    need(active in new and old.get(active) != new[active], "selected active intent unchanged by merged PR")
    need({k:v for k,v in old.items() if k != active} == {k:v for k,v in new.items() if k != active},
         "automatic rollout cannot amend unrelated inactive intents")
    assets = {}
    for target in new[active]["targets"]:
        for file in target["files"]:
            name = file["asset"]
            need(exact(name,r"[a-z0-9][a-z0-9-]{0,80}/[a-z0-9][a-z0-9.-]{0,120}")
                 and name.split("/",1)[0] == active and exact(file["after"],DIGEST),
                 "selected rollout asset outside exact active change")
            path = "fleet-assets/" + name
            need(path not in assets or assets[path] == file["after"], "ambiguous selected rollout asset")
            assets[path] = file["after"]
    need(0 < len(assets) <= 99, "selected rollout asset set absent or exceeds merge bound")
    return assets


def merged_plan(api, sha, manifest):
    rows = api.request("/repos/" + FACTORY + "/commits/" + sha + "/pulls?per_page=100")
    matched = [p for p in rows if p.get("merge_commit_sha") == sha and p.get("state") == "closed"]
    need(len(matched) == 1 and type(matched[0]["number"]) is int, "central commit is not one reviewed PR merge")
    pr = api.request("/repos/" + FACTORY + "/pulls/" + str(matched[0]["number"]))
    need(pr["merged"] is True and pr["merge_commit_sha"] == sha and pr["merged_by"]["login"] == OWNER
         and pr["base"]["ref"] == "main" and pr["base"]["repo"]["full_name"] == FACTORY and
         pr["head"]["repo"]["full_name"] == FACTORY and 0 < pr["changed_files"] <= 100,
         "central PR merge identity or scope mismatch")
    files = api.request("/repos/" + FACTORY + "/pulls/" + str(pr["number"]) + "/files?per_page=100")
    need(type(files) is list and len(files) == pr["changed_files"] and
         all(f["status"] in {"added", "modified"} and not f.get("previous_filename") and
             (f["filename"] == "catalog/fleet-rollout.json" or exact(f["filename"], r"fleet-assets/[a-z0-9-]+/[a-z0-9.-]+"))
             for f in files) and any(f["filename"] == "catalog/fleet-rollout.json" for f in files),
         "automatic rollout requires a manifest/asset-only merged central PR")
    commit = api.request("/repos/" + FACTORY + "/git/commits/" + sha)
    need(commit["sha"] == sha and commit["parents"] and exact(commit["parents"][0]["sha"], SHA),
         "central merge parent missing")
    parent = commit["parents"][0]["sha"]
    _, old_tree = repo_tree(api, FACTORY, parent)
    _, new_tree = repo_tree(api, FACTORY, sha)
    before = {k:v for k,v in old_tree.items() if v[1] != "tree"}
    after = {k:v for k,v in new_tree.items() if v[1] != "tree"}
    path = "catalog/fleet-rollout.json"
    prior = decode(blob_data(api, FACTORY, before[path], MAX_JSON))
    current = decode(blob_data(api, FACTORY, after[path], MAX_JSON))
    need(current == manifest, "current merged manifest differs from reviewed checkout")
    assets = selected_merge_assets(prior,current)
    expected = {path} | set(assets)
    delta = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}
    need(delta == expected and len(files) == len(expected)
         and {f["filename"] for f in files} == expected, "merged tree differs from exact selected intent and changed asset set")
    for f in files:
        p = f["filename"]
        entry = after.get(p)
        need(entry is not None and entry[:2] == ("100644","blob") and entry[2] == f.get("sha")
             and f["status"] == ("modified" if p in before else "added")
             and (p not in before or before[p][:2] == ("100644","blob")),
             "selected merge contains nonregular file, mode change or inconsistent PR diff")
    for asset, expected_digest in assets.items():
        need(digest(blob_data(api,FACTORY,after[asset])) == expected_digest, "selected merged asset digest differs")

def protected_environment(api):
    path = "/repos/" + FACTORY + "/environments/production-promotion"
    env = api.request(path)
    branch_policy = env.get("deployment_branch_policy") or {}
    need(env.get("name") == "production-promotion" and branch_policy.get("custom_branch_policies") is True
         and branch_policy.get("protected_branches") is False, "central main-only environment not proved")
    rules = api.request(path + "/deployment-branch-policies")
    policies = rules.get("branch_policies")
    need(rules.get("total_count") == 1 and isinstance(policies, list) and len(policies) == 1
         and policies[0].get("name") == "main" and policies[0].get("type") == "branch",
         "central environment is not restricted to main")


def select_change(manifest, changes, requested, event, current_sha=None, api=None):
    selected = requested or manifest["active_change"]
    if selected is not None:
        need(selected in changes, "unknown central rollout id")
    # Validation now runs on every central PR/main push. Universal validation
    # must not widen the previous manifest/asset-only automatic writer path.
    if event == "push":
        if (not selected or requested or not manifest["apply_enabled"] or not manifest["auto_on_merge"]
                or selected != manifest["active_change"] or changes[selected]["kind"] == "workflow"
                or (changes[selected]["kind"] == "source" and not selected.startswith("upstream-"))
                or not exact(current_sha, SHA) or api is None):
            return None
        try:
            merged_plan(api, current_sha, manifest)
        except (ValueError, KeyError, TypeError):
            # A non-rollout merge (or missing evidence) can never select a write.
            return None
    return selected


def trusted_env(manifest, change):
    need(manifest["apply_enabled"] is True and manifest["bot_id"] > 0, "fleet writes disabled")
    needed = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": FACTORY, "GITHUB_REF": "refs/heads/main",
              "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER, "GITHUB_REF_PROTECTED": "true"}
    need(all(os.environ.get(k) == v for k, v in needed.items()), "not owner-operated protected central main")
    workflow = change["kind"] == "workflow"
    event = os.environ.get("GITHUB_EVENT_NAME")
    need(event == "workflow_dispatch" or (event == "push" and manifest["auto_on_merge"] and
         manifest["active_change"] == change["id"] and not workflow and
         (change["kind"] != "source" or change["id"].startswith("upstream-"))), "automatic rollout not authorized")
    need(os.environ.get("ROLLOUT_WORKFLOW_APPROVED", "false") == ("true" if workflow else "false"),
         "wrong protected environment operation")
    sha = os.environ.get("GITHUB_SHA")
    need(exact(sha, SHA) and subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, env=child_env(), timeout=10).strip() == sha,
         "local central commit differs from workflow SHA")
    central_api = GitHub(os.environ.get("GITHUB_TOKEN"))
    protected(central_api, FACTORY, sha)
    protected_environment(central_api)
    if event == "push":
        merged_plan(central_api, sha, manifest)
    return sha

def verified_pending_plan(api, pr):
    head = pr["head"]["sha"]
    obj = api.request(f"/repos/{FACTORY}/git/commits/{head}")
    need(obj["sha"] == head and len(obj["parents"]) == 1 and exact(obj["parents"][0]["sha"], SHA),
         "pending central PR parent not exact single commit")
    parent = obj["parents"][0]["sha"]
    old_tree, before = repo_tree(api, FACTORY, parent)
    new_tree, after = repo_tree(api, FACTORY, head)
    path = "catalog/fleet-rollout.json"
    prior_data = blob_data(api, FACTORY, before[path])
    new_data = blob_data(api, FACTORY, after[path])
    prior, proposed = decode(prior_data), decode(new_data)
    active = [c for c in proposed["changes"] if c["id"] == proposed["active_change"]]
    need(len(active) == 1, "pending central change not unique")
    change = active[0]
    fields(change, "id kind scope workflow_review targets")
    targets = change["targets"]
    need(change["kind"] == "source" and change["workflow_review"] is False and isinstance(targets, list) and
         0 < len(targets) <= 5 and change["scope"] == ("single" if len(targets) == 1 else "selected") and
         change["id"] == version_change_id(targets), "pending central source plan not deterministic")
    expected_manifest = {**prior, "active_change": change["id"], "changes": [*prior["changes"], change]}
    need(proposed == expected_manifest and new_data == json.dumps(expected_manifest, indent=2, ensure_ascii=False).encode() + b"\n",
         "pending central PR changed shared manifest or noncanonical bytes")
    replacements = [{"path": path, "digest": digest(new_data), "data": new_data, "blob": blob_sha(new_data)}]
    assets, tids = set(), set()
    for row in targets:
        fields(row, "target upstream files")
        need(row["target"] not in tids and exact(row["target"], SLUG + "/" + SLUG), "duplicate or invalid pending target")
        tids.add(row["target"])
        fields(row["upstream"], "from to")
        old, new = locked(row["upstream"]["from"]), locked(row["upstream"]["to"])
        need(stable(new["version"]) > stable(old["version"]) and new["source_commit"] != old["source_commit"] and
             new["source_sha256"] != old["source_sha256"], "pending source lock not monotonic")
        for file in row["files"]:
            fields(file, "path before after asset")
            name = file["asset"]
            need(exact(name, r"[a-z0-9-]+/[a-z0-9.-]+"), "pending central asset path invalid")
            dest = "fleet-assets/" + name
            need(dest not in assets and dest not in before and dest in after, "pending central asset collision")
            assets.add(dest)
            data = blob_data(api, FACTORY, after[dest])
            need(digest(data) == file["after"], "pending central asset digest mismatch")
            replacements.append({"path": dest, "digest": digest(data), "data": data, "blob": blob_sha(data)})
    row = {"target": "central/factory", "repository": FACTORY, "base_sha": parent, "tree": old_tree,
           "entries": before, "replacements": [replacements[0], *sorted(replacements[1:], key=lambda f: f["path"])]}
    need(pr["head"]["ref"] == "factory/upstream-" + semantic_id(change, row), "pending central branch not deterministic")
    verify_delta(api, row, new_tree)
    return parent, targets


def quarantine_pending_central(api, manifest, updates, current_sha):
    """Suppress duplicate/conflicting updates while a central App-authored PR is open."""
    if not any(item["status"] == "review" for item in updates):
        return
    pending, conflicted = {}, set()
    for page in range(1, 6):
        rows = api.request(f"/repos/{FACTORY}/pulls?state=open&base=main&per_page=100&page={page}")
        need(isinstance(rows, list) and len(rows) <= 100, "invalid central PR inventory")
        for pr in rows:
            branch = pr["head"]["ref"]
            if not branch.startswith("factory/upstream-"):
                continue
            need(exact(branch, r"factory/upstream-[a-f0-9]{32}") and pr["state"] == "open" and
                 pr["draft"] is False and pr["user"]["login"] == manifest["bot_login"] and
                 pr["user"]["id"] == manifest["bot_id"] and pr["head"]["repo"]["full_name"] == FACTORY and
                 pr["base"]["repo"]["full_name"] == FACTORY and pr["base"]["ref"] == "main" and
                 exact(pr["head"]["sha"], SHA), "reserved central proposal branch has unverified author or identity")
            parent, targets = verified_pending_plan(api, pr)
            for r in targets:
                if r["target"] in pending:
                    conflicted.add(r["target"])
                else:
                    pending[r["target"]] = (parent, r)
        if len(rows) < 100:
            break
    else:
        raise ValueError("central PR inventory pagination limit")
    for item in updates:
        if item["status"] == "review" and item["target"] in pending:
            target = item["change"]["targets"][0]
            item["status"] = "no-op" if item["target"] not in conflicted and pending[item["target"]] == (current_sha, target) else "hold"
            item["reason"] = "exact proposal already open" if item["status"] == "no-op" else "earlier or changed source proposal still open"


def proposal_manifest(root, manifest, updates):
    """Compose one deterministic central review PR from independently vetted target proposals."""
    accepted = sorted((item for item in updates if item["status"] == "review"), key=lambda x: x["target"])
    if not accepted:
        return None
    need(len(accepted) <= 5 and len({item["target"] for item in accepted}) == len(accepted),
         "invalid or duplicate generated source targets")
    targets, assets = [], {}
    already = {r["target"]: [] for c in manifest["changes"] for r in c["targets"]}
    for c in manifest["changes"]:
        if c["kind"] == "source":
            for r in c["targets"]:
                already[r["target"]].append(r)
    for item in accepted:
        change = item["change"]
        need(change["kind"] == "source" and change["scope"] == "single" and change["workflow_review"] is False
             and len(change["targets"]) == 1 and change["targets"][0]["target"] == item["target"],
             "generated proposal has wrong source scope")
        target = change["targets"][0]
        if target in already.get(item["target"], []):
            item["status"] = "no-op"
            item["reason"] = "exact update already recorded in central manifest"
            continue
        if already.get(item["target"]):
            item["status"] = "hold"
            item["reason"] = "prior source plan must be retired and exact recipe base repinned"
            continue
        expected_assets = {"fleet-assets/" + f["asset"]: f["after"] for f in target["files"]}
        need(len(expected_assets) == len(item["assets"]), "generated proposal asset coverage mismatch")
        local_assets = {}
        try:
            for asset in item["assets"]:
                path = asset["path"]
                need(path in expected_assets and path not in assets and path not in local_assets and
                     exact(path, r"fleet-assets/[a-z0-9-]+/[a-z0-9.-]+"), "generated proposal asset collision")
                dest = root / path
                need(not dest.exists() and not dest.is_symlink() and
                     all(not parent.is_symlink() and (not parent.exists() or parent.is_dir())
                         for parent in (dest.parent, dest.parent.parent)), "generated asset path already occupied")
                data = base64.b64decode(asset["base64"], validate=True)
                need(0 < len(data) <= MAX_FILE and digest(data) == expected_assets[path] == asset["sha256"],
                     "generated proposal asset digest mismatch")
                local_assets[path] = data
        except (OSError, ValueError, KeyError, TypeError):
            item["status"] = "hold"
            item["reason"] = "generated asset integrity or collision check failed"
            continue
        targets.append(target)
        assets.update(local_assets)
    if not targets:
        return None
    cid = version_change_id(targets)
    change = {"id": cid, "kind": "source", "scope": "single" if len(targets) == 1 else "selected",
              "workflow_review": False, "targets": targets}
    existing = [item for item in manifest["changes"] if item["id"] == cid]
    if existing:
        need(existing == [change], "generated central change ID collision")
        return None  # Already recorded in reviewed main; never repeat or reset active selection.
    need(len(manifest["changes"]) < 30, "central change history limit; review completed plans")
    candidate = {**manifest, "active_change": cid, "changes": [*manifest["changes"], change]}
    contents = json.dumps(candidate, indent=2, ensure_ascii=False).encode() + b"\n"
    need(len(contents) <= MAX_FILE, "central manifest exceeds bounded replacement size")
    # Reuse authoritative validation on an isolated local candidate tree, not live main.
    with tempfile.TemporaryDirectory(prefix="hhf-central-proposal-") as directory:
        scratch = Path(directory)
        (scratch / "catalog").mkdir()
        for name in ("catalog.json", "poll-policy.json"):
            (scratch / "catalog" / name).write_bytes(control_bytes(root, "catalog/" + name, root == ROOT))
        (scratch / "catalog/fleet-rollout.json").write_bytes(contents)
        existing_assets = {"fleet-assets/" + f["asset"] for c in manifest["changes"]
                           for target in c["targets"] for f in target["files"]}
        for path in existing_assets:
            need(path not in assets, "generated asset collides with existing manifest record")
            dest = scratch / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(read_asset(root, path.removeprefix("fleet-assets/"), root == ROOT))
        for path, data in assets.items():
            dest = scratch / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        validate(scratch)
    return change, contents, assets


def central_row(root, api, sha, candidate):
    change, contents, assets = candidate
    protected(api, FACTORY, sha, True)
    tree, entries = repo_tree(api, FACTORY, sha)
    path = "catalog/fleet-rollout.json"
    local = control_bytes(root, path, root == ROOT)
    need(blob_data(api, FACTORY, entries[path]) == local, "central manifest changed or local checkout bytes differ")
    replacements = [{"path": path, "digest": digest(contents), "data": contents, "blob": blob_sha(contents)}]
    for path, data in sorted(assets.items()):
        need(path not in entries, "generated central asset already exists; refuse overwrite")
        parts = path.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            need(parent not in entries or entries[parent][:2] == ("040000", "tree"), "central asset parent collides")
        replacements.append({"path": path, "digest": digest(data), "data": data, "blob": blob_sha(data)})
    return change, {"target": "central/factory", "repository": FACTORY, "base_sha": sha, "tree": tree,
                    "entries": entries, "replacements": replacements}


def central_installation(api, manifest):
    need(installation_repos(api) == {FACTORY: manifest["central_repository_id"]}, "central token is not factory-only")


class PendingCentralValidation(RuntimeError):
    """Current protected-main validation has not completed yet."""


def central_workflow_proof(api, check_api, manifest, sha, context):
    expected = next(row for row in manifest["central_required_checks"] if row["context"] == context)
    path, events = CENTRAL_WORKFLOWS[context]
    wid = expected["workflow_id"]
    prefix = f"/repos/{FACTORY}/actions/workflows/{wid}"
    workflow = api.request(prefix)
    need(workflow["id"] == wid and workflow["path"] == path and workflow["state"] == "active",
         "central validation workflow identity/path changed")
    result = api.request(prefix + "/runs?branch=main&head_sha=" + sha + "&per_page=100")
    rows = result["workflow_runs"]
    need(type(result["total_count"]) is int and result["total_count"] == len(rows) <= 100,
         "central validation run inventory incomplete or oversized")
    candidates = [run for run in rows if run.get("event") in events]
    if not candidates:
        raise PendingCentralValidation("exact protected-main validation run not available")
    for run in candidates:
        need(run["head_sha"] == sha and run["head_branch"] == "main" and run["workflow_id"] == wid and
             run["path"] == path and run["repository"]["id"] == manifest["central_repository_id"] and
             run["head_repository"]["id"] == manifest["central_repository_id"] and
             type(run["id"]) is int and run["id"] > 0 and type(run["run_number"]) is int and run["run_number"] > 0 and
             type(run["run_attempt"]) is int and run["run_attempt"] > 0, "central validation run provenance mismatch")
    need(len({r["run_number"] for r in candidates}) == len(candidates), "ambiguous latest central run")
    run = max(candidates, key=lambda r: r["run_number"])
    # The fleet workflow's validate job is a prerequisite of the currently running writer.
    # Full factory validation must have finished successfully on the protected-main push.
    if context == "Validate factory gate" and run["status"] != "completed":
        raise PendingCentralValidation("full factory gate still running")
    if context == "Validate factory gate":
        need(run["conclusion"] == "success", "latest full factory main validation failed")
    jobs = api.request(f"/repos/{FACTORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")
    need(type(jobs["total_count"]) is int and jobs["total_count"] == len(jobs["jobs"]) <= 100, "central job evidence pagination incomplete")
    selected = [job for job in jobs["jobs"] if job["name"] == context]
    if not selected:
        raise PendingCentralValidation("central validation job not available")
    need(len(selected) == 1, "ambiguous trusted central validation job")
    job = selected[0]
    need(type(job["id"]) is int and job["id"] > 0 and job["head_sha"] == sha and job["run_id"] == run["id"] and
         job["run_attempt"] == run["run_attempt"] and job["check_run_url"] ==
         f"https://api.github.com/repos/{FACTORY}/check-runs/{job['id']}", "central job identity/run attempt mismatch")
    if job["status"] != "completed":
        raise PendingCentralValidation("central validation job still running")
    need(job["conclusion"] == "success", "trusted central validation job not successful")
    check = check_api.request(f"/repos/{FACTORY}/check-runs/{job['id']}")
    need(check["id"] == job["id"] and check["name"] == context and check["head_sha"] == sha and
         check["status"] == "completed" and check["conclusion"] == "success" and
         check["app"]["id"] == expected["app_id"], "central validation check-run identity mismatch")


def central_proof(manifest, sha, api, check_api=None):
    """The separate central-only read/admin token proves strict central settings before writes."""
    central_installation(api, manifest)
    info = api.request("/repos/" + FACTORY)
    need(info["id"] == manifest["central_repository_id"] and info["full_name"] == FACTORY and
         info["owner"]["login"] == OWNER and info["default_branch"] == "main" and info["private"] is False and
         info["fork"] is False and info["archived"] is False and info["disabled"] is False,
         "central proof repository identity mismatch")
    settings = protected(api, FACTORY, sha, True)
    rows = settings["required_status_checks"].get("checks")
    need(isinstance(rows, list) and all(exact(r.get("context"), r"[A-Za-z0-9][A-Za-z0-9_. /:-]{0,119}")
         and type(r.get("app_id")) is int and r["app_id"] > 0 for r in rows), "central required checks must pin trusted App IDs")
    observed_checks = {(r["context"], r["app_id"]) for r in rows}
    expected = {(r["context"], r["app_id"]) for r in manifest["central_required_checks"]}
    need(len(rows) == len(observed_checks) and observed_checks == expected and
         set(CENTRAL_WORKFLOWS) <= {r["context"] for r in rows},
         "central required check policy differs from exact checked settings")
    for context in CENTRAL_WORKFLOWS:
        central_workflow_proof(api, check_api or api, manifest, sha, context)



def verify_central_proof(manifest, sha):
    token = os.environ.get("FLEET_CENTRAL_PROOF_TOKEN")
    need(bool(token), "missing factory-only read/admin proof token")
    api = GitHub(token)
    check_api = GitHub(os.environ.get("GITHUB_TOKEN"))
    deadline = time.monotonic() + 240
    while True:
        try:
            central_proof(manifest, sha, api, check_api)
            return
        except PendingCentralValidation:
            need(time.monotonic() < deadline, "timed out waiting for exact protected-main checks")
            time.sleep(8)


def mutation_guard(manifest, sha):
    token = os.environ.get("FLEET_CENTRAL_PROOF_TOKEN")
    need(bool(token), "missing factory-only read/admin proof token")
    proof = GitHub(token)
    environment = GitHub(os.environ.get("GITHUB_TOKEN"))
    originals = {path: control_bytes(ROOT, path, True) for path in CONTROL_PATHS}
    def guard():
        try:
            need(all(control_bytes(ROOT, path, True) == data for path, data in originals.items()) and
                 decode(originals["catalog/fleet-rollout.json"]) == manifest and subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
                                         env=child_env(), timeout=10).strip() == sha,
                 "central reviewed checkout or activation drifted")
            central_proof(manifest, sha, proof, environment)
            protected_environment(environment)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, PendingCentralValidation) as exc:
            raise CentralAuthorityHold("central authority changed or could not be reverified; stop all writes") from exc
    guard()
    return guard


def trusted_proposal_env(manifest):
    need(manifest["central_proposals_enabled"] is True and manifest["central_repository_id"] > 0
         and manifest["bot_id"] > 0, "central proposal writer disabled")
    checks = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": FACTORY, "GITHUB_REF": "refs/heads/main",
              "GITHUB_EVENT_NAME": "schedule", "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER,
              "GITHUB_REF_PROTECTED": "true"}
    need(all(os.environ.get(k) == v for k, v in checks.items()), "not trusted owner-scheduled protected central main")
    sha = os.environ.get("GITHUB_SHA")
    need(exact(sha, SHA) and subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, env=child_env(), timeout=10).strip() == sha,
         "local central proposal commit differs from workflow SHA")
    api = GitHub(os.environ.get("GITHUB_TOKEN"))
    info = api.request("/repos/" + FACTORY)
    need(info["id"] == manifest["central_repository_id"] and info["full_name"] == FACTORY and
         info["owner"]["login"] == OWNER and info["default_branch"] == "main" and info["private"] is False and
         info["fork"] is False and info["archived"] is False and info["disabled"] is False,
         "central repository identity mismatch")
    protected(api, FACTORY, sha)
    protected_environment(api)
    return sha


def approved_subset(change, managed, names):
    all_repos = {managed[r["target"]]["repository"]: managed[r["target"]]["repository_id"] for r in change["targets"]}
    selected = names.split(",") if isinstance(names, str) and names else []
    need(0 < len(selected) <= len(all_repos) and len(selected) == len(set(selected)) and
         all(name in all_repos for name in selected), "approved ready repository subset not exact manifest members")
    rows = [r for r in change["targets"] if managed[r["target"]]["repository"] in selected]
    return {**change, "targets": rows}, {name: all_repos[name] for name in selected}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("validate", "discover", "plan", "select", "authorize", "verify-central", "apply", "proposal-authorize", "proposal-verify-central", "proposal-apply"))
    parser.add_argument("--change")
    parser.add_argument("--repositories", help="Exact ready repository subset from trusted preview")
    args = parser.parse_args()
    manifest, managed, changes, catalog, approved = validate(ROOT, require_tracked=True)
    if args.command == "validate":
        print(json.dumps({"managed": len(managed), "changes": len(changes), "apply_enabled": manifest["apply_enabled"]}))
        return
    if args.command == "discover":
        api = GitHub()
        observations = observed(ROOT, catalog, approved, api)
        updates = generate_updates(api, managed, observations)
        if manifest["central_proposals_enabled"]:
            quarantine_pending_central(api, manifest, updates, subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, env=child_env(), timeout=10).strip())
        candidate = proposal_manifest(ROOT, manifest, updates)
        print(json.dumps({"schema": 1, "dry_run": True, "publishable": False,
                          "central_proposals_enabled": manifest["central_proposals_enabled"],
                          "central_pr_ready": candidate is not None,
                          "observations": observations, "central_pr_proposals": updates}, sort_keys=True))
        return
    if args.command == "proposal-authorize":
        trusted_proposal_env(manifest)
        print("Central-only source proposal authorized; no recipe or registry scope")
        return
    if args.command == "proposal-verify-central":
        sha = trusted_proposal_env(manifest)
        verify_central_proof(manifest, sha)
        print("Strict central main protection independently verified")
        return
    if args.command == "proposal-apply":
        sha = trusted_proposal_env(manifest)
        authority = mutation_guard(manifest, sha)
        # Never consume a previous run's mutable artifact. Re-observe exact signed locks and renderer bytes.
        observer = GitHub()
        observations = observed(ROOT, catalog, approved, observer)
        updates = generate_updates(observer, managed, observations)
        result = {"schema": 1, "dry_run": False, "publishable": False, "central_sha": sha, "central_pr": None}
        if any(item["status"] == "review" for item in updates):
            token = os.environ.get("FLEET_CENTRAL_APP_TOKEN")
            need(bool(token), "missing central-only installation token")
            api = GitHub(token)
            central_installation(api, manifest)
            protected(api, FACTORY, sha, True)
            quarantine_pending_central(api, manifest, updates, sha)
            candidate = proposal_manifest(ROOT, manifest, updates)
            if candidate is not None:
                change, row = central_row(ROOT, api, sha, candidate)
                result["central_pr"] = create_pr(api, manifest, change, row, authority, central=True)
        result["targets"] = [{"target": u["target"], "status": u["status"]} for u in updates]
        print(json.dumps(result, sort_keys=True))
        return
    if args.command == "select":
        event = os.environ.get("GITHUB_EVENT_NAME")
        selected = select_change(manifest, changes, args.change, event, os.environ.get("GITHUB_SHA"),
                                 GitHub(os.environ.get("GITHUB_TOKEN")) if event == "push" else None)
        print("change=" + (selected or ""))
        print("auto=" + ("true" if manifest["auto_on_merge"] and selected == manifest["active_change"] else "false"))
        print("enabled=" + ("true" if manifest["apply_enabled"] else "false"))
        return
    selected = args.change or manifest["active_change"]
    need(selected in changes, "unknown central rollout id")
    change = changes[selected]
    if args.command in {"authorize", "verify-central", "apply"}:
        change, repositories = approved_subset(change, managed, args.repositories)
    if args.command == "authorize":
        trusted_env(manifest, change)
        # Output only validated names; no token or credentials in authorization job.
        print("repositories=" + ",".join(sorted(k.split("/")[1] for k in repositories)))
        print("full_repositories=" + ",".join(sorted(repositories)))
        print("workflow=" + ("true" if change["kind"] == "workflow" else "false"))
        return
    if args.command == "verify-central":
        sha = trusted_env(manifest, change)
        verify_central_proof(manifest, sha)
        print("Strict central main protection independently verified")
        return
    signed = observed(ROOT, catalog, approved, GitHub()) if change["kind"] == "source" else []
    applying = args.command == "apply"
    if applying:
        central = trusted_env(manifest, change)
        authority = mutation_guard(manifest, central)
        token = os.environ.get("FLEET_APP_TOKEN")
        need(bool(token), "missing scoped installation token")
        api = GitHub(token)
        need(installation_repos(api) == repositories, "installation token is not exactly scoped to selected repositories")
    else:
        central = None
        api = GitHub(os.environ.get("GITHUB_TOKEN"))
    rows = preflight(ROOT, api, change, managed, signed, apply=applying)
    result = {"schema": 1, "change": change["id"], "kind": change["kind"], "dry_run": not applying,
              "publishable": False, "central_sha": central, "targets": []}
    global_stop = False
    for row in rows:
        if row.get("hold") or global_stop:
            record = {"repository": row["repository"], "base_sha": row["base_sha"], "status": "hold", "reason": "central-authority-drift" if global_stop else "target-preflight-hold", "publishable": False}
        elif applying:
            try:
                record = create_pr(api, manifest, change, row, authority)
            except CentralAuthorityHold:
                global_stop = True
                record = {"repository": row["repository"], "base_sha": row["base_sha"], "status": "hold", "reason": "central-authority-drift", "publishable": False}
            except (OSError, ValueError, KeyError, TypeError):
                record = {"repository": row["repository"], "base_sha": row["base_sha"], "status": "hold", "publishable": False}
        else:
            record = {"repository": row["repository"], "base_sha": row["base_sha"],
                      "status": "proposal" if row["replacements"] else "no-op",
                      "files": [{"path": f["path"], "sha256": f["digest"]} for f in row["replacements"]]}
        record["target"] = row["target"]
        if applying and "number" in record:
            record["files"] = [{"path": f["path"], "status": "modified" if f["path"] in row["entries"] else "added",
                                "blob_sha": f["blob"], "sha256": f["digest"]} for f in row["replacements"]]
        result["targets"].append(record)
    print(json.dumps(result, sort_keys=True))
    if applying and any(r.get("status") == "hold" for r in result["targets"]):
        raise ValueError("one or more repositories held; exact successful PR receipts preserved for reconciliation")



if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, CentralAuthorityHold, PendingCentralValidation) as exc:
        # Do not echo third-party payloads, secrets, or request URLs.
        print("Fleet rollout refused: " + (str(exc) if type(exc) is ValueError else type(exc).__name__), file=sys.stderr)
        sys.exit(1)
