#!/usr/bin/env python3
"""Fail-closed central auto-merge of reviewed recipe intents; never publishes images."""
import argparse
import base64
import datetime as dt
import importlib.util
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OWNER = "hhftechnology"
FACTORY = OWNER + "/hhf-image-factory"
SHA = re.compile(r"[0-9a-f]{40}\Z")
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z")
SENSITIVE = re.compile(r"(?:^|[/_.-])(?:auth(?:entication|orization)?|credential[s]?|secret[s]?|token[s]?|iam|permission[s]?|publisher|publish|promotion|security|policy|key[s]?|signing|workflows?)(?:$|[/_.-])", re.I)
SENSITIVE_DIFF = re.compile(r"\b(?:auth(?:entication|orization)?|credential[s]?|secret[s]?|token[s]?|iam|permission[s]?|publisher|publish|promotion|security[-_ ]policy|private[-_ ]key|privileged|cap_add|id-token|pull_request_target|write-all|force-push)\b", re.I)
SOURCE_ROOTS = {"Dockerfile", "arch.dockerfile", "README.md", "compose.yml", ".gitignore", ".gitattributes", ".dockerignore"}
SOURCE_PREFIXES = ("build/", "rootfs/", "tests/", "docs/")
NATIVE_LABEL = {"native-amd64": "ubuntu-24.04", "native-arm64": "ubuntu-24.04-arm"}
WORKFLOW_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml\Z")
MAX_JSON = 4 * 1024 * 1024
MAX_ITEMS = 100
MAX_INTENTS = 100
MAX_AGE = dt.timedelta(days=2)


class Hold(ValueError):
    """No mutation is authorized."""


class MergeUncertain(Hold):
    """A write was refused or may have completed; stop and reconcile."""


def need(condition, message):
    if not condition:
        raise Hold(message)


def fields(obj, keys, message):
    need(type(obj) is dict and set(obj) == set(keys), message)


def positive(value):
    return type(value) is int and value > 0


def sha(value):
    return isinstance(value, str) and bool(SHA.fullmatch(value))


def load(name):
    path = ROOT / "catalog" / name
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_JSON, "invalid reviewed policy file")
    def no_dupes(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_dupes)


def stamp(value):
    need(isinstance(value, str) and value.endswith("Z"), "invalid UTC intent timestamp")
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Hold("invalid UTC intent timestamp") from exc


def validate_path(value):
    need(isinstance(value, str) and len(value) <= 200 and PATH.fullmatch(value)
         and not any(x in (".", "..") for x in value.split("/"))
         and not value.startswith(".github/") and not SENSITIVE.search(value)
         and not value.lower().startswith(("license", "notice", ".env"))
         and value != "SECURITY.md", "sensitive or invalid changed path")


def canonical(catalog, slug, repo):
    need(isinstance(slug, str) and len(slug) <= 63 and SLUG.fullmatch(slug), "invalid canonical identity")
    canonical_names = set()
    distribution_names = set()
    records = []
    for image in catalog["images"]:
        current = image.get("slug")
        effective = image.get("distribution_name", current)
        need(isinstance(current, str) and len(current) <= 63 and SLUG.fullmatch(current)
             and isinstance(effective, str) and len(effective) <= 63 and SLUG.fullmatch(effective)
             and current not in canonical_names and effective not in distribution_names, "ambiguous distribution mapping")
        canonical_names.add(current)
        distribution_names.add(effective)
        if current == slug:
            records.append((image, effective))
    for image in catalog["images"]:
        effective = image.get("distribution_name", image["slug"])
        need(effective == image["slug"] or effective not in canonical_names, "distribution aliases collide with canonical identities")
    need(len(records) == 1, "repository is not registered in central catalog")
    image, effective = records[0]
    need(repo == f"{OWNER}/hhf-image-{effective}" and any(t.get("recipe_repository") == repo
         for t in image.get("targets", [])), "explicit canonical distribution destination differs")


def validate_policy(policy, catalog):
    fields(policy, {"schema", "enabled", "repositories"}, "invalid merge policy schema")
    need(type(policy["schema"]) is int and policy["schema"] == 1 and type(policy["enabled"]) is bool
         and type(policy["repositories"]) is list and len(policy["repositories"]) <= 135, "invalid merge policy")
    seen = set()
    seen_ids = set()
    for row in policy["repositories"]:
        fields(row, {"slug", "repository", "repository_id", "factory_app_id", "factory_bot_login", "factory_bot_id", "reviewer_ids", "lanes", "checks"}, "invalid managed repository entry")
        canonical(catalog, row["slug"], row["repository"])
        need(row["repository"] not in seen and positive(row["repository_id"]) and positive(row["factory_app_id"]) and positive(row["factory_bot_id"])
             and isinstance(row["factory_bot_login"], str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,80}\[bot\]", row["factory_bot_login"]), "invalid factory identity")
        need(row["repository_id"] not in seen_ids, "duplicate repository numeric identity")
        seen.add(row["repository"])
        seen_ids.add(row["repository_id"])
        rev = row["reviewer_ids"]
        need(type(rev) is list and rev and len(rev) <= 20 and all(positive(x) for x in rev)
             and len(set(rev)) == len(rev) and row["factory_bot_id"] not in rev, "invalid independent reviewer identities")
        lanes = row["lanes"]
        need(type(lanes) is list and lanes and len(set(lanes)) == len(lanes) and set(lanes) <= {"docs", "source"}, "invalid merge lanes")
        checks = row["checks"]
        need(type(checks) is list and 1 <= len(checks) <= 25, "missing trusted checks")
        check_names = set()
        roles = set()
        for check in checks:
            need(type(check) is dict, "invalid check entry")
            native = check.get("role") in NATIVE_LABEL
            fields(check, {"name", "app_id", "role"} | ({"workflow_id", "workflow_path", "workflow_blob_sha", "runtime_steps"} if native else set()), "invalid check entry")
            need(isinstance(check["name"], str) and 1 <= len(check["name"]) <= 120
                 and check["name"] not in check_names and positive(check["app_id"])
                 and check["role"] in {"ci", "review", "security", "native-amd64", "native-arm64"}, "invalid trusted check identity")
            if native:
                steps = check["runtime_steps"]
                need(positive(check["workflow_id"]) and isinstance(check["workflow_path"], str)
                     and WORKFLOW_PATH.fullmatch(check["workflow_path"]) and sha(check["workflow_blob_sha"]) and type(steps) is list
                     and 1 <= len(steps) <= 10 and len(set(steps)) == len(steps)
                     and all(isinstance(x, str) and 1 <= len(x) <= 160 for x in steps),
                     "native check lacks pinned workflow identity and reviewed runtime proof steps")
                need(check["role"] not in roles, "ambiguous native evidence role")
            if check["role"] in {"review", "security"}:
                need(check["app_id"] != row["factory_app_id"], "review or security check cannot be factory self-attestation")
            check_names.add(check["name"])
            roles.add(check["role"])
        need({"ci", "review", "security"} <= roles, "CI, review and security checks required")
        if "source" in lanes:
            need({"native-amd64", "native-arm64"} <= roles, "source lane requires exact native checks on both architectures")
    return {row["repository"]: row for row in policy["repositories"]}

def validate_intents(document, managed):
    fields(document, {"schema", "intents"}, "invalid intent ledger schema")
    need(type(document["schema"]) is int and document["schema"] == 1
         and type(document["intents"]) is list and len(document["intents"]) <= MAX_INTENTS, "invalid intent ledger")
    seen = set()
    for item in document["intents"]:
        fields(item, {"repository", "number", "base_sha", "head_sha", "lane", "reviewed_at", "files", "checked_runs", "vulnerability_hold", "publication_denied"}, "invalid intent record")
        repo = item["repository"]
        need(repo in managed and positive(item["number"]) and sha(item["base_sha"]) and sha(item["head_sha"])
             and item["base_sha"] != item["head_sha"] and item["lane"] in managed[repo]["lanes"]
             and type(item["vulnerability_hold"]) is bool and item["publication_denied"] is True, "invalid reviewed intent identity")
        need((repo, item["number"]) not in seen, "duplicate reviewed intent")
        seen.add((repo, item["number"]))
        stamp(item["reviewed_at"])
        runs = item["checked_runs"]
        need(type(runs) is list and 1 <= len(runs) <= 25, "invalid exact check evidence")
        pairs = set()
        by_pair = {(c["name"], c["app_id"]): c for c in managed[repo]["checks"]}
        for run in runs:
            need(type(run) is dict and isinstance(run.get("name"), str) and positive(run.get("app_id")), "invalid check-run receipt")
            native = by_pair.get((run["name"], run["app_id"]), {}).get("role") in NATIVE_LABEL
            fields(run, {"name", "app_id", "run_id"} | ({"job_id", "workflow_run_id"} if native else set()), "invalid check-run receipt")
            if native:
                need(positive(run["job_id"]) and positive(run["workflow_run_id"]), "missing exact native runtime job receipt")
            need(isinstance(run["name"], str) and 1 <= len(run["name"]) <= 120 and positive(run["app_id"])
                 and positive(run["run_id"]), "invalid exact check ID")
            pair = (run["name"], run["app_id"])
            need(pair not in pairs, "duplicate exact check receipt")
            pairs.add(pair)
        required = {(c["name"], c["app_id"]) for c in managed[repo]["checks"]
                    if item["lane"] == "source" or not c["role"].startswith("native-")}
        need(required <= pairs, "reviewed intent lacks exact required check-run receipts")
        need(type(item["files"]) is list and 1 <= len(item["files"]) <= MAX_ITEMS, "invalid reviewed file count")
        paths = set()
        for file in item["files"]:
            fields(file, {"path", "status", "blob_sha"}, "invalid reviewed file entry")
            validate_path(file["path"])
            need(file["path"] not in paths and file["status"] in {"added", "modified"} and sha(file["blob_sha"]), "invalid reviewed diff entry")
            paths.add(file["path"])
        if item["lane"] == "docs":
            need(paths == {"README.md"} and not item["vulnerability_hold"], "docs lane limited to reproducible README only")
        else:
            need(all(p in SOURCE_ROOTS or p.startswith(SOURCE_PREFIXES) for p in paths), "source path not allowed")
    return document["intents"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Hold("unexpected GitHub API redirect")


class GitHub:
    def __init__(self, token):
        need(isinstance(token, str) and len(token) >= 20, "missing scoped App token")
        self.token = token
        self.opener = urllib.request.build_opener(NoRedirect())

    def request(self, method, endpoint, payload=None):
        need(endpoint.startswith("/") and not endpoint.startswith("//"), "invalid API endpoint")
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        req = urllib.request.Request("https://api.github.com" + endpoint, data=body, method=method,
                                     headers={"Authorization": "Bearer " + self.token,
                                              "Accept": "application/vnd.github+json",
                                              "Content-Type": "application/json",
                                              "X-GitHub-Api-Version": "2022-11-28",
                                              "User-Agent": "hhf-factory-auto-merge"})
        try:
            with self.opener.open(req, timeout=30) as response:
                need('rel="next"' not in response.headers.get("Link", ""), "paginated evidence exceeds bounded gate")
                raw = response.read(MAX_JSON + 1)
                need(len(raw) <= MAX_JSON, "API response exceeds bound")
                return json.loads(raw)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise Hold("GitHub API unavailable or refused; no retry of ambiguous write") from exc

    def get(self, endpoint):
        return self.request("GET", endpoint)

    def merge(self, repo, number, head):
        return self.request("PUT", f"/repos/{repo}/pulls/{number}/merge",
                            {"sha": head, "merge_method": "squash", "commit_title": f"Factory reviewed change (#{number})"})

    def unresolved(self, repo, number):
        owner, name = repo.split("/")
        query = """query($owner:String!,$name:String!,$number:Int!){repository(owner:$owner,name:$name){pullRequest(number:$number){reviewThreads(first:100){nodes{isResolved} pageInfo{hasNextPage}}}}}"""
        result = self.request("POST", "/graphql", {"query": query, "variables": {"owner": owner, "name": name, "number": number}})
        need(not result.get("errors"), "review thread evidence unavailable")
        threads = result["data"]["repository"]["pullRequest"]["reviewThreads"]
        need(threads["pageInfo"]["hasNextPage"] is False and type(threads["nodes"]) is list, "review thread evidence exceeds bound")
        return any(t.get("isResolved") is not True for t in threads["nodes"])


def protected(api, repo, row, checks):
    branch = api.get(f"/repos/{repo}/branches/main")
    need(branch.get("protected") is True and sha(branch.get("commit", {}).get("sha")), "main not protected")
    need(api.get(f"/repos/{repo}/rulesets?includes_parents=true&per_page=100") == [], "ruleset bypass semantics unverified")
    p = api.get(f"/repos/{repo}/branches/main/protection")
    status = p.get("required_status_checks") or {}
    reviews = p.get("required_pull_request_reviews") or {}
    bypass = reviews.get("bypass_pull_request_allowances") or {}
    need(status.get("strict") is True and p.get("enforce_admins", {}).get("enabled") is True
         and p.get("required_conversation_resolution", {}).get("enabled") is True
         and p.get("allow_force_pushes", {}).get("enabled") is False
         and p.get("allow_deletions", {}).get("enabled") is False
         and p.get("lock_branch", {}).get("enabled") is not True
         and reviews.get("dismiss_stale_reviews") is True and reviews.get("require_last_push_approval") is True
         and positive(reviews.get("required_approving_review_count")) and not any(bypass.values()), "required protected-main controls or no-bypass proof absent")
    actual = status.get("checks")
    need(type(actual) is list and actual and len(actual) <= 25, "required app-bound checks absent")
    actual_pairs = set()
    for check in actual:
        need(isinstance(check.get("context"), str) and positive(check.get("app_id")), "required check lacks pinned GitHub App")
        pair = (check["context"], check["app_id"])
        need(pair not in actual_pairs, "duplicate branch check requirement")
        actual_pairs.add(pair)
    need(set(status.get("contexts", [])) == {x[0] for x in actual_pairs}, "unbound required status context")
    need({(c["name"], c["app_id"]) for c in checks} <= actual_pairs, "approved checks not enforced by protection")
    return branch["commit"]["sha"], actual_pairs, reviews["required_approving_review_count"]


def validate_pr(pr, repo, row, intent):
    if pr.get("merged") is True:
        need(pr.get("number") == intent["number"] and pr.get("head", {}).get("sha") == intent["head_sha"],
             "merged PR differs from reviewed intent")
        raise Hold("already merged; replay refused")
    need(pr.get("state") == "open" and pr.get("draft") is False and pr.get("locked") is False
         and pr.get("mergeable") is True and pr.get("mergeable_state") == "clean", "PR not clean, open and ready")
    need(pr.get("number") == intent["number"] and pr.get("changed_files") == len(intent["files"]), "PR identity or complete changed-file count differs")
    user = pr.get("user", {})
    need(user.get("type") == "Bot" and user.get("id") == row["factory_bot_id"]
         and user.get("login") == row["factory_bot_login"], "not factory-authored")
    head, base = pr.get("head", {}), pr.get("base", {})
    for part in (head, base):
        need((part.get("repo") or {}).get("id") == row["repository_id"]
             and (part.get("repo") or {}).get("full_name") == repo, "fork or repository identity mismatch")
    need(base.get("ref") == "main" and isinstance(head.get("ref"), str) and head["ref"].startswith("factory/")
         and head.get("sha") == intent["head_sha"] and base.get("sha") == intent["base_sha"], "stale head/base or untrusted branch")


def checks_pass(api, repo, head, required, intent, now):
    runs = api.get(f"/repos/{repo}/commits/{head}/check-runs?filter=latest&per_page=100")
    data = runs.get("check_runs", [])
    need(type(data) is list and runs.get("total_count") == len(data) and 0 < len(data) <= MAX_ITEMS, "incomplete check runs")
    accepted = {}
    for run in data:
        need(run.get("head_sha") == head and run.get("status") == "completed" and run.get("conclusion") == "success"
             and positive((run.get("app") or {}).get("id")) and isinstance(run.get("name"), str), "check failed, neutral, pending or wrong head")
        completed = stamp(run.get("completed_at"))
        need(now - MAX_AGE <= completed <= min(now, stamp(intent["reviewed_at"])) + dt.timedelta(minutes=5),
             "check-run evidence stale or postdates reviewed intent")
        pair = (run["name"], run["app"]["id"])
        need(pair not in accepted and positive(run.get("id")), "ambiguous latest check")
        accepted[pair] = run["id"]
    need(required <= set(accepted), "required check missing or wrong app identity")
    reviewed = {(r["name"], r["app_id"]): r["run_id"] for r in intent["checked_runs"]}
    need(required == set(reviewed) and all(accepted.get(pair) == run_id for pair, run_id in reviewed.items()),
         "latest required check-run differs from exact reviewed evidence")
    # Legacy status contexts are also checked, but cannot substitute for app-bound checks.
    combined = api.get(f"/repos/{repo}/commits/{head}/status?per_page=100")
    states = combined.get("statuses", [])
    need(type(states) is list and combined.get("sha") == head and combined.get("total_count") == len(states)
         and all(s.get("state") == "success" for s in states), "legacy status failed, neutral or incomplete")


def native_jobs_pass(api, repo, row, intent, head_ref, now):
    """Verify actual GitHub-hosted workflow/run/job identity, not check names alone."""
    checks = {(c["name"], c["app_id"]): c for c in row["checks"] if c["role"] in NATIVE_LABEL}
    receipts = {(x["name"], x["app_id"]): x for x in intent["checked_runs"]}
    shared_workflows = {}
    roles = set()
    for pair, check in checks.items():
        if pair not in receipts:
            need(intent["lane"] != "source", "required native runtime receipt missing")
            continue
        receipt = receipts[pair]
        run_id, job_id = receipt.get("workflow_run_id"), receipt.get("job_id")
        need(positive(run_id) and positive(job_id), "missing exact native job identity")
        run = api.get(f"/repos/{repo}/actions/runs/{run_id}")
        job = api.get(f"/repos/{repo}/actions/jobs/{job_id}")
        head, base = intent["head_sha"], intent["base_sha"]
        for ref in (base, head):
            workflow = api.get(f"/repos/{repo}/contents/{check['workflow_path']}?ref={ref}")
            need(workflow.get("type") == "file" and workflow.get("path") == check["workflow_path"]
                 and workflow.get("sha") == check["workflow_blob_sha"], "trusted workflow blob changed since enrollment")
        associations = run.get("pull_requests")
        need(run.get("id") == run_id and run.get("workflow_id") == check["workflow_id"]
             and run.get("path") == check["workflow_path"] and run.get("event") == "pull_request"
             and run.get("head_branch") == head_ref and run.get("head_sha") == head
             and run.get("status") == "completed" and run.get("conclusion") == "success"
             and positive(run.get("run_attempt")) and (run.get("repository") or {}).get("id") == row["repository_id"]
             and (run.get("head_repository") or {}).get("id") == row["repository_id"]
             and type(associations) is list and len(associations) == 1,
             "native workflow run identity, event, source repository or result differs")
        assoc = associations[0]
        need(assoc.get("number") == intent["number"] and (assoc.get("head") or {}).get("sha") == head
             and (assoc.get("base") or {}).get("sha") == base, "native workflow run not bound to exact reviewed PR/base")
        need(job.get("id") == job_id and job.get("run_id") == run_id and job.get("run_attempt") == run["run_attempt"]
             and job.get("head_sha") == head and job.get("name") == check["name"]
             and job.get("check_run_url") == f"https://api.github.com/repos/{repo}/check-runs/{receipt['run_id']}"
             and job.get("status") == "completed" and job.get("conclusion") == "success"
             and job.get("labels") == [NATIVE_LABEL[check["role"]]]
             and job.get("runner_group_name") == "GitHub Actions"
             and isinstance(job.get("runner_name"), str) and re.fullmatch(r"GitHub Actions [0-9]+", job["runner_name"]),
             "native job identity, latest run attempt, GitHub-hosted architecture or conclusion differs")
        completed = stamp(job.get("completed_at"))
        need(now - MAX_AGE <= completed <= min(now, stamp(intent["reviewed_at"])) + dt.timedelta(minutes=5),
             "native job evidence stale or postdates reviewed intent")
        steps = job.get("steps")
        need(type(steps) is list and 1 <= len(steps) <= MAX_ITEMS, "native runtime step evidence incomplete")
        for name in check["runtime_steps"]:
            matches = [step for step in steps if step.get("name") == name]
            need(len(matches) == 1 and matches[0].get("status") == "completed"
                 and matches[0].get("conclusion") == "success", "trusted native runtime proof step absent, skipped or failed")
        previous = shared_workflows.setdefault(check["workflow_id"], (run_id, run["run_attempt"]))
        need(previous == (run_id, run["run_attempt"]), "mixed or partial rerun native evidence")
        roles.add(check["role"])
    if intent["lane"] == "source":
        need(set(NATIVE_LABEL) == roles, "both native architecture runtime jobs must pass")


def approvals(api, repo, number, head, row, count, intent, now):
    records = api.get(f"/repos/{repo}/pulls/{number}/reviews?per_page=100")
    need(type(records) is list and len(records) <= MAX_ITEMS, "review evidence incomplete")
    latest = {}
    for review in records:
        user = review.get("user") or {}
        state = review.get("state")
        need(state in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED", "COMMENTED", "PENDING"}, "unknown review state")
        if state in {"COMMENTED", "PENDING"}:
            continue
        uid = user.get("id")
        need(positive(uid) and positive(review.get("id")), "invalid review identity")
        if uid not in latest or review["id"] > latest[uid]["id"]:
            latest[uid] = review
    need(not any(r["state"] == "CHANGES_REQUESTED" for r in latest.values()), "unresolved changes requested")
    good = set()
    for uid in row["reviewer_ids"]:
        if uid not in latest or latest[uid]["state"] != "APPROVED" or latest[uid].get("commit_id") != head:
            continue
        submitted = stamp(latest[uid].get("submitted_at"))
        if now - MAX_AGE <= submitted <= min(now, stamp(intent["reviewed_at"])) + dt.timedelta(minutes=5):
            good.add(uid)
    need(len(good) >= count, "missing independent approved review of exact head")
    need(not api.unresolved(repo, number), "unresolved inline review thread")


def verify_scope(api, row):
    scoped = api.get("/installation/repositories?per_page=100")
    repositories = scoped.get("repositories")
    need(scoped.get("total_count") == 1 and type(repositories) is list and len(repositories) == 1
         and repositories[0].get("id") == row["repository_id"]
         and repositories[0].get("full_name") == row["repository"], "App token is not scoped to exactly one managed repository")


def publication_denied(publication, slug):
    need(type(publication.get("enabled")) is bool and type(publication.get("releases")) is list, "invalid publication policy")
    if publication["enabled"]:
        for release in publication["releases"]:
            target = release.get("target") if isinstance(release, dict) else None
            need(isinstance(target, str) and target.count("/") == 1 and all(SLUG.fullmatch(x) for x in target.split("/"))
                 and sha(release.get("recipe_sha")), "invalid live publication approval")
            need(target.split("/", 1)[0] != slug, "publication authorization conflicts with source-only merge")


def generated_readme(slug):
    spec = importlib.util.spec_from_file_location("scaffold", ROOT / "scripts" / "recipe-scaffold.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    meta = load("repository-docs/" + slug + ".json")
    # Existing renderer validates reviewed metadata against the canonical catalog.
    return module.generate(meta, load("catalog.json"))["README.md"].encode("utf-8")


def diff_matches(api, repo, intent, render):
    files = api.get(f"/repos/{repo}/pulls/{intent['number']}/files?per_page=100")
    need(type(files) is list and 0 < len(files) <= MAX_ITEMS, "changed files unavailable")
    actual = []
    for file in files:
        path, status, blob = file.get("filename"), file.get("status"), file.get("sha")
        validate_path(path)
        need(status in {"added", "modified"} and sha(blob) and not file.get("previous_filename"), "rename/delete or invalid blob refused")
        actual.append({"path": path, "status": status, "blob_sha": blob})
        if intent["lane"] == "source":
            patch = file.get("patch")
            need(isinstance(patch, str) and len(patch) <= 200000, "source diff patch absent or too large")
            changes = [line[1:] for line in patch.splitlines() if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))]
            need(changes and not any(SENSITIVE_DIFF.search(line) for line in changes), "source diff contains sensitive content")
    key = lambda x: x["path"]
    need(sorted(actual, key=key) == sorted(intent["files"], key=key), "reviewed file/blob set differs")
    if intent["lane"] == "docs":
        info = api.get(f"/repos/{repo}/contents/README.md?ref={intent['head_sha']}")
        need(info.get("type") == "file" and info.get("path") == "README.md" and info.get("encoding") == "base64"
             and info.get("sha") == intent["files"][0]["blob_sha"], "generated README blob identity differs")
        try:
            raw = base64.b64decode(info["content"].replace("\n", ""), validate=True)
        except (ValueError, KeyError) as exc:
            raise Hold("generated README unreadable") from exc
        need(raw == render(), "documentation is not reproducible from reviewed central metadata")


def evaluate(api, row, intent, publication, render, now=None):
    repo, number, head = row["repository"], intent["number"], intent["head_sha"]
    now = now or dt.datetime.now(dt.timezone.utc)
    need(now - MAX_AGE <= stamp(intent["reviewed_at"]) <= now + dt.timedelta(minutes=5), "reviewed intent stale")
    info = api.get(f"/repos/{repo}")
    need(info.get("id") == row["repository_id"] and info.get("full_name") == repo
         and info.get("default_branch") == "main" and info.get("archived") is False
         and info.get("disabled") is False and info.get("allow_squash_merge") is True, "repository identity/settings differ")
    pr = api.get(f"/repos/{repo}/pulls/{number}")
    validate_pr(pr, repo, row, intent)
    checks = [c for c in row["checks"] if intent["lane"] == "source" or not c["role"].startswith("native-")]
    main, required, count = protected(api, repo, row, checks)
    need(main == intent["base_sha"], "protected base moved")
    compare = api.get(f"/repos/{repo}/compare/{main}...{head}")
    need(compare.get("status") == "ahead" and compare.get("behind_by") == 0 and positive(compare.get("ahead_by")), "head not based on exact current main")
    diff_matches(api, repo, intent, render)
    publication_denied(publication, row["slug"])
    checks_pass(api, repo, head, required, intent, now)
    native_jobs_pass(api, repo, row, intent, pr["head"]["ref"], now)
    approvals(api, repo, number, head, row, count, intent, now)
    # Final fresh PR/base check immediately before compare-and-swap. GitHub
    # branch protection enforces strict up-to-date status and reviews on merge.
    fresh_pr = api.get(f"/repos/{repo}/pulls/{number}")
    validate_pr(fresh_pr, repo, row, intent)
    need(fresh_pr["head"]["ref"] == pr["head"]["ref"], "factory branch moved during evaluation")
    newest_main, newest_required, newest_count = protected(api, repo, row, checks)
    need((newest_main, newest_required, newest_count) == (main, required, count), "base or protection moved during evaluation")
    checks_pass(api, repo, head, required, intent, now)
    native_jobs_pass(api, repo, row, intent, pr["head"]["ref"], now)
    approvals(api, repo, number, head, row, count, intent, now)
    return {"repository": repo, "number": number, "head_sha": head, "base_sha": main,
            "lane": intent["lane"], "vulnerability_hold": intent["vulnerability_hold"], "publication_denied": True}


def apply_one(api, row, intent, publication, render, execute=False, now=None, guard=lambda: None):
    result = evaluate(api, row, intent, publication, render, now)
    if not execute:
        return dict(result, state="eligible-no-write")
    guard()
    try:
        reply = api.merge(row["repository"], intent["number"], intent["head_sha"])
        need(reply.get("merged") is True and sha(reply.get("sha")), "merge refused or ambiguous response")
        readback = api.get(f"/repos/{row['repository']}/pulls/{intent['number']}")
        need(readback.get("merged") is True and readback.get("merge_commit_sha") == reply["sha"]
             and readback.get("head", {}).get("sha") == intent["head_sha"], "merge readback differs")
    except (Hold, KeyError, TypeError, OSError) as exc:
        raise MergeUncertain("merge refused or ambiguous; stop this repository and reconcile without retry") from exc
    return dict(result, state="merged", merge_commit_sha=reply["sha"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("plan", help="Validate central policy and emit a secretless repository matrix")
    a = sub.add_parser("apply", help="Evaluate reviewed exact intents for one repository")
    a.add_argument("--repository", required=True)
    a.add_argument("--execute", action="store_true", help="Allow one exact-head merge only after all live gates")
    args = p.parse_args()
    policy = load("auto-merge-policy.json")
    managed = validate_policy(policy, load("catalog.json"))
    intents = validate_intents(load("merge-intents.json"), managed)
    if args.command == "plan":
        repos = sorted({i["repository"] for i in intents}) if policy["enabled"] else []
        print(json.dumps({"enabled": bool(policy["enabled"] and repos), "matrix": {"include": [
            {"repository": r, "repository_name": r.split("/", 1)[1]} for r in repos]}}, separators=(",", ":")))
        return 0
    need(policy["enabled"] and args.repository in managed, "auto-merge disabled or repository not enrolled")
    if args.execute:
        need(os.environ.get("GITHUB_REPOSITORY") == FACTORY and os.environ.get("GITHUB_REF") == "refs/heads/main"
             and os.environ.get("GITHUB_EVENT_NAME") in {"schedule", "workflow_dispatch"}
             and os.environ.get("FACTORY_AUTO_MERGE_ENABLED") == "true", "live merge is restricted to enabled central main job")
    row = managed[args.repository]
    api = GitHub(os.environ.get("MERGE_APP_TOKEN"))
    if args.execute:
        need(os.environ.get("FACTORY_APP_ID") == str(row["factory_app_id"]), "configured App ID differs from reviewed policy")
    verify_scope(api, row)
    publication = load("publication-policy.json")
    def central_guard():
        if args.execute:
            current = api.get(f"/repos/{FACTORY}/branches/main")
            need(sha(os.environ.get("GITHUB_SHA")) and current.get("protected") is True
                 and current.get("commit", {}).get("sha") == os.environ["GITHUB_SHA"],
                 "central reviewed policy head moved or is unprotected")
    held = False
    for intent in intents:
        if intent["repository"] != args.repository:
            continue
        try:
            result = apply_one(api, row, intent, publication, lambda: generated_readme(row["slug"]), args.execute, guard=central_guard)
            print(json.dumps(result, separators=(",", ":")))
        except MergeUncertain as exc:
            print(json.dumps({"repository": args.repository, "number": intent["number"], "state": "hold", "reason": str(exc)}, separators=(",", ":")))
            return 2
        except Hold as exc:
            if str(exc) == "already merged; replay refused":
                print(json.dumps({"repository": args.repository, "number": intent["number"], "state": "already-merged-no-write"}, separators=(",", ":")))
            else:
                held = True
                print(json.dumps({"repository": args.repository, "number": intent["number"], "state": "hold", "reason": str(exc)}, separators=(",", ":")))
    return 2 if held else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Hold, KeyError, TypeError, OSError, json.JSONDecodeError) as exc:
        # Do not expose API-response bodies, URLs with credentials, or secret values.
        print("auto-merge refused: " + (str(exc) if isinstance(exc, Hold) else "invalid or incomplete evidence"), file=sys.stderr)
        sys.exit(1)
