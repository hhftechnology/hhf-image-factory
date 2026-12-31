#!/usr/bin/env python3
"""Fail-closed central auto-merge of reviewed recipe intents; never publishes images."""
import argparse
import base64
import datetime as dt
import importlib.util
import hashlib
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
FACTORY_ID = 1518475798
FACTORY_REQUIRED_CHECKS = [{"name": "Validate factory gate", "app_id": 15368},
                           {"name": "Validate fleet rollout", "app_id": 15368}]
FACTORY_WORKFLOW_ID = 474718464
FACTORY_WORKFLOW_PATH = ".github/workflows/validate-workflows.yml"
FLEET_WORKFLOW_ID = 475690227
FLEET_WORKFLOW_PATH = ".github/workflows/fleet-rollout.yml"
CENTRAL_WORKFLOW_PROFILES = ((FACTORY_REQUIRED_CHECKS[0]["name"], FACTORY_WORKFLOW_ID, FACTORY_WORKFLOW_PATH),
                             (FACTORY_REQUIRED_CHECKS[1]["name"], FLEET_WORKFLOW_ID, FLEET_WORKFLOW_PATH))
NATIVE_WORKFLOW = ".github/workflows/native-acceptance.yml"
ASH_REPO = OWNER + "/hhf-image-ash"
ASH_DOCS_CHECK = "HHF Ash deterministic docs gate"
ASH_DOCS_WORKFLOW = ".github/workflows/ash-docs-proof.yml"
ASH_VERIFIER_FILES = ("scripts/ash-docs-proof.py", "scripts/ash-docs-proof.yml.template",
                      "scripts/auto-merge.py", "scripts/fleet-rollout.py",
                      "scripts/recipe-scaffold.py", "scripts/released-rescan.py")
ASH_DOCS_STEPS = ["Checkout only immutable central verifier, never the recipe PR",
                  "Verify exact centrally reviewed Ash README diff"]
ASH_REQUIRED = {(ASH_DOCS_CHECK,15368,"ci"),("CodeRabbit",347564,"review"),
                ("Socket Security: Project Report",156372,"security"),
                ("Socket Security: Pull Request Alerts",156372,"security")}
NATIVE_STEPS = ["Verify exact same-repository recipe PR", "Test native guard and install pinned native security scanners", "Build, smoke-test and scan locally"]
# Exact reviewed current smoke/fixture blobs from supported recipe layouts.
# Upgrading proof content requires explicit central profile review/bootstrap, not
# an intent with a caller-supplied verifier path or a new smoke program.
NATIVE_SMOKE = {
    "coturn": {"smoke.sh":"b73d6899c434c5d9f8f032413d39ddc82df2e887","private-smoke.conf":"230b31fbd2a4a89fbf3eecdf0410681f60fda516"},
    "rsyslog": {"smoke.sh":"bee6a2ce68f976370d52230f9e82e096e1a791fe","rsyslog_smoke.py":"1939970f159899ae8b96fd9c94307a2a723aea8e"},
    "radicale": {"smoke.sh":"e00b46385b71806a47227c262aea1e64b9918bdd","integration.py":"f5b3953116ddafe7399cd0187265e36126e6a08b"},
    "unbound": {"smoke.sh":"dfd0f4258bc1e7178dc4c01e536839c2a17e03b7","unbound_smoke.py":"01eaa3709cc39d59595e0ef7e50456f59cc0e33d"},
    "newt": {"smoke.sh":"c4fd478f30915fd34f39efd4ab8793abc7ab95dc"},
    "registry": {"smoke.sh":"5a5a0d7145e4863e90ce95c884c959a773db442b","registry_smoke.py":"beb5318a674e9e086eed1b17178e002ca8c3b7fd"},
    "pgbouncer": {"smoke.sh":"6dd7072330a318a5fdd89da2431de2842361cd53"},
    "redis": {"smoke.sh":"83aea5c0c915a72b7f4410630747e1fd8f6d180d","stateful.sh":"57b0fa1e46810bd09ac06a81562a75e6858815c7"},
    "pocket-id": {"smoke.sh":"d9796b1c70dce95db3e138da44d6e69463129cff","auth_negative.py":"7e53f53b670767c6a0c851d4de4814f6ba964977"},
    "python": {"smoke.sh":"865ad6c652b1cac323fa3ed23fc0fb86d0ce8418"},
    "beszel": {"smoke.sh":"21d335ad4cc9a0f1b34f88cb4c32228fd28458c6"},
    "prometheus": {"smoke.sh":"55b3e16cfcdf55d25128b058cac02e5aade3ec30"},
    "syncthing": {"smoke.sh":"52179f25191914fb32c236a989dbb53939bf2442"},
    "adguard": {"smoke.sh":"f7233f0bb0561b90e0c2b92b656642cb4fe2360f"},
}
NATIVE_UNIT_BLOB = "58ad2656cae26a8174a5527ef3e22e2d721b2d2f"
SHA = re.compile(r"[0-9a-f]{40}\Z")
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z")
SENSITIVE = re.compile(r"(?:^|[/_.-])(?:auth(?:entication|orization)?|credential[s]?|secret[s]?|token[s]?|iam|permission[s]?|publisher|publish|promotion|security|policy|key[s]?|signing|workflows?)(?:$|[/_.-])", re.I)
SENSITIVE_DIFF = re.compile(r"\b(?:auth(?:entication|orization)?|credential[s]?|secret[s]?|token[s]?|iam|permission[s]?|publisher|publish|promotion|security[-_ ]policy|private[-_ ]key|privileged|cap_add|id-token|pull_request_target|write-all|force-push)\b", re.I)
SOURCE_ROOTS = {"Dockerfile", "arch.dockerfile", "README.md", "compose.yml", ".gitignore", ".gitattributes", ".dockerignore"}
SOURCE_PREFIXES = ("build/", "rootfs/", "docs/")
NATIVE_LABEL = {"native-amd64": "ubuntu-24.04", "native-arm64": "ubuntu-24.04-arm"}
WORKFLOW_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml\Z")
MAX_JSON = 4 * 1024 * 1024
MAX_ITEMS = 100
MAX_BLOB = 128 * 1024
MAX_LINES = 4000
MAX_TREE = 10000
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


def blob_sha(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def native_profile(row):
    need(row["slug"] in NATIVE_SMOKE, "unsupported native verifier profile")
    workflow = (ROOT / "scripts/native-pr-proof.yml.template").read_text(encoding="utf-8").replace("@@REPOSITORY@@", row["repository"]).encode()
    runner = (ROOT / "scripts/native-pr-proof.py.template").read_text(encoding="utf-8").encode()
    return {NATIVE_WORKFLOW: blob_sha(workflow), "tests/native.py": blob_sha(runner),
            "tests/test_native.py": NATIVE_UNIT_BLOB,
            **{"tests/" + p: b for p,b in NATIVE_SMOKE[row["slug"]].items()}}


def validate_native_profile(row, check):
    proof = native_profile(row)
    need(check["workflow_path"] == NATIVE_WORKFLOW and check["workflow_blob_sha"] == proof[NATIVE_WORKFLOW]
         and check["proof_files"] == proof and check["runtime_steps"] == NATIVE_STEPS
         and check["name"] == check["role"] and check["app_id"] == 15368,
         "unsupported or incomplete canonical native verifier profile")
    return proof


def ash_docs_check(row, check):
    return row["repository"] == ASH_REPO and check.get("role") == "ci"


def validate_ash_docs_profile(row):
    if row["repository"] != ASH_REPO:
        return
    need(row["repository_id"] == 1519239698 and row["factory_app_id"] == 6478069
         and row["factory_bot_login"] == "hhf-image-factory[bot]" and row["factory_bot_id"] == 375892830
         and row["lanes"] == ["docs"] and row["reviewer_ids"] == [136622811]
         and {(c["name"],c["app_id"],c["role"]) for c in row["checks"]} == ASH_REQUIRED,
         "Ash pilot requires exact docs-only identity and independent reviewed check roles")
    check = next(c for c in row["checks"] if ash_docs_check(row,c))
    need(positive(check["workflow_id"]) and sha(check["verifier_sha"])
         and check["workflow_path"] == ASH_DOCS_WORKFLOW and check["runtime_steps"] == ASH_DOCS_STEPS,
         "Ash docs proof workflow identity/steps invalid")
    expected = (ROOT/"scripts/ash-docs-proof.yml.template").read_text(encoding="utf-8").replace(
        "@@FACTORY_VERIFIER_SHA@@",check["verifier_sha"]).encode()
    need(check["workflow_blob_sha"] == blob_sha(expected), "Ash docs gate workflow differs from pinned canonical template")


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
            extra = ({"workflow_id", "workflow_path", "workflow_blob_sha", "runtime_steps", "proof_files"} if native else
                     {"workflow_id", "workflow_path", "workflow_blob_sha", "runtime_steps", "verifier_sha"} if ash_docs_check(row,check) else set())
            fields(check, {"name", "app_id", "role"} | extra, "invalid check entry")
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
                validate_native_profile(row, check)
                need(check["role"] not in roles, "ambiguous native evidence role")
            if check["role"] in {"review", "security"}:
                need(check["app_id"] != row["factory_app_id"], "review or security check cannot be factory self-attestation")
            check_names.add(check["name"])
            roles.add(check["role"])
        need({"ci", "review", "security"} <= roles, "CI, review and security checks required")
        validate_ash_docs_profile(row)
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
            check = by_pair.get((run["name"], run["app_id"]), {})
            workflow = check.get("role") in NATIVE_LABEL or ash_docs_check(managed[repo],check)
            fields(run, {"name", "app_id", "run_id"} | ({"job_id", "workflow_run_id"} if workflow else set()), "invalid check-run receipt")
            if workflow:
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
    """Verify actual GitHub-hosted native or Ash docs workflow/run/job identity."""
    checks = {(c["name"], c["app_id"]): c for c in row["checks"]
              if c["role"] in NATIVE_LABEL or ash_docs_check(row,c)}
    receipts = {(x["name"], x["app_id"]): x for x in intent["checked_runs"]}
    shared_workflows = {}
    roles = set()
    for pair, check in checks.items():
        if pair not in receipts:
            need(intent["lane"] != "source" and not ash_docs_check(row,check), "required workflow proof receipt missing")
            continue
        receipt = receipts[pair]
        if ash_docs_check(row,check):
            validate_ash_docs_profile(row)
            workflow = api.get(f"/repos/{repo}/actions/workflows/{check['workflow_id']}")
            need(workflow.get("id") == check["workflow_id"] and workflow.get("path") == ASH_DOCS_WORKFLOW
                 and workflow.get("state") == "active", "Ash docs workflow registration differs")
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
             and job.get("labels") == [NATIVE_LABEL.get(check["role"],"ubuntu-24.04")]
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


def verify_ash_verifier_pin(api, expected, row):
    """Independently attest all executable verifier dependencies using central read scope."""
    validate_ash_docs_profile(row)
    check = next(c for c in row["checks"] if ash_docs_check(row,c))
    pin = check["verifier_sha"]
    if pin != expected:
        relation = api.get(f"/repos/{FACTORY}/compare/{pin}...{expected}")
        need(relation.get("status") == "ahead" and relation.get("behind_by") == 0
             and positive(relation.get("ahead_by")) and relation.get("base_commit",{}).get("sha") == pin
             and relation.get("merge_base_commit",{}).get("sha") == pin,
             "Ash verifier pin is not an ancestor of exact protected central main")
    approved = exact_tree(api, FACTORY, expected)
    pinned = approved if pin == expected else exact_tree(api, FACTORY, pin)
    for path in ASH_VERIFIER_FILES:
        entry = approved.get(path)
        need(entry is not None and entry[:2] == ("100644","blob") and pinned.get(path) == entry,
             "Ash verifier pin has missing, modified or nonregular trusted dependency")
        # Independently verify actual Git blob bytes; the target verifier cannot
        # attest its own executable identity to this central authority.
        exact_blob(api, FACTORY, entry[2])


def verify_central_workflow(api, expected, name, workflow_id, workflow_path):
    workflow = api.get(f"/repos/{FACTORY}/actions/workflows/{workflow_id}")
    need(workflow.get("id") == workflow_id and workflow.get("path") == workflow_path
         and workflow.get("state") == "active", "central validation workflow identity differs")
    result = api.get(f"/repos/{FACTORY}/actions/workflows/{workflow_id}/runs?branch=main&event=push&head_sha={expected}&per_page=100")
    runs = result.get("workflow_runs")
    need(result.get("total_count") == 1 and type(runs) is list and len(runs) == 1,
         "missing or ambiguous exact central main validation run")
    run = runs[0]
    need(positive(run.get("id")) and positive(run.get("run_attempt"))
         and run.get("workflow_id") == workflow_id and run.get("path") == workflow_path
         and run.get("head_branch") == "main" and run.get("head_sha") == expected and run.get("event") == "push"
         and (run.get("repository") or {}).get("id") == FACTORY_ID
         and (run.get("head_repository") or {}).get("id") == FACTORY_ID,
         "central current-main validation run identity differs")
    if workflow_id == FACTORY_WORKFLOW_ID:
        need(run.get("status") == "completed" and run.get("conclusion") == "success",
             "full factory validation must finish successfully")
    else:
        # Fleet validation is a prerequisite of the same push's downstream
        # plan/writer jobs; assert the unique validation job itself below.
        need(run.get("status") in {"completed","in_progress"}
             and (run.get("status") != "completed" or run.get("conclusion") == "success"),
             "central fleet validation workflow failed or has not started")
    jobs = api.get(f"/repos/{FACTORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")
    entries = jobs.get("jobs")
    need(type(entries) is list and jobs.get("total_count") == len(entries) and 0 < len(entries) <= MAX_ITEMS,
         "central validation job inventory incomplete")
    matches = [j for j in entries if j.get("name") == name]
    need(len(matches) == 1, "central trusted validation job missing or ambiguous")
    job = matches[0]
    need(positive(job.get("id")) and job.get("run_id") == run["id"] and job.get("run_attempt") == run["run_attempt"]
         and job.get("head_sha") == expected and job.get("name") == name and job.get("status") == "completed"
         and job.get("conclusion") == "success" and job.get("labels") == ["ubuntu-24.04"]
         and job.get("runner_group_name") == "GitHub Actions",
         "central exact latest validation job failed or differs")
    link = job.get("check_run_url")
    prefix = f"https://api.github.com/repos/{FACTORY}/check-runs/"
    need(link == prefix + str(job["id"]), "central job check-run link invalid")
    check = api.get(f"/repos/{FACTORY}/check-runs/{job['id']}")
    need(check.get("id") == job["id"] and check.get("head_sha") == expected
         and check.get("name") == name and check.get("status") == "completed"
         and check.get("conclusion") == "success" and (check.get("app") or {}).get("id") == 15368,
         "central exact Actions check-run differs")
    latest = api.get(f"/repos/{FACTORY}/actions/runs/{run['id']}")
    need(all(latest.get(k) == run.get(k) for k in
             ("id","workflow_id","path","head_branch","head_sha","event","status","conclusion","run_attempt")),
         "central validation rerun or identity changed")


def verify_central(api, expected, managed=None):
    need(sha(expected), "missing exact central workflow head")
    row = {"repository": FACTORY, "repository_id": FACTORY_ID}
    verify_scope(api, row)
    info = api.get(f"/repos/{FACTORY}")
    need(info.get("id") == FACTORY_ID and info.get("full_name") == FACTORY
         and info.get("default_branch") == "main" and info.get("archived") is False
         and info.get("disabled") is False, "central repository identity differs")
    current, required, reviews = protected(api, FACTORY, row, FACTORY_REQUIRED_CHECKS)
    need(current == expected and required == {(c["name"],c["app_id"]) for c in FACTORY_REQUIRED_CHECKS},
         "central reviewed policy head or exact required validation contexts differ")
    for name, workflow_id, workflow_path in CENTRAL_WORKFLOW_PROFILES:
        verify_central_workflow(api, expected, name, workflow_id, workflow_path)
    if managed is not None and ASH_REPO in managed:
        verify_ash_verifier_pin(api, expected, managed[ASH_REPO])
    final, final_required, final_reviews = protected(api, FACTORY, row, FACTORY_REQUIRED_CHECKS)
    need((final,final_required,final_reviews) == (expected,required,reviews),
         "central main or protection changed during validation")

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


def exact_tree(api, repo, commit):
    obj = api.get(f"/repos/{repo}/git/commits/{commit}")
    tree = obj.get("tree", {}).get("sha")
    need(obj.get("sha") == commit and sha(tree), "exact commit tree unavailable")
    data = api.get(f"/repos/{repo}/git/trees/{tree}?recursive=1")
    entries = data.get("tree")
    need(data.get("sha") == tree and data.get("truncated") is False and type(entries) is list
         and len(entries) <= MAX_TREE, "complete bounded tree unavailable")
    result = {}
    paths = set()
    for e in entries:
        p, mode, kind, blob = e.get("path"), e.get("mode"), e.get("type"), e.get("sha")
        need(isinstance(p, str) and p and p not in paths and sha(blob), "invalid or duplicate tree entry")
        paths.add(p)
        if mode == "040000" and kind == "tree":
            continue
        need((kind == "blob" and mode in {"100644", "100755", "120000"})
             or (kind == "commit" and mode == "160000"), "unsupported tree entry")
        result[p] = (mode, kind, blob)
    return result


def exact_blob(api, repo, blob):
    data = api.get(f"/repos/{repo}/git/blobs/{blob}")
    need(data.get("sha") == blob and data.get("encoding") == "base64"
         and type(data.get("size")) is int and 0 <= data["size"] <= MAX_BLOB
         and isinstance(data.get("content"), str), "bounded exact blob unavailable")
    try:
        raw = base64.b64decode(data["content"].replace("\n", ""), validate=True)
        decoded = raw.decode("utf-8")
    except (ValueError, UnicodeError) as exc:
        raise Hold("binary or invalid blob refused") from exc
    need(len(raw) == data["size"] and blob_sha(raw) == blob
         and "\0" not in decoded, "git blob identity or text differs")
    return raw


def inspect_patch(old, new, file):
    # Apply every hunk to exact Git objects. Patch is only acceptable if it
    # reconstructs the reviewed head byte for byte, with matching line counts.
    patch = file.get("patch")
    need(isinstance(patch, str) and len(patch) <= 2 * MAX_BLOB, "source diff patch absent or too large")
    before = old.decode("utf-8").splitlines(keepends=True)
    after = new.decode("utf-8").splitlines(keepends=True)
    need(len(before) <= MAX_LINES and len(after) <= MAX_LINES, "source diff line count exceeds bound")
    # Reject CRLF and non-LF Unicode separators rather than ambiguously parsing.
    need(all(not line.endswith(("\r", "\r\n", "\v", "\f", "\x85", "\u2028", "\u2029", "\x1c", "\x1d", "\x1e"))
             for line in before + after), "unsupported text line endings")
    lines = patch.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    pos = i = plus = minus = 0
    output = []
    while i < len(lines):
        h = re.fullmatch(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?", lines[i])
        need(h is not None, "invalid or truncated hunk header")
        a, ac, b, bc = (int(h[1]), int(h[2] or 1), int(h[3]), int(h[4] or 1))
        start = a - 1 if ac else a
        out_start = b - 1 if bc else b
        need(pos <= start <= len(before) and start + ac <= len(before), "invalid hunk bounds")
        output.extend(before[pos:start])
        pos = start
        need(len(output) == out_start, "inconsistent hunk output location")
        i += 1
        removed = added = 0
        while i < len(lines) and not lines[i].startswith("@@ "):
            line = lines[i]
            need(line and line[0] in " +-", "invalid hunk body")
            prefix, content = line[0], line[1:] + "\n"
            i += 1
            if i < len(lines) and lines[i] == r"\ No newline at end of file":
                content = content[:-1]
                i += 1
            if prefix in " -":
                need(pos < len(before) and before[pos] == content, "hunk does not match exact base blob")
                pos += 1
                removed += 1
            if prefix in " +":
                output.append(content)
                added += 1
            if prefix != " ":
                need(not SENSITIVE_DIFF.search(content), "source diff contains sensitive content")
                plus += prefix == "+"
                minus += prefix == "-"
        need(removed == ac and added == bc, "truncated or inconsistent hunk")
    output.extend(before[pos:])
    need((plus or minus) and type(file.get("additions")) is int and type(file.get("deletions")) is int
         and type(file.get("changes")) is int and plus == file["additions"] and minus == file["deletions"]
         and plus + minus == file["changes"] and output == after, "incomplete patch or changed-line totals differ")


def diff_matches(api, repo, intent, render, checks, row):
    base = exact_tree(api, repo, intent["base_sha"])
    head = exact_tree(api, repo, intent["head_sha"])
    for check in checks:
        if ash_docs_check(row,check):
            validate_ash_docs_profile(row)
            entry = ("100644","blob",check["workflow_blob_sha"])
            need(base.get(ASH_DOCS_WORKFLOW) == entry and head.get(ASH_DOCS_WORKFLOW) == entry,
                 "Ash docs gate workflow not exact unchanged regular blob")
            continue
        if check["role"] not in NATIVE_LABEL:
            continue
        proof = validate_native_profile(row, check)
        required_tests = {p for p in proof if p.startswith("tests/")}
        need(all({p for p in tree if p.startswith("tests/")} == required_tests for tree in (base, head)),
             "unsupported or incomplete canonical native verifier tree")
        for path, blob in proof.items():
            entry = base.get(path)
            need(entry is not None and entry[0] in {"100644", "100755"} and entry[1:] == ("blob", blob)
                 and head.get(path) == entry, "reviewed native proof dependency changed")
    changed = {p for p in base.keys() | head.keys() if base.get(p) != head.get(p)}
    need(0 < len(changed) <= MAX_ITEMS and changed == {f["path"] for f in intent["files"]},
         "complete exact tree diff differs from reviewed file set")
    files = api.get(f"/repos/{repo}/pulls/{intent['number']}/files?per_page=100")
    need(type(files) is list and len(files) == len(changed), "changed files unavailable")
    actual = []
    for file in files:
        path, status, blob = file.get("filename"), file.get("status"), file.get("sha")
        validate_path(path)
        need(path in changed and path in head and status == ("modified" if path in base else "added")
             and not file.get("previous_filename") and head[path][2] == blob,
             "rename/delete or invalid blob refused")
        mode, kind, _ = head[path]
        need(kind == "blob" and mode in {"100644", "100755"} and
             (path not in base or base[path][:2] == (mode, kind)) and
             (path in base or mode == "100644"), "nonregular or changed executable mode refused")
        actual.append({"path": path, "status": status, "blob_sha": blob})
        raw = exact_blob(api, repo, blob)
        if intent["lane"] == "source":
            need(path in SOURCE_ROOTS or path.startswith(SOURCE_PREFIXES), "source path not allowed")
            old = exact_blob(api, repo, base[path][2]) if path in base else b""
            inspect_patch(old, raw, file)
        else:
            need(path == "README.md" and raw == render(), "documentation is not reproducible from reviewed central metadata")
    key = lambda x: x["path"]
    need(sorted(actual, key=key) == sorted(intent["files"], key=key), "reviewed file/blob set differs")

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
    diff_matches(api, repo, intent, render, checks, row)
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


def rehearsal_context(managed, intents):
    expected = {"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":FACTORY,"GITHUB_REF":"refs/heads/main",
                "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":OWNER,
                "GITHUB_TRIGGERING_ACTOR":OWNER,"GITHUB_REF_PROTECTED":"true",
                "FACTORY_AUTO_MERGE_ENABLED":"false"}
    need(all(os.environ.get(k) == v for k,v in expected.items()), "rehearsal is restricted to protected owner dispatch with writer disabled")
    repo = OWNER + "/hhf-image-ash"
    need(set(managed) == {repo} and managed[repo]["repository_id"] == 1519239698
         and len(intents) == 1 and intents[0]["repository"] == repo and intents[0]["lane"] == "docs",
         "rehearsal requires exactly one reviewed Ash docs intent")
    validate_ash_docs_profile(managed[repo])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("plan", help="Validate central policy and emit a secretless repository matrix")
    central = sub.add_parser("central-guard", help="Verify central-only read token and protected current main before minting target token")
    central.add_argument("--rehearsal", action="store_true")
    a = sub.add_parser("apply", help="Evaluate reviewed exact intents for one repository")
    a.add_argument("--repository", required=True)
    mode = a.add_mutually_exclusive_group()
    mode.add_argument("--execute", action="store_true", help="Allow one exact-head merge only after all live gates")
    mode.add_argument("--rehearsal", action="store_true", help="Run the single Ash pilot gate with read-only tokens")
    args = p.parse_args()
    policy = load("auto-merge-policy.json")
    managed = validate_policy(policy, load("catalog.json"))
    intents = validate_intents(load("merge-intents.json"), managed)
    if args.command == "plan":
        repos = sorted({i["repository"] for i in intents}) if policy["enabled"] else []
        print(json.dumps({"enabled": bool(policy["enabled"] and repos), "matrix": {"include": [
            {"repository": r, "repository_name": r.split("/", 1)[1]} for r in repos]}}, separators=(",", ":")))
        return 0
    if args.command == "central-guard":
        need(policy["enabled"], "central guard requires reviewed enabled policy")
        if args.rehearsal:
            rehearsal_context(managed,intents)
        else:
            need(os.environ.get("GITHUB_REPOSITORY") == FACTORY
                 and os.environ.get("GITHUB_REF") == "refs/heads/main"
                 and os.environ.get("GITHUB_EVENT_NAME") in {"schedule", "workflow_dispatch"}
                 and os.environ.get("FACTORY_AUTO_MERGE_ENABLED") == "true", "central guard requires enabled central main job")
        verify_central(GitHub(os.environ.get("CENTRAL_READ_TOKEN")), os.environ.get("GITHUB_SHA"), managed)
        print("central protected current head verified")
        return 0
    need(policy["enabled"] and args.repository in managed, "auto-merge disabled or repository not enrolled")
    if args.execute:
        need(os.environ.get("GITHUB_REPOSITORY") == FACTORY and os.environ.get("GITHUB_REF") == "refs/heads/main"
             and os.environ.get("GITHUB_EVENT_NAME") in {"schedule", "workflow_dispatch"}
             and os.environ.get("FACTORY_AUTO_MERGE_ENABLED") == "true", "live merge is restricted to enabled central main job")
    if args.rehearsal:
        rehearsal_context(managed,intents)
    row = managed[args.repository]
    api = GitHub(os.environ.get("MERGE_APP_TOKEN"))
    if args.execute or args.rehearsal:
        need(os.environ.get("FACTORY_APP_ID") == str(row["factory_app_id"]), "configured App ID differs from reviewed policy")
    verify_scope(api, row)
    publication = load("publication-policy.json")
    central_api = GitHub(os.environ.get("CENTRAL_READ_TOKEN")) if args.execute or args.rehearsal else None
    def central_guard():
        if args.execute or args.rehearsal:
            verify_central(central_api, os.environ.get("GITHUB_SHA"), managed)
    central_guard()
    held = False
    for intent in intents:
        if intent["repository"] != args.repository:
            continue
        try:
            result = apply_one(api, row, intent, publication, lambda: generated_readme(row["slug"]), args.execute, guard=central_guard)
            if args.rehearsal:
                central_guard()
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
