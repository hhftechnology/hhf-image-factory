#!/usr/bin/env python3
"""Secretless, exact-byte Ash docs acceptance. Never executes recipe PR code."""
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASH = "hhftechnology/hhf-image-ash"
ASH_ID = 1519239698
TARGET = "ash/default"
BOT = "hhf-image-factory[bot]"
BOT_ID = 375892830
APP_ID = 6478069
CHECK_NAME = "HHF Ash deterministic docs gate"
WORKFLOW = ".github/workflows/ash-docs-proof.yml"
TRUSTED_FILES = ("scripts/ash-docs-proof.py", "scripts/ash-docs-proof.yml.template",
                 "scripts/auto-merge.py", "scripts/fleet-rollout.py",
                 "scripts/recipe-scaffold.py", "scripts/released-rescan.py")
CENTRAL_CHECKS = [{"context":"Validate factory gate","app_id":15368,"workflow_id":474718464,
                   "workflow_path":".github/workflows/validate-workflows.yml"},
                  {"context":"Validate fleet rollout","app_id":15368,"workflow_id":475690227,
                   "workflow_path":".github/workflows/fleet-rollout.yml"}]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


merge = module("auto_merge", "auto-merge.py")
fleet = module("fleet_rollout", "fleet-rollout.py")
scaffold = module("recipe_scaffold", "recipe-scaffold.py")
need = merge.need


def rendered_workflow(sha):
    need(merge.sha(sha), "invalid pinned factory verifier commit")
    return (ROOT / "scripts/ash-docs-proof.yml.template").read_text(encoding="utf-8").replace(
        "@@FACTORY_VERIFIER_SHA@@", sha).encode()


def regular_blob(api, repo, tree, path):
    entry = tree.get(path)
    need(entry is not None and entry[:2] == ("100644", "blob"), "expected exact regular file")
    return merge.exact_blob(api, repo, entry[2])


class ReadOnly:
    """No mutation methods or privileged installation token are available."""
    def __init__(self, api):
        self.api = api

    def get(self, endpoint):
        return self.api.get(endpoint)

    def request(self, endpoint):
        return self.get(endpoint)


def exact_current(api, repo, expected_id):
    info = api.get(f"/repos/{repo}")
    branch = api.get(f"/repos/{repo}/branches/main")
    commit = branch.get("commit", {}).get("sha")
    need(info.get("id") == expected_id and info.get("full_name") == repo
         and info.get("default_branch") == "main" and info.get("archived") is False
         and info.get("disabled") is False and branch.get("protected") is True
         and merge.sha(commit), "repository identity or protected current main unavailable")
    return commit


def pr_identity(pr):
    need(type(pr.get("number")) is int and pr["number"] > 0, "invalid PR identity")
    for side in ("base","head"):
        p = pr[side]
        need(p["repo"]["id"] == ASH_ID and p["repo"]["full_name"] == ASH and merge.sha(p["sha"]),
             "fork or wrong exact recipe PR repository")
    need(pr["base"]["ref"] == "main" and re.fullmatch(r"factory/rollout-[a-z0-9-]{1,100}",pr["head"]["ref"])
         and pr["user"]["login"] == BOT and pr["user"]["id"] == BOT_ID and pr["user"]["type"] == "Bot",
         "not the approved factory-owned Ash rollout PR")
    return pr["number"], pr["base"]["sha"], pr["head"]["sha"], pr["head"]["ref"]


def approved_file(manifest, catalog, meta, base):
    need(manifest["schema"] == 1 and manifest["apply_enabled"] is True
         and manifest["central_repository_id"] == merge.FACTORY_ID
         and manifest["bot_id"] == BOT_ID and manifest["bot_login"] == BOT
         and manifest["central_required_checks"] == CENTRAL_CHECKS,
         "central single-target rollout authority absent")
    rows = manifest["managed"]
    need(type(rows) is list and len(rows) == 1, "pilot must enroll only Ash")
    row = rows[0]
    need(row == {"target":TARGET,"repository":ASH,"repository_id":ASH_ID,"base_sha":base,"render":[]},
         "pilot managed target/base differs")
    merge.canonical(catalog,"ash",ASH)
    image = next(i for i in catalog["images"] if i["slug"] == "ash")
    target = [t for t in image["targets"] if t["variant"] == "default"]
    need(len(target) == 1 and target[0]["recipe_commit"] == base and meta["recipe_commit"] == base,
         "central authoritative recipe and metadata base must be repinned after bootstrap")
    changes = [c for c in manifest["changes"] if c["id"] == manifest["active_change"]]
    need(len(changes) == 1, "no unique centrally reviewed active change")
    change = changes[0]
    need(change["kind"] == "docs" and change["scope"] == "single" and change["workflow_review"] is False
         and type(change["targets"]) is list and len(change["targets"]) == 1,
         "not a single-target docs-only change")
    item = change["targets"][0]
    need(item["target"] == TARGET and item["upstream"] is None and len(item["files"]) == 1,
         "not exact README-only update")
    file = item["files"][0]
    merge.fields(file,{"path","before","after","asset"},"invalid reviewed file")
    need(file["path"] == "README.md" and fleet.exact(file["before"],fleet.DIGEST)
         and fleet.exact(file["after"],fleet.DIGEST) and file["before"] != file["after"]
         and fleet.exact(file["asset"],r"[a-z0-9][a-z0-9-]{0,80}/[a-z0-9][a-z0-9.-]{0,120}")
         and file["asset"].split("/",1)[0] == change["id"], "invalid exact approved docs asset")
    return file


def verify(api, event, verifier_sha):
    identity = pr_identity(event["pull_request"])
    number, base, head, ref = identity
    need(base != head and exact_current(api, ASH, ASH_ID) == base, "recipe base moved")
    url = f"/repos/{ASH}/pulls/{number}"
    live = api.get(url)
    need(pr_identity(live) == identity and live.get("state") == "open"
         and live.get("draft") is False and live.get("changed_files") == 1,
         "live PR differs or not one ready README change")
    central = exact_current(api, merge.FACTORY, merge.FACTORY_ID)
    central_tree = merge.exact_tree(api, merge.FACTORY, central)
    for path in TRUSTED_FILES:
        local = ROOT / path
        need(local.is_file() and not local.is_symlink()
             and central_tree.get(path) == ("100644","blob",merge.blob_sha(local.read_bytes())),
             "current central verifier/renderer differs from pinned checkout; bootstrap review required")
    def doc(path):
        return fleet.decode(regular_blob(api, merge.FACTORY, central_tree, path))
    manifest = doc("catalog/fleet-rollout.json")
    catalog = doc("catalog/catalog.json")
    meta = doc("catalog/repository-docs/ash.json")
    file = approved_file(manifest,catalog,meta,base)
    policy = doc("catalog/publication-policy.json")
    need(policy.get("enabled") is False and policy.get("releases") == [], "publication must remain disabled for the pilot")
    for check in CENTRAL_CHECKS:
        fleet.central_workflow_proof(api,api,manifest,central,check["context"])
    expected = scaffold.generate(meta,catalog)["README.md"].encode()
    asset = regular_blob(api,merge.FACTORY,central_tree,"fleet-assets/" + file["asset"])
    before = merge.exact_tree(api,ASH,base)
    after = merge.exact_tree(api,ASH,head)
    need({p for p in before.keys() | after.keys() if before.get(p) != after.get(p)} == {"README.md"},
         "complete recipe trees differ outside README")
    workflow = ("100644","blob",merge.blob_sha(rendered_workflow(verifier_sha)))
    need(before.get(WORKFLOW) == workflow and after.get(WORKFLOW) == workflow,
         "target docs gate not the exact independently reviewed workflow profile")
    original = regular_blob(api,ASH,before,"README.md")
    new = regular_blob(api,ASH,after,"README.md")
    need(fleet.digest(original) == file["before"] and fleet.digest(new) == file["after"]
         and new == asset == expected, "README differs from exact reviewed asset/renderer or preimage")
    fresh = api.get(url)
    need(pr_identity(fresh) == identity and fresh.get("state") == "open" and fresh.get("draft") is False
         and fresh.get("changed_files") == 1 and exact_current(api,ASH,ASH_ID) == base
         and exact_current(api,merge.FACTORY,merge.FACTORY_ID) == central,
         "current authority or PR changed during proof")
    return {"status":"verified","repository":ASH,"number":number,"base_sha":base,"head_sha":head,
            "central_sha":central,"readme_sha256":hashlib.sha256(new).hexdigest(),"publishable":False}


def main():
    sha = os.environ.get("FACTORY_VERIFIER_SHA")
    need(os.environ.get("GITHUB_REPOSITORY") == ASH and os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
         and merge.sha(sha), "not exact secretless Ash PR context")
    env = fleet.child_env()
    checked = subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,env=env,text=True,timeout=10).strip()
    dirty = subprocess.check_output(["git","status","--porcelain","--untracked-files=all"],cwd=ROOT,env=env,text=True,timeout=10).strip()
    need(checked == sha and not dirty, "factory verifier checkout differs from immutable pin")
    event = fleet.decode(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    api = ReadOnly(merge.GitHub(os.environ.get("GITHUB_TOKEN")))
    print(json.dumps(verify(api,event,sha),separators=(",",":")))


if __name__ == "__main__":
    try:
        main()
    except (ValueError,KeyError,TypeError,OSError,RuntimeError,subprocess.SubprocessError):
        # Refuse without echoing API bodies or untrusted PR content.
        print("Ash docs gate HOLD: exact independent evidence unavailable",file=sys.stderr)
        sys.exit(1)
