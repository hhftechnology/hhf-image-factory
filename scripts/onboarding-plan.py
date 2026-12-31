#!/usr/bin/env python3
"""Read-only namespace admission plan. Never creates repositories or publishes images."""
import argparse
import datetime as dt
import importlib.util
import json
import re
from pathlib import Path

SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
OWNER = "hhftechnology"
MAX_BYTES = 8 * 1024 * 1024
_spec = importlib.util.spec_from_file_location("released_rescan", Path(__file__).with_name("released-rescan.py"))
_rescan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rescan)

def need(condition, message):
    if not condition:
        raise ValueError(message)

def no_duplicates(items):
    value = {}
    for key, item in items:
        need(key not in value, f"duplicate JSON key: {key}")
        value[key] = item
    return value

def read_json(path):
    with Path(path).open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    need(len(data) <= MAX_BYTES, "input exceeds size limit")
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=no_duplicates)

def slug(value):
    need(isinstance(value, str) and len(value) <= 63 and SLUG.fullmatch(value), "invalid slug")
    return value

def plan(catalog, evidence, requested, now):
    need(catalog.get("schema") == 1 and type(catalog.get("images")) is list, "invalid catalog")
    names = _rescan.distribution_names(catalog)
    known = {}
    for image in catalog["images"]:
        name = slug(image.get("slug"))
        need(name not in known, "duplicate catalog slug")
        need(image.get("state") in {"pending", "blocked", "ready"}, "invalid catalog state")
        known[name] = image
    need(0 < len(known) <= 5000, "invalid catalog size")
    need(evidence.get("owner") == OWNER and evidence.get("catalog_count") == len(known), "namespace evidence does not cover this catalog")
    checked = dt.datetime.fromisoformat(evidence["checked_utc"].replace("Z", "+00:00"))
    need(checked.tzinfo is not None and dt.timedelta(0) <= now - checked <= dt.timedelta(hours=24), "namespace evidence is stale or future-dated")
    records = {}
    need(type(evidence.get("records")) is list, "missing namespace records")
    for row in evidence["records"]:
        name = slug(row.get("slug"))
        need(name in known and name not in records, "unexpected or duplicate namespace row")
        need(row.get("github_repo") == f"hhf-image-{names[name]}", "unexpected recipe repository")
        if names[name] != name:
            need(row.get("distribution_name") == names[name], "namespace evidence does not identify reviewed distribution alias")
        need(type(row.get("github_repo_exists")) is bool, "unverified GitHub existence")
        need(row.get("ghcr_name_status") in {"unknown", "exists", "free"}, "invalid GHCR state")
        need(row.get("docker_hub_private_name_status") in {"unknown", "exists", "free"}, "invalid Docker Hub private state")
        public = row.get("docker_hub_public_name_exists")
        need(public is None or type(public) is bool, "invalid Docker Hub public state")
        records[name] = row
    need(set(records) == set(known), "incomplete namespace evidence")
    if requested:
        need(len(requested) <= 15 and len(requested) == len(set(requested)), "select one batch of at most 15 distinct names")
        need(all(slug(name) in known for name in requested), "unknown selected target")
    else:
        requested = sorted(known)
    results = []
    for name in sorted(requested):
        row = records[name]
        image = known[name]
        reasons = []
        if image["state"] == "blocked":
            reasons.append("catalog_blocked")
        if row["github_repo_exists"]:
            reasons.append("existing_repository_no_create_or_adopt")
        if row["ghcr_name_status"] != "free":
            reasons.append("ghcr_" + row["ghcr_name_status"])
        public = row.get("docker_hub_public_name_exists")
        if public is not False:
            reasons.append("docker_hub_public_" + ("exists" if public is True else "unknown"))
        private = row["docker_hub_private_name_status"]
        if private != "free":
            reasons.append("docker_hub_private_" + private)
        # A free string alone cannot substitute for a completed authenticated listing.
        if type(evidence.get("ghcr_authenticated_owner_package_count")) is not int or evidence["ghcr_authenticated_owner_package_count"] < 0:
            reasons.append("ghcr_authenticated_inventory_missing")
        if evidence.get("docker_hub_private_inventory_verified") is not True:
            reasons.append("docker_hub_authenticated_inventory_missing")
        if evidence.get("docker_hub_public_inventory_complete") is not True:
            reasons.append("docker_hub_public_inventory_incomplete")
        results.append({
            "slug": name,
            "repository": f"{OWNER}/hhf-image-{names[name]}",
            "registries": [f"ghcr.io/{OWNER}/{names[name]}", f"docker.io/{OWNER}/{names[name]}"],
            "namespace_review": "hold" if reasons else "clear_snapshot_only",
            "reasons": reasons,
            "authorized_to_create": False,
            "authorized_to_publish": False,
        })
    return {
        "schema": 1,
        "dry_run": True,
        "checked_utc": checked.isoformat(),
        "results": results,
        "notice": "Snapshot only: verify live owner namespace again, approve recipe and license, and obtain explicit repository/publisher authorization. No write is performed.",
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", required=True)
    parser.add_argument("--namespace-evidence", required=True)
    parser.add_argument("--slug", action="append", default=[])
    args = parser.parse_args()
    try:
        result = plan(read_json(args.catalog), read_json(args.namespace_evidence), args.slug, dt.datetime.now(dt.timezone.utc))
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        parser.exit(1, f"onboarding plan refused: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
