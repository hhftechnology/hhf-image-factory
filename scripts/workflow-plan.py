#!/usr/bin/env python3
"""Validate an explicit reviewed build plan; never derive commands from dispatch input."""
import argparse
import json
import re
import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "catalog/workflow-targets.json"
RUNNERS = {"linux/amd64": "ubuntu-24.04", "linux/arm64": "ubuntu-24.04-arm",
           "linux/arm/v7": "ubuntu-24.04-arm"}
FIELDS = {"id", "repository", "sha", "source_commit", "source_sha256", "context", "dockerfile", "build_args", "platforms", "test"}
SLUG = r"[a-z0-9][a-z0-9-]{0,80}"
SHA = r"[a-f0-9]{40}"
FOUNDATION_ARGS = {"BASE_IMAGE", "GO_IMAGE", "NODE_IMAGE"}
IMAGE_DIGEST = r"docker\.io/library/[a-z0-9-]+(?:\:[a-zA-Z0-9_.-]+)?@sha256:[a-f0-9]{64}"

def need(condition, message):
    if not condition:
        raise ValueError(message)

def relpath(value):
    need(isinstance(value, str) and len(value) <= 240 and
         (value == "." or all(re.fullmatch(r"[A-Za-z0-9_.-]+", part)
                               and part not in {".", ".."} for part in value.split("/"))),
         "invalid relative path")
    return value

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def read_plan(path=CATALOG):
    need(path.stat().st_size <= 8 * 1024 * 1024, "manifest exceeds size limit")
    raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
    need(isinstance(raw, dict) and set(raw) == {"targets"} and isinstance(raw["targets"], list),
         "manifest must contain only targets")
    result = {}
    for entry in raw["targets"]:
        need(isinstance(entry, dict) and set(entry) == FIELDS, "invalid target fields")
        target = entry["id"]
        need(isinstance(target, str) and re.fullmatch(SLUG + "/" + SLUG, target), "invalid target id")
        need(target not in result, "duplicate target id")
        need(entry["repository"] == "hhftechnology/hhf-image-" + target.split("/")[0], "wrong recipe repository")
        need(isinstance(entry["sha"], str) and re.fullmatch(SHA, entry["sha"]), "invalid immutable recipe SHA")
        need(isinstance(entry["source_commit"], str) and re.fullmatch(SHA, entry["source_commit"]), "invalid immutable upstream source commit")
        need(isinstance(entry["source_sha256"], str) and re.fullmatch(r"sha256:[a-f0-9]{64}", entry["source_sha256"]), "invalid immutable upstream source archive digest")
        for p in ("context", "dockerfile", "test"):
            relpath(entry[p])
        need(entry["dockerfile"] != "." and entry["test"] != ".", "missing Dockerfile or test")
        platforms = entry["platforms"]
        need(isinstance(platforms, list) and 0 < len(platforms) <= len(RUNNERS)
             and all(isinstance(p, str) and p in RUNNERS for p in platforms)
             and len(set(platforms)) == len(platforms), "invalid platforms")
        args = entry["build_args"]
        need(isinstance(args, dict) and len(args) <= 128, "invalid build arguments")
        for name, value in args.items():
            need(isinstance(value, str) and len(value) <= 512 and all(32 <= ord(c) <= 126 for c in value), "invalid build argument value")
            if name in FOUNDATION_ARGS:
                need(re.fullmatch(IMAGE_DIGEST, value), "foundation requires an explicitly reviewed official-library digest; HHF dependency receipt verification unavailable")
            else:
                need(re.fullmatch(r"APP_[A-Z0-9_]{1,90}", name), "invalid build argument name")
        result[target] = entry
    return result

def select(target, sha, path=CATALOG):
    plan = read_plan(path)
    need(target in plan and plan[target]["sha"] == sha, "target and exact SHA not enabled by reviewed plan")
    return plan[target]

def check_catalog_entry(entry, catalog_plan):
    need(catalog_plan.get("schema") == 1 and catalog_plan.get("dry_run") is True
         and catalog_plan.get("changed") == [entry["id"]], "invalid authoritative planner response")
    selected = [node for node in catalog_plan["targets"] if node["id"] == entry["id"]]
    need(len(selected) == 1, "authoritative catalog target unavailable")
    # Hosted builds cannot yet authenticate a released HHF dependency or
    # trusted predecessor OCI context. Do not infer prerequisite approval
    # from a digest string in a build argument (or its omission).
    catalog_target = selected[0]
    need(len(catalog_plan["targets"]) == 1 and not catalog_target.get("dependencies"),
         "hosted dependency receipt verification unavailable; use isolated verified OCI pilot context")
    need(catalog_target["recipe_commit"] == entry["sha"]
         and catalog_target["recipe_repository"] == entry["repository"]
         and catalog_target["source_commit"] == entry["source_commit"]
         and catalog_target["source_sha256"] == entry["source_sha256"]
         and sorted(catalog_target["platforms"]) == sorted(entry["platforms"])
         and catalog_target["version"] == entry["build_args"].get("APP_VERSION"),
         "workflow entry differs from authoritative catalog")

def verify_catalog(entry):
    result = subprocess.run(["go", "run", ".", "candidate", "--catalog", "catalog/catalog.json",
                             "--changed", entry["id"]], cwd=ROOT, check=True, text=True,
                            stdout=subprocess.PIPE)
    check_catalog_entry(entry, json.loads(result.stdout))

def validate_catalog():
    subprocess.run(["go", "run", ".", "validate", "--catalog", "catalog/catalog.json"],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    entries = read_plan()
    for entry in entries.values():
        verify_catalog(entry)
    return entries

def matrix(entry):
    return {"include": [{"platform": p, "runner": RUNNERS[p], "arch": p[6:].replace("/", "-")}
                        for p in entry["platforms"]]}

def locate(root, value, directory=False):
    result = (root / value).resolve(strict=True)
    need(result.is_relative_to(root), "recipe path escapes checkout")
    need(result.is_dir() if directory else result.is_file(), "recipe input missing")
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("validate", "resolve", "entry"))
    parser.add_argument("--target")
    parser.add_argument("--sha")
    args = parser.parse_args()
    if args.command == "validate":
        print(f"Validated {len(validate_catalog())} reviewed workflow targets against the authoritative catalog")
        return
    entry = select(args.target, args.sha)
    verify_catalog(entry)
    if args.command == "entry":
        print(json.dumps(entry, separators=(",", ":")))
        return
    print("matrix=" + json.dumps(matrix(entry), separators=(",", ":")))
    print("repository=" + entry["repository"])

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        print(f"Workflow plan rejected: {error}", file=sys.stderr)
        sys.exit(1)
