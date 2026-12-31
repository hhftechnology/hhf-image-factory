#!/usr/bin/env python3
"""Build the reviewed recipe exactly once, then keep the immutable tested Docker archive."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

spec = importlib.util.spec_from_file_location("plan", Path(__file__).with_name("workflow-plan.py"))
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)

def run(*args, cwd=None, env=None, capture=False):
    result = subprocess.run(args, cwd=cwd, env=env, check=True, text=True, capture_output=capture)
    return result.stdout.strip() if capture else None

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--platform", required=True)
    parser.add_argument("--builder", required=True)
    parser.add_argument("--recipe-root", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    options = parser.parse_args()
    entry = plan.select(options.target, options.sha)
    plan.verify_catalog(entry)
    plan.need(options.platform in entry["platforms"], "unreviewed platform")
    root = options.recipe_root.resolve(strict=True)
    plan.need(run("git", "rev-parse", "HEAD", cwd=root, capture=True) == entry["sha"], "checkout SHA mismatch")
    plan.need(not run("git", "status", "--porcelain", "--untracked-files=all", cwd=root, capture=True), "recipe checkout is dirty")
    context = plan.locate(root, entry["context"], directory=True)
    dockerfile = plan.locate(root, entry["dockerfile"])
    test = plan.locate(root, entry["test"])
    evidence = options.evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    plan.need(not evidence.is_relative_to(root), "evidence must be outside recipe checkout")
    arch = options.platform[6:].replace("/", "-")
    image = f"hhf-local-candidate:{options.sha}-{arch}"
    image_tar = evidence / "image.tar"
    plan.need(not image_tar.exists(), "candidate archive already exists")
    plan.need(re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", options.builder), "invalid builder name")
    cmd = ["docker", "buildx", "build", "--builder", options.builder, "--platform", options.platform, "--file", str(dockerfile),
           "--tag", image, "--load", "--provenance=false", "--sbom=false",
           "--label", "org.opencontainers.image.revision=" + entry["sha"],
           "--label", "org.opencontainers.image.source=https://github.com/" + entry["repository"]]
    for name, value in sorted(entry["build_args"].items()):
        cmd.extend(("--build-arg", f"{name}={value}"))
    cmd.append(str(context))
    run(*cmd)
    image_id = run("docker", "image", "inspect", "--format", "{{.Id}}", image, capture=True)
    run("docker", "save", "--output", str(image_tar), image)
    archive_hash = digest(image_tar)
    # Re-load the exact archive for integration; never rebuild or pull the candidate.
    run("docker", "image", "rm", image)
    run("docker", "load", "--input", str(image_tar))
    plan.need(run("docker", "image", "inspect", "--format", "{{.Id}}", image, capture=True) == image_id,
              "loaded archive does not match the built image")
    # The reviewed test accepts IMAGE and a local tag argument. Keep credentials out of its environment.
    allowed = ("PATH", "HOME", "LANG", "LC_ALL", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "TMPDIR")
    env = {name: os.environ[name] for name in allowed if name in os.environ}
    env["IMAGE"] = image
    test_log = evidence / "test.log"
    with test_log.open("w", encoding="utf-8") as log:
        subprocess.run(["bash", str(test), image], cwd=root, env=env, stdout=log,
                       stderr=subprocess.STDOUT, check=True, timeout=900)
    plan.need(run("docker", "image", "inspect", "--format", "{{.Id}}", image, capture=True) == image_id,
              "candidate tag changed during tests")
    plan.need(digest(image_tar) == archive_hash, "archive changed during tests")
    (evidence / "candidate.json").write_text(json.dumps({
        "target": entry["id"], "recipe_repository": entry["repository"], "recipe_sha": entry["sha"],
        "architecture": options.platform, "image_id": image_id, "archive_sha256": archive_hash,
        "source_commit": entry["source_commit"], "source_sha256": entry["source_sha256"],
        "build_args": entry["build_args"], "test": entry["test"], "integration_passed": True,
    }, indent=2) + "\n", encoding="utf-8")

if __name__ == "__main__":
    main()
