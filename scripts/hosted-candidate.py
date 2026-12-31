#!/usr/bin/env python3
"""Retrieve and verify a successful central-main candidate, without running its code."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("promotion", Path(__file__).with_name("promotion-rehearsal.py"))
promotion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(promotion)
plan = promotion.plan
need = promotion.need
REPO = "hhftechnology/hhf-image-factory"
API = "https://api.github.com/repos/" + REPO
WORKFLOW = ".github/workflows/build-candidate.yml"
MAX_ZIP = promotion.MAX_ARCHIVE + 5 * promotion.MAX_JSON + 1024**2
MAX_META = 4 * 1024**2
EXPECTED_STEPS = {
    "Prove native local builder",
    "Build archive and run recipe integration test",
    "Generate SBOM from exact tested Docker archive",
    "Enforce high or critical vulnerability gate",
    "Check required evidence and bind archive with reports",
    "Require complete and fresh security evidence",
    "Upload tested candidate and security evidence (no registry publication)",
}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def identifier(value):
    return type(value) is int and 0 < value < 2**63

def timestamp(value):
    need(isinstance(value, str), "missing service timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(result.tzinfo is not None, "service timestamp lacks timezone")
    return result

def storage_url(value):
    parts = urllib.parse.urlsplit(value)
    host = parts.hostname or ""
    need(parts.scheme == "https" and not parts.username and not parts.password
         and parts.port in (None, 443) and not parts.fragment and
         (host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com")
          or host.endswith(".githubusercontent.com") or host == "github.com"),
         "untrusted artifact storage redirect")
    return value

class GitHub:
    def __init__(self, token):
        need(bool(token) and not any(c.isspace() for c in token), "missing GitHub read token")
        self._token = token
        self._client = urllib.request.build_opener(NoRedirect())

    def request(self, path):
        return urllib.request.Request(API + path, headers={
            "Authorization": "Bearer " + self._token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2026-03-10",
            "User-Agent": "HHF-factory-rehearsal",
        })

    def json(self, path):
        try:
            with self._client.open(self.request(path), timeout=30) as response:
                data = response.read(MAX_META + 1)
                need(len(data) <= MAX_META, "oversized GitHub metadata")
                return promotion.json_load(data)
        except urllib.error.HTTPError as error:
            raise ValueError(f"GitHub metadata request rejected: HTTP {error.code}") from None
        except urllib.error.URLError:
            raise ValueError("GitHub metadata request unavailable") from None

    def download(self, artifact, dest):
        path = f"/actions/artifacts/{artifact['id']}/zip"
        try:
            with self._client.open(self.request(path), timeout=60) as response:
                stream_zip(response, artifact, dest)
                return
        except urllib.error.HTTPError as error:
            need(error.code in (301, 302, 303, 307, 308) and error.headers.get("Location"),
                 f"GitHub artifact download refused: HTTP {error.code}")
            # No Authorization or API headers are sent to the signed storage URL.
            url = storage_url(error.headers["Location"])
            error.close()
        except urllib.error.URLError:
            raise ValueError("GitHub artifact download unavailable") from None
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "HHF-factory-rehearsal"})
            with self._client.open(request, timeout=60) as response:
                stream_zip(response, artifact, dest)
        except urllib.error.HTTPError as error:
            raise ValueError(f"Artifact storage request refused: HTTP {error.code}") from None
        except urllib.error.URLError:
            raise ValueError("Artifact storage request unavailable") from None

def stream_zip(response, artifact, dest):
    count = 0
    digest = hashlib.sha256()
    with dest.open("xb") as output:
        for chunk in iter(lambda: response.read(1024**2), b""):
            count += len(chunk)
            need(count <= artifact["size_in_bytes"] and count <= MAX_ZIP, "artifact download exceeds size")
            digest.update(chunk)
            output.write(chunk)
    need(count == artifact["size_in_bytes"] and "sha256:" + digest.hexdigest() == artifact["digest"],
         "artifact download digest or size mismatch")

def bounded_list(api, path, key):
    # At most 100 jobs or artifacts per attempt/run, including failed/previous attempts.
    doc = api.json(path + "?per_page=100")
    values = doc.get(key)
    need(isinstance(values, list) and type(doc.get("total_count")) is int
         and doc["total_count"] == len(values) <= 100, f"incomplete or oversized {key} list")
    return values

def verify_run(api, entry, run_id, central_sha, now):
    need(identifier(run_id) and re.fullmatch(plan.SHA, central_sha), "invalid run ID or central commit")
    repository = api.json("")
    repo_id = repository.get("id")
    need(repository.get("full_name") == REPO and identifier(repo_id), "unexpected GitHub repository")
    workflow = api.json("/actions/workflows/build-candidate.yml")
    need(workflow.get("path") == WORKFLOW and identifier(workflow.get("id")), "unexpected candidate workflow")
    run = api.json(f"/actions/runs/{run_id}")
    attempt = run.get("run_attempt")
    need(run.get("id") == run_id and identifier(attempt)
         and run.get("workflow_id") == workflow["id"] and run.get("path") == WORKFLOW
         and run.get("repository", {}).get("id") == repo_id
         and run.get("repository", {}).get("full_name") == REPO
         and run.get("head_repository", {}).get("id") == repo_id
         and run.get("head_repository", {}).get("full_name") == REPO
         and run.get("head_branch") == "main" and run.get("head_sha") == central_sha
         and run.get("event") == "workflow_dispatch" and run.get("status") == "completed"
         and run.get("conclusion") == "success" and run.get("pull_requests") == []
         and run.get("display_title") == f"candidate {entry['id']} @ {entry['sha']}",
         "run provenance, status or reviewed dispatch identity differs")
    start = timestamp(run.get("run_started_at"))
    end = timestamp(run.get("updated_at"))
    need(now - timedelta(days=1) <= start <= end <= now + timedelta(minutes=5),
         "candidate run time is stale or invalid")
    jobs = bounded_list(api, f"/actions/runs/{run_id}/attempts/{attempt}/jobs", "jobs")
    names = {j.get("name") for j in jobs}
    matrix = plan.matrix(entry)["include"]
    expected_jobs = {"resolve"} | {"candidate-" + m["arch"] for m in matrix}
    need(names == expected_jobs and len(jobs) == len(names), "missing, extra or duplicate candidate job")
    for job in jobs:
        need(job.get("run_id") == run_id and job.get("head_sha") == central_sha
             and job.get("status") == "completed" and job.get("conclusion") == "success"
             and timestamp(job.get("started_at")) >= start
             and timestamp(job.get("completed_at")) <= end, "candidate job provenance or conclusion differs")
        labels = job.get("labels")
        runner = ("ubuntu-24.04" if job["name"] == "resolve"
                  else next(m["runner"] for m in matrix if "candidate-" + m["arch"] == job["name"]))
        need(isinstance(labels, list) and runner in labels and "self-hosted" not in labels,
             "candidate did not use approved native runner")
        if job["name"] != "resolve":
            steps = job.get("steps")
            need(isinstance(steps, list), "candidate step metadata missing")
            successful = [s["name"] for s in steps if s.get("status") == "completed" and s.get("conclusion") == "success"]
            required = EXPECTED_STEPS - ({"Prove native local builder"} if job["name"] == "candidate-arm-v7" else set())
            need(all(successful.count(name) == 1 for name in required), "candidate required step not successful")
    artifacts = bounded_list(api, f"/actions/runs/{run_id}/artifacts", "artifacts")
    expected = {f"candidate-{m['arch']}-{run_id}-{attempt}": m["platform"] for m in matrix}
    found, used = {}, set()
    for artifact in artifacts:
        name = artifact.get("name")
        aid = artifact.get("id")
        need(identifier(aid) and aid not in used, "invalid or duplicate artifact ID")
        used.add(aid)
        if name not in expected:
            # Full reruns may retain evidence from older attempts. Never mix them.
            old = re.fullmatch(r"(?:candidate|failed)-(?:amd64|arm64|arm-v7)-"
                               + str(run_id) + r"-([1-9][0-9]*)", name or "")
            need(old and int(old[1]) < attempt, "unexpected current or foreign artifact")
            continue
        linked = artifact.get("workflow_run", {})
        need(name not in found and artifact.get("expired") is False
             and linked.get("id") == run_id and linked.get("repository_id") == repo_id
             and linked.get("head_repository_id") == repo_id and linked.get("head_branch") == "main"
             and linked.get("head_sha") == central_sha
             and isinstance(artifact.get("digest"), str) and re.fullmatch(promotion.DIGEST, artifact["digest"])
             and type(artifact.get("size_in_bytes")) is int and 0 < artifact["size_in_bytes"] <= MAX_ZIP
             and start <= timestamp(artifact.get("created_at")) <= end
             and timestamp(artifact.get("expires_at")) > now,
             "artifact identity, digest, time or availability differs")
        found[name] = artifact
    need(set(found) == set(expected), "missing current-attempt platform artifact")
    return attempt, {expected[name]: found[name] for name in expected}

def extract_evidence(zip_path, output):
    need(not output.exists(), "evidence destination already exists")
    with zipfile.ZipFile(zip_path) as zipped:
        members = zipped.infolist()
        expected = promotion.FILES | {"SHA256SUMS"}
        need(len(members) == len(expected) and {m.filename for m in members} == expected,
             "artifact ZIP contains missing, duplicate, or unexpected paths")
        for member in members:
            mode = (member.external_attr >> 16) & 0xffff
            limit = (promotion.MAX_ARCHIVE if member.filename == "image.tar" else
                     4096 if member.filename == "SHA256SUMS" else promotion.MAX_JSON)
            need(not member.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                 and not (member.flag_bits & 1) and member.file_size <= limit, "unsafe artifact ZIP member")
        output.mkdir()
        for member in members:
            count = 0
            with zipped.open(member) as stream, (output / member.filename).open("xb") as dest:
                for chunk in iter(lambda: stream.read(1024**2), b""):
                    count += len(chunk)
                    need(count <= member.file_size, "artifact ZIP member expanded beyond reviewed size")
                    dest.write(chunk)
            need(count == member.file_size, "artifact ZIP member size differs")

def fetch(api, entry, run_id, central_sha, output, now):
    need(not output.exists() and output.parent.is_dir(), "retrieval output must be new")
    attempt, artifacts = verify_run(api, entry, run_id, central_sha, now)
    with tempfile.TemporaryDirectory(prefix=".hosted-candidate-", dir=output.parent) as directory:
        stage = Path(directory)
        evidence = stage / "evidence"
        evidence.mkdir()
        records = []
        for platform, artifact in sorted(artifacts.items()):
            name = promotion.platform_dir(platform)
            zip_path = stage / (name + ".zip")
            api.download(artifact, zip_path)
            need(zip_path.stat().st_size == artifact["size_in_bytes"]
                 and "sha256:" + promotion.file_hash(zip_path, MAX_ZIP) == artifact["digest"],
                 "artifact download digest differs")
            loc = evidence / name
            extract_evidence(zip_path, loc)
            candidate, checks = promotion.verify_evidence(loc, entry, platform, now)
            records.append({"platform":platform, "artifact_id":artifact["id"], "name":artifact["name"],
                            "artifact_sha256":artifact["digest"], "archive_sha256":checks["image.tar"],
                            "tested_config":candidate["image_id"]})
            zip_path.unlink()
        receipt = promotion.assemble(entry, evidence, stage/"oci", now)
        provenance = {"schema":1, "repository":REPO, "workflow":WORKFLOW, "run_id":run_id,
                      "run_attempt":attempt, "central_sha":central_sha, "target":entry["id"],
                      "recipe_sha":entry["sha"], "source_commit":entry["source_commit"],
                      "source_sha256":entry["source_sha256"], "index_sha256":receipt["index_sha256"],
                      "artifacts":records, "publishable":False}
        # Re-read run identity/attempt/artifact set; a concurrent re-run must not change the reviewed evidence.
        final_attempt, final_artifacts = verify_run(api, entry, run_id, central_sha, now)
        need(final_attempt == attempt and final_artifacts == artifacts, "GitHub run changed during retrieval")
        (stage/"hosted-receipt.json").write_bytes(promotion.json_bytes(provenance)+b"\n")
        output.mkdir()
        try:
            for child in ("evidence", "oci", "hosted-receipt.json"):
                (stage/child).rename(output/child)
        except BaseException:
            shutil.rmtree(output)
            raise
        return provenance

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--run-id", required=True, type=int)
    parser.add_argument("--central-sha", required=True)
    parser.add_argument("--output", required=True, type=Path)
    opts = parser.parse_args()
    need(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main"
         and os.environ.get("GITHUB_SHA") == opts.central_sha, "hosted retrieval requires central main")
    actual = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True, capture_output=True,
                            text=True).stdout.strip()
    need(actual == opts.central_sha, "promotion checkout differs from central commit")
    entry = plan.select(opts.target, opts.sha)
    plan.verify_catalog(entry)
    result = fetch(GitHub(os.environ.get("GITHUB_TOKEN", "")), entry, opts.run_id, opts.central_sha,
                   opts.output.resolve(), datetime.now(timezone.utc))
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, zipfile.BadZipFile,
            subprocess.CalledProcessError) as error:
        print(f"Hosted candidate refused: {error}", file=sys.stderr)
        sys.exit(1)
