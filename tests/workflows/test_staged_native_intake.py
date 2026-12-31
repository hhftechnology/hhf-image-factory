import copy
import importlib.util
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_recipe_scaffold import fixture as docs_fixture

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("intake", ROOT / "scripts/staged-native-intake.py")
intake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(intake)

COMMIT = "a" * 40
CENTRAL = "b" * 40
SLUG = "sample"
PREFIX = "intake/sample/"
D = lambda c: "sha256:" + c * 64


class Api:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def request(self, path, method="GET", **kwargs):
        self.calls.append((method, path))
        if method != "GET":
            raise AssertionError("intake must never write")
        return copy.deepcopy(self.routes[path])


def fixture():
    meta, catalog = docs_fixture()
    meta["evidence"][0]["status"] = "pending"
    meta["compose"] = None
    meta["compose_reason"] = "Runtime evidence pending; no Compose yet."
    meta["source"]["digest"] = D("3")
    docs = intake.scaffold.generate(meta, catalog)
    catalog["images"][0]["targets"] = []
    recipe = {name: text.encode() for name, text in docs.items()}
    recipe.update({"Dockerfile": (f"FROM scratch\nADD --checksum={D('3')} https://codeload.github.com/example/sample/tar.gz/{COMMIT} /payload\n").encode(),
                   "tests/smoke.sh": b"#!/bin/sh\nexit 0\n", "payload": b"source fixture\n",
                   "LICENSE": b"Example license text\n", "PROVENANCE.md": b"Reviewed official source reference\n"})
    review = {"schema": 1, "source": meta["source"], "verification_method": "signed-git-commit",
              "signature_evidence": [{"path":"evidence/signature.json","sha256": intake.sha256(b'{"verified":true}')}], "notice_paths": ["LICENSE", "PROVENANCE.md"]}
    metadata, evidence = json.dumps(meta).encode(), json.dumps(review).encode()
    manifest = {"schema": 1, "slug": SLUG, "distribution_name": SLUG, "original_recipe_commit": meta["recipe_commit"], "staged_tree_commit": "d" * 40, "fixture_images": [],
                "metadata_sha256": intake.sha256(metadata), "review_sha256": intake.sha256(evidence),
                "files": {path: {"mode": "100755" if path == "tests/smoke.sh" else "100644",
                                 "sha256": intake.sha256(data)} for path, data in recipe.items()}}
    raw = {PREFIX + "manifest.json": json.dumps(manifest).encode(), PREFIX + "metadata.json": metadata,
           PREFIX + "review.json": evidence, PREFIX + "evidence/signature.json": b'{"verified":true}', **{PREFIX + "recipe/" + path: data for path, data in recipe.items()}}
    selected = {path: ("100755" if path.endswith("/tests/smoke.sh") else "100644", "blob", intake.fleet.blob_sha(data))
                for path, data in raw.items()}
    return raw, selected, catalog, manifest, meta, review, recipe


def rewrite(raw, selected, path, data):
    raw[path] = data
    mode = selected.get(path, ("100644", "", ""))[0]
    selected[path] = (mode, "blob", intake.fleet.blob_sha(data))


def update_recipe(raw, selected, manifest, path, data):
    rewrite(raw, selected, PREFIX + "recipe/" + path, data)
    manifest["files"][path] = {"mode": selected[PREFIX + "recipe/" + path][0], "sha256": intake.sha256(data)}
    rewrite(raw, selected, PREFIX + "manifest.json", json.dumps(manifest).encode())


def tar_bytes(raw, selected, symlink=None, extra=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as tar:
        for path, data in raw.items():
            info = tarfile.TarInfo("hhf-image-factory-" + COMMIT + "/" + path)
            info.mode = 0o755 if selected[path][0] == "100755" else 0o644
            if path == symlink:
                info.type = tarfile.SYMTYPE
                info.linkname = "/tmp/outside"
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        if extra:
            info = tarfile.TarInfo("hhf-image-factory-" + COMMIT + "/" + extra)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    return output.getvalue()


class IntakeTests(unittest.TestCase):
    def test_owner_main_context_and_reject_fork_or_untrusted_trigger(self):
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": intake.FACTORY, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_ACTOR": intake.OWNER,
               "GITHUB_TRIGGERING_ACTOR": intake.OWNER, "GITHUB_SHA": CENTRAL}
        with patch.dict(os.environ, env, clear=True), patch.object(intake.subprocess, "check_output", return_value=CENTRAL):
            self.assertEqual(intake.owner_context(3, COMMIT, SLUG), CENTRAL)
            for key, val in (("GITHUB_REPOSITORY", "attacker/factory"), ("GITHUB_REF", "refs/heads/intake/sample"),
                             ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_ACTOR", "attacker")):
                with self.subTest(key=key), patch.dict(os.environ, {key: val}):
                    with self.assertRaises(ValueError):
                        intake.owner_context(3, COMMIT, SLUG)
            with self.assertRaises(ValueError):
                intake.owner_context(3, "main", SLUG)

    def test_same_repo_exact_intake_only_pr_diff(self):
        raw, *_ = fixture()
        prefix = "/repos/" + intake.FACTORY
        repo = {"id": 7, "full_name": intake.FACTORY}
        pr = {"number": 3, "state": "open", "user": {"login": intake.OWNER},
              "head": {"sha": COMMIT, "ref": "intake/sample", "repo": repo},
              "base": {"ref": "main", "repo": repo}, "changed_files": len(raw)}
        routes = {prefix: {**repo, "owner": {"login": intake.OWNER}, "default_branch": "main", "private": False, "fork": False, "archived": False, "disabled": False},
                  prefix + "/branches/main": {"commit": {"sha": CENTRAL}},
                  prefix + "/pulls/3": pr,
                  prefix + "/pulls/3/files?per_page=100&page=1": [{"filename": p, "status": "added"} for p in raw]}
        api = Api(routes)
        self.assertEqual(intake.review_pr(api, 3, COMMIT, SLUG, CENTRAL), set(raw))
        self.assertTrue(all(m == "GET" for m, _ in api.calls))
        for key, val in (("sha", CENTRAL), ("repo", {"id": 8, "full_name": "fork/factory"}), ("ref", "main")):
            bad = copy.deepcopy(routes)
            bad[prefix + "/pulls/3"]["head"][key] = val
            with self.assertRaises(ValueError):
                intake.review_pr(Api(bad), 3, COMMIT, SLUG, CENTRAL)
        bad = copy.deepcopy(routes)
        bad[prefix + "/pulls/3/files?per_page=100&page=1"][0]["filename"] = ".github/workflows/evil.yml"
        with self.assertRaises(ValueError):
            intake.review_pr(Api(bad), 3, COMMIT, SLUG, CENTRAL)
        bad = copy.deepcopy(routes)
        bad[prefix + "/pulls/3/files?per_page=100&page=1"][0]["status"] = "modified"
        with self.assertRaises(ValueError):
            intake.review_pr(Api(bad), 3, COMMIT, SLUG, CENTRAL)

    def test_exact_git_tree_and_archive_bytes_symlinks_mutation_extra(self):
        raw, selected, *_ = fixture()
        with patch.object(intake.fleet, "repo_tree", return_value=("8"*40, selected)):
            self.assertEqual(intake.tree_files(Api({}), COMMIT, SLUG, set(raw)), selected)
        bad = copy.deepcopy(selected)
        path = PREFIX + "recipe/payload"
        bad[path] = ("120000", "blob", bad[path][2])
        with patch.object(intake.fleet, "repo_tree", return_value=("8"*40, bad)):
            with self.assertRaises(ValueError):
                intake.tree_files(Api({}), COMMIT, SLUG, set(raw))
        self.assertEqual(intake.archive_files(tar_bytes(raw, selected), COMMIT, selected, SLUG), raw)
        modified = dict(raw); modified[path] += b"evil"
        for archive in (tar_bytes(modified, selected), tar_bytes(raw, selected, symlink=path),
                        tar_bytes(raw, selected, extra=PREFIX + "recipe/extra")):
            with self.assertRaises(ValueError):
                intake.archive_files(archive, COMMIT, selected, SLUG)

    def test_candidate_binary_or_private_key_refused(self):
        raw, selected, *_ = fixture()
        for contents in (b"\0\x01", b"-----BEGIN RSA PRIVATE KEY-----\n"):
            bad, tree = dict(raw), dict(selected)
            rewrite(bad, tree, PREFIX + "recipe/payload", contents)
            with self.assertRaises(ValueError):
                intake.archive_files(tar_bytes(bad, tree), COMMIT, tree, SLUG)

    def test_metadata_docs_signature_notice_and_no_registered_repo(self):
        raw, selected, catalog, manifest, meta, review, recipe = fixture()
        result = intake.validate_recipe(SLUG, raw, selected, catalog)
        self.assertEqual(result[0], manifest)
        self.assertEqual(result[-1], "Dockerfile")
        bad = copy.deepcopy(catalog)
        bad["images"][0]["targets"] = [{"recipe_commit": COMMIT}]
        with self.assertRaises(ValueError):
            intake.validate_recipe(SLUG, raw, selected, bad)
        bad = copy.deepcopy(catalog)
        bad["images"][0]["state"] = "blocked"
        with self.assertRaises(ValueError):
            intake.validate_recipe(SLUG, raw, selected, bad)
        bad_raw, bad_tree, bad_manifest = dict(raw), dict(selected), copy.deepcopy(manifest)
        update_recipe(bad_raw, bad_tree, bad_manifest, "README.md", b"fake published claims\n")
        with self.assertRaisesRegex(ValueError, "documents differ"):
            intake.validate_recipe(SLUG, bad_raw, bad_tree, catalog)
        bad_review = copy.deepcopy(review)
        bad_review["signature_evidence"] = []
        contents = json.dumps(bad_review).encode()
        bad_manifest = copy.deepcopy(manifest)
        bad_manifest["review_sha256"] = intake.sha256(contents)
        bad_raw, bad_tree = dict(raw), dict(selected)
        rewrite(bad_raw, bad_tree, PREFIX + "review.json", contents)
        rewrite(bad_raw, bad_tree, PREFIX + "manifest.json", json.dumps(bad_manifest).encode())
        with self.assertRaisesRegex(ValueError, "signature evidence"):
            intake.validate_recipe(SLUG, bad_raw, bad_tree, catalog)

    def test_mutable_base_and_unsafe_script_refused(self):
        raw, selected, catalog, manifest, *_ = fixture()
        for path, data in (("Dockerfile", b"FROM alpine:latest\n"), ("tests/smoke.sh", b"docker push candidate\n"),
                           ("tests/smoke.sh", b"docker run --privileged image\n")):
            bad_raw, bad_tree, bad_manifest = dict(raw), dict(selected), copy.deepcopy(manifest)
            update_recipe(bad_raw, bad_tree, bad_manifest, path, data)
            with self.assertRaises(ValueError):
                intake.validate_recipe(SLUG, bad_raw, bad_tree, catalog)

    def test_seed_commit_signature_fixture_and_no_claims(self):
        raw, tree, catalog, manifest, meta, review, _ = fixture()
        for mode in ("wrong-commit", "claim", "compose", "fixture", "missing-proof", "modified-proof"):
            with self.subTest(mode=mode):
                raw2, tree2, manifest2, meta2 = dict(raw), dict(tree), copy.deepcopy(manifest), copy.deepcopy(meta)
                if mode == "wrong-commit":
                    manifest2["original_recipe_commit"] = "e" * 40
                elif mode == "claim":
                    meta2["evidence"][0]["status"] = "pass"
                elif mode == "compose":
                    meta2["compose"] = {}
                elif mode == "fixture":
                    manifest2["fixture_images"] = ["alpine:latest"]
                elif mode == "missing-proof":
                    raw2.pop(PREFIX + "evidence/signature.json")
                    tree2.pop(PREFIX + "evidence/signature.json")
                else:
                    rewrite(raw2, tree2, PREFIX + "evidence/signature.json", b"changed proof")
                metadata = json.dumps(meta2).encode()
                manifest2["metadata_sha256"] = intake.sha256(metadata)
                rewrite(raw2, tree2, PREFIX + "metadata.json", metadata)
                rewrite(raw2, tree2, PREFIX + "manifest.json", json.dumps(manifest2).encode())
                with self.assertRaises(ValueError):
                    intake.validate_recipe(SLUG, raw2, tree2, catalog)

    def test_executable_source_and_dockerfile_escape_rejected(self):
        _, _, _, _, meta, _, recipe = fixture()
        base = recipe["Dockerfile"]
        for data in (
            b"# syntax=docker/dockerfile:latest\n" + base,
            base + b"COPY --from=alpine:latest /bin/sh /bin/sh\n",
            base + b"RUN --mount=from=alpine:latest,target=/mnt true\n",
            base + b"RUN --network=host curl https://example.org\n",
            base + b"RUN --mount=type=secret,id=key true\n",
            base + b"ADD https://example.org/file /file\n",
            base + b"ADD --checksum=sha256:" + b"0"*64 + b" https://example.org/file /file\n",
            b"FROM scratch\n# " + base.splitlines()[1] + b"\n",
            b"ARG BASE=alpine:latest\nFROM $BASE\n",
            base + b"FROM 0\n",
            base + b"FROM scratch\nRUN --mount=from=0,target=/mnt true\n",
            base + b"FROM scratch AS last\nCOPY --from=1 /payload /payload\n",
            base + b"FROM scratch AS last\nRUN --mount=from=last,target=/mnt true\n",
            base + b"FROM scratch AS 0\n",
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                intake.validate_build(data, meta["source"])
        intake.validate_build(base + b"FROM scratch AS final\nCOPY --from=0 /payload /payload\n", meta["source"])
        named = base.replace(b"FROM scratch", b"FROM scratch AS first", 1)
        intake.validate_build(named + b"FROM first AS final\nCOPY --from=first /payload /payload\n"
                              b"RUN --mount=from=first,target=/mnt true\n", meta["source"])

    def test_evidence_symlinks_binary_and_mutation_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "original"
            source.write_bytes(b"hello")
            symlink = root / "symlink"
            symlink.symlink_to(source)
            with self.assertRaises(ValueError):
                intake.safe_read(symlink)
            source.write_bytes(b"hello\0")
            with self.assertRaises(ValueError):
                intake.safe_read(source)
            source.write_bytes(b"-----BEGIN RSA PRIVATE KEY-----")
            with self.assertRaises(ValueError):
                intake.safe_read(source)
            output = root / "out"
            output.mkdir()
            (output / "build.log").write_text("build")
            receipt = {"schema": 1, "publishable": False, "source_only": True, "factory_main": CENTRAL,
                       "intake_pr": 3, "intake_commit": COMMIT, "slug": SLUG, "platform":"linux/amd64",
                       "run_id": os.environ.get("GITHUB_RUN_ID"), "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
                       "status":"hold", "runtime_passed":False, "scan_passed":False,
                       "evidence_sha256":{"build.log":intake.sha256(b"build")}}
            (output / "intake-receipt.json").write_text(json.dumps(receipt))
            with patch.object(intake, "verify_checkout"):
                self.assertEqual(intake.check_evidence(output,3,COMMIT,SLUG,CENTRAL,"linux/amd64"), receipt)
                (output / "build.log").write_text("changed")
                with self.assertRaises(ValueError):
                    intake.check_evidence(output,3,COMMIT,SLUG,CENTRAL,"linux/amd64")

    def test_runtime_scan_receipts_never_archive_and_cleanup_is_exact(self):
        raw, selected, catalog, *_ = fixture()
        staged = (*intake.validate_recipe(SLUG, raw, selected, catalog), intake.sha256(raw[PREFIX + "manifest.json"]))
        for mode in ("pass", "scan-hold", "runtime-fail", "oversized", "missing-evidence"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                scanners = root / "scanners"
                scanners.mkdir()
                (scanners / "syft").write_bytes(b"fixture")
                (scanners / "grype").write_bytes(b"fixture")
                output = root / "output"
                calls = []
                def executor(*args, cwd=None, log=None, **kwargs):
                    calls.append(args)
                    if log:
                        log.write_text("fixture\n")
                    if args[:2] == ("bash", "tests/smoke.sh") and mode == "runtime-fail":
                        raise subprocess.CalledProcessError(2, args)
                    if args[:3] == ("docker", "image", "inspect"):
                        if args[-1] == "{{.Size}}":
                            return str(intake.MAX_IMAGE + 1 if mode == "oversized" else 1024)
                        return D("1")
                    return ""
                def scan(tag, receipt, work):
                    self.assertEqual(receipt["image_id"], D("1"))
                    (work / "local-image.tar").write_bytes(b"never upload")
                    (work / "sbom.syft.json").write_text("{}")
                    if mode != "missing-evidence":
                        (work / "grype.json").write_text("{}")
                    receipt["scan"] = {"scanner_exit": 2 if mode == "scan-hold" else 0,
                                       "sbom_sha256": intake.sha256(b"{}"), "grype_sha256": intake.sha256(b"{}")}
                    if mode == "scan-hold":
                        raise ValueError("strict scan hold")
                with patch.object(intake, "no_docker_credentials"), patch.object(intake, "verified_scanners"), patch.object(intake, "verify_checkout"):
                    result = intake.run_intake(3, COMMIT, SLUG, CENTRAL, "linux/amd64", "local", output, scanners,
                       stager=lambda *a: staged, executor=executor, proof=lambda *a, **k: {"native": True},
                       inspect=lambda *a, **k: {"image_id": D("1"), "layers": [D("2")]}, scan=scan)
                self.assertFalse(result["publishable"])
                self.assertEqual(result["runtime_passed"], mode not in {"runtime-fail", "oversized"})
                self.assertEqual(result["scan_passed"], mode == "pass")
                self.assertEqual(result["status"], {"pass": "runtime-and-scan-pass", "scan-hold": "runtime-pass-security-hold",
                                                    "runtime-fail": "hold", "oversized": "hold", "missing-evidence": "runtime-pass-security-hold"}[mode])
                build = next(c for c in calls if c[:3] == ("docker", "buildx", "build"))
                self.assertIn("--load", build)
                self.assertEqual(build[build.index("--network")+1], "none")
                self.assertNotIn("--push", build)
                self.assertNotIn("local-image.tar", {f.name for f in output.iterdir()})
                self.assertTrue(any(c[:3] == ("docker", "image", "rm") for c in calls))

    def test_scanner_archive_and_executable_identity_reverified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "scanners"
            source.mkdir()
            expected = {}
            for name in ("syft", "grype"):
                data = name.encode()
                (source / name).write_bytes(data)
                archive = root / (name + ".tgz")
                with tarfile.open(archive, "w:gz") as tar:
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
                expected[name] = intake.native.promotion.file_hash(archive)
            with patch.object(intake, "SCANNER_ARCHIVES", {"linux/amd64": expected}):
                intake.verified_scanners(source, "linux/amd64", root / "verified")
                (source / "syft").write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError, "executable changed"):
                    intake.verified_scanners(source, "linux/amd64", root / "bad")
                (source / "syft").write_bytes(b"syft")
                (root / "grype.tgz").write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError, "archive identity changed"):
                    intake.verified_scanners(source, "linux/amd64", root / "bad2")

    def test_workflow_dispatch_only_fixed_native_runners_and_artifacts(self):
        content = (ROOT / ".github/workflows/staged-native-intake.yml").read_text()
        self.assertIn("workflow_dispatch:", content)
        self.assertNotRegex(content, r"(?m)^\s*(pull_request|pull_request_target|schedule|push):")
        self.assertIn("max-parallel: 2", content)
        self.assertIn("runner: ubuntu-24.04-arm", content)
        self.assertIn("runner: ubuntu-24.04", content)
        self.assertIn("contents: read", content)
        self.assertNotIn("secrets.", content)
        self.assertNotIn("local-image.tar", content)
        self.assertNotIn("upload-release-assets", content)
        self.assertIn("persist-credentials: false", content)
        self.assertIn("steps.intake.outputs.evidence_ready == 'true'", content)
        self.assertIn("steps.proof.outputs.safe == 'true'", content)


if __name__ == "__main__":
    unittest.main()
