import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_released_rescan import fixture as release_fixture

MODULE = Path(__file__).resolve().parents[2] / "scripts/recipe-scaffold.py"
spec = importlib.util.spec_from_file_location("scaffold", MODULE)
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)


def fixture():
    meta = {
        "schema": 1, "slug": "sample", "title": "HHF Sample", "description": "A local service",
        "kind": "service", "source": {"url": "https://github.com/example/sample",
          "revision": "a" * 40, "digest": None, "artifact": "source-built", "archives": []},
        "recipe_commit": "b" * 40, "variants": [{"name": "default", "dockerfile": "Dockerfile",
          "version": "1.0.0", "platforms": ["linux/amd64", "linux/arm64"], "dependencies": []}],
        "license": "Example license; redistribution review pending.",
        "evidence": [{"label": "Review run", "url": "https://github.com/example/sample/actions/runs/1",
                      "status": "pass", "scope": "Local test on AMD64 only"}],
        "runtime": {"ports": [{"container": 8080, "protocol": "tcp", "purpose": "Local interface"}],
                    "volumes": [{"path": "/data", "purpose": "Local state"}],
                    "environment": [{"name": "AUTH_SECRET", "description": "Set securely", "required": True}],
                    "notes": ["No public ingress."]},
        "compose": {"variant": "default", "ports": [{"host": 8080, "container": 8080, "protocol": "tcp"}],
                    "volumes": [{"name": "data", "path": "/data"}], "command": [],
                    "environment": ["AUTH_SECRET"], "read_only": True, "cap_drop_all": True,
                    "tmpfs": ["/tmp:uid=1000,gid=1000,mode=0700"], "tested_evidence": "Local test on AMD64 only"},
        "compose_reason": "Local configuration was exercised; Compose is syntax checked.",
        "dockerignore_extra": [],
    }
    catalog = {"schema": 1, "images": [{"slug": "sample", "state": "pending",
              "targets": [{"variant": "default", "recipe_repository": "hhftechnology/hhf-image-sample",
                           "state": "pending", "platforms": ["linux/amd64", "linux/arm64"],
                           "dependencies": [], "source_commit": "a" * 40, "recipe_commit": "b" * 40,
                           "version": "1.0.0"}]}]}
    return meta, catalog


class TestScaffold(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()

    def test_generated_commands_reject_wrong_or_dirty_real_worktree(self):
        docs = self.root / "docs"
        docs.mkdir()
        reviewed = self.root / "hhf-image-sample-reviewed"
        probe = self.root / "calls"
        tools = self.root / "bin"
        tools.mkdir()
        env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"],
               "PROBE_LOG": str(probe)}
        def git(*args, cwd=docs):
            return subprocess.check_output(["git", *args], cwd=cwd, env=env,
                                           stderr=subprocess.DEVNULL, text=True).strip()
        git("init", "-q")
        git("config", "user.name", "test")
        git("config", "user.email", "test@example.invalid")
        git("config", "--local", "commit.gpgsign", "false")
        (docs / "tests").mkdir()
        (docs / "tests/smoke.sh").write_text('printf "smoke\\n" >> "$PROBE_LOG"\n')
        (docs / "Dockerfile").write_text("FROM scratch\n")
        (docs / ".gitignore").write_text("ignored.tmp\n")
        git("add", ".")
        git("commit", "-qm", "reviewed")
        pin = git("rev-parse", "HEAD")
        (docs / "Dockerfile").write_text("FROM scratch\n# newer\n")
        git("commit", "-qam", "newer documentation checkout")
        newer = git("rev-parse", "HEAD")
        docker = tools / "docker"
        docker.write_text('#!/bin/sh\nprintf "build\\n" >> "$PROBE_LOG"\n'
                          '[ "${FAIL_BUILD:-0}" = 0 ] || exit 9\n'
                          '[ "${DIRTY_BUILD:-0}" = 0 ] || touch unexpected.tmp\n')
        docker.chmod(0o755)
        meta, catalog = fixture()
        meta["recipe_commit"] = pin
        catalog["images"][0]["targets"][0]["recipe_commit"] = pin
        readme = sc.generate(meta, catalog)["README.md"]
        setup, build = re.findall(r"```sh\n(.*?)\n```", readme, re.S)[:2]
        def run(script=build, **extra):
            probe.write_text("")
            result = subprocess.run(["sh", "-c", script], cwd=docs,
                                    env={**env, **extra}, capture_output=True, text=True)
            return result.returncode, probe.read_text().splitlines()
        def refused():
            code, calls = run()
            self.assertNotEqual(code, 0)
            self.assertEqual(calls, [])
        # Missing destination, non-Git directory, and failed add must never
        # fall through to building in the documentation checkout.
        refused()
        reviewed.mkdir()
        (reviewed / "occupied").write_text("keep me")
        self.assertNotEqual(run(setup)[0], 0)
        refused()
        self.assertEqual((reviewed / "occupied").read_text(), "keep me")
        (reviewed / "occupied").unlink()
        reviewed.rmdir()
        # Setup itself must ignore replacement refs, not only later validation.
        git("replace", pin, newer)
        self.assertEqual(run(setup), (0, []))
        self.assertEqual((reviewed / "Dockerfile").read_text(),"FROM scratch\n")
        self.assertEqual(run(), (0, ["build", "smoke"]))
        git("replace", "-d", pin)
        # A second setup fails without destroying the existing reviewed tree.
        self.assertNotEqual(run(setup)[0], 0)
        self.assertEqual(run(), (0, ["build", "smoke"]))
        git("checkout", "--detach", newer, cwd=reviewed)
        refused()
        git("checkout", "--detach", pin, cwd=reviewed)
        for name in ("untracked.tmp", "ignored.tmp"):
            with self.subTest(name=name):
                (reviewed / name).write_text("unexpected")
                refused()
                (reviewed / name).unlink()
        (reviewed / "Dockerfile").write_text("modified")
        refused()
        git("add", "Dockerfile", cwd=reviewed)
        refused()
        git("restore", "--source=HEAD", "--staged", "--worktree", "Dockerfile", cwd=reviewed)
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                git("update-index", "--" + flag, "Dockerfile", cwd=reviewed)
                refused()
                git("update-index", "--no-" + flag, "Dockerfile", cwd=reviewed)
        # A replacement object can make HEAD and porcelain both look clean
        # while the checkout contains the newer unreviewed Dockerfile.
        git("replace", pin, newer, cwd=reviewed)
        git("read-tree", "--reset", "-u", "HEAD", cwd=reviewed)
        self.assertEqual(git("rev-parse", "HEAD", cwd=reviewed), pin)
        self.assertEqual(git("status", "--porcelain", cwd=reviewed), "")
        self.assertIn("# newer", (reviewed / "Dockerfile").read_text())
        refused()
        git("replace", "-d", pin, cwd=reviewed)
        git("read-tree", "--reset", "-u", "HEAD", cwd=reviewed)
        self.assertEqual(run(), (0, ["build", "smoke"]))
        # Recipe-controlled core.filemode=false masks a changed tracked mode.
        git("config", "core.filemode", "false", cwd=reviewed)
        original = (reviewed / "tests/smoke.sh").stat().st_mode
        (reviewed / "tests/smoke.sh").chmod(0o755)
        self.assertEqual(git("status", "--porcelain", cwd=reviewed), "")
        refused()
        (reviewed / "tests/smoke.sh").chmod(original)
        git("config", "core.filemode", "true", cwd=reviewed)
        # An externally configured fsmonitor hook must not execute during
        # validation or hide changes. Use only a disposable synthetic hook.
        monitor = tools / "monitor"
        marker = self.root / "monitor-called"
        monitor.write_text('#!/bin/sh\ntouch "' + str(marker) + '"\nexit 1\n')
        monitor.chmod(0o755)
        git("config", "core.fsmonitor", str(monitor), cwd=reviewed)
        (reviewed / "Dockerfile").write_text("dirty")
        refused()
        self.assertFalse(marker.exists())
        git("config", "--unset", "core.fsmonitor", cwd=reviewed)
        git("restore", "Dockerfile", cwd=reviewed)
        self.assertEqual(run(FAIL_BUILD="1"), (1, ["build"]))
        self.assertNotEqual(run(DIRTY_BUILD="1")[0], 0)
        self.assertEqual(probe.read_text().splitlines(), ["build"])
        (reviewed / "unexpected.tmp").unlink()
        self.assertEqual(run(), (0, ["build", "smoke"]))
        self.assertEqual(git("rev-parse", "HEAD"), newer)
        self.assertEqual(git("rev-parse", "HEAD", cwd=reviewed), pin)

    def test_verification_entries_keep_current_and_historical_scope_separate(self):
        meta, catalog = fixture()
        historical = "c" * 40
        meta["evidence"] = [
            {"label": "Current smoke", "url": None, "status": "pass",
             "scope": "Exact reviewed recipe " + meta["recipe_commit"]},
            {"label": "Historical smoke", "url": None, "status": "pass",
             "scope": "Earlier recipe " + historical + "; no fresh test claimed"},
            {"label": "Historical scan", "url": None, "status": "hold",
             "scope": "Earlier recipe " + historical + "; High finding unresolved"},
        ]
        readme = sc.generate(meta, catalog)["README.md"]
        self.assertIn("Each verification entry applies only to its recorded scope, including any identified revision or artifact.", readme)
        self.assertIn("Historical evidence does not establish a fresh test of the reviewed recipe.", readme)
        self.assertIn("No entry establishes acceptance of a later build or release.", readme)
        self.assertNotIn("Test results below apply only to the reviewed recipe commit", readme)
        self.assertIn(f"Reviewed recipe: [`{meta['recipe_commit']}`]", readme)
        for entry in meta["evidence"]:
            self.assertIn(f"- **{entry['status'].upper()}** — {entry['label']}: {entry['scope']}", readme)

    def test_tracked_ash_readme_intent_matches_renderer(self):
        root = MODULE.parents[1]
        meta = json.loads((root / "catalog/repository-docs/ash.json").read_text())
        catalog = json.loads((root / "catalog/catalog.json").read_text())
        manifest = json.loads((root / "catalog/fleet-rollout.json").read_text())
        # Retirement of this one-off pilot must deliberately update this test.
        managed = [row for row in manifest["managed"] if row["target"] == "ash/default"]
        self.assertEqual(len(managed), 1)
        self.assertIs(managed[0]["docs_only"], True)
        self.assertEqual(managed[0]["base_sha"], meta["recipe_commit"])
        changes = [c for c in manifest["changes"] if c["id"] == "ash-readme-pilot"]
        self.assertEqual(len(changes), 1)
        self.assertEqual([t["target"] for t in changes[0]["targets"]], ["ash/default"])
        files = changes[0]["targets"][0]["files"]
        self.assertEqual([f["path"] for f in files], ["README.md"])
        file = files[0]
        asset = (root / "fleet-assets" / file["asset"]).read_bytes()
        self.assertEqual(asset, sc.generate(meta, catalog)["README.md"].encode())
        self.assertEqual(file["after"], "sha256:" + hashlib.sha256(asset).hexdigest())

    def test_deterministic_source_only_docs_and_secure_compose(self):
        meta, catalog = fixture()
        generated = sc.generate(meta, catalog)
        self.assertEqual(generated, sc.generate(copy.deepcopy(meta), copy.deepcopy(catalog)))
        self.assertEqual(set(generated), set(sc.FILES))
        readme = generated["README.md"]
        self.assertIn("No published HHF image is claimed", readme)
        self.assertIn("Target platforms (not support claims)", readme)
        self.assertIn(meta["recipe_commit"], readme)
        self.assertNotIn("docker pull", readme)
        self.assertIn("git -c core.fsmonitor=false worktree add --detach ../hhf-image-sample-reviewed " + meta["recipe_commit"], readme)
        self.assertIn("cd ../hhf-image-sample-reviewed", readme)
        self.assertIn("# Run from this documentation checkout, not the detached worktree.", readme)
        self.assertIn("docker compose up -d --no-build", readme)
        self.assertNotIn("\ndocker compose build\n", readme)
        self.assertIn("Source archive digest: No separate archive digest recorded.", readme)
        compose = generated["compose.yml"]
        self.assertIn('image: "hhf-local/sample:candidate"', compose)
        self.assertIn("pull_policy: never", compose)
        self.assertIn('127.0.0.1:8080:8080/tcp', compose)
        self.assertIn("read_only: true", compose)
        self.assertIn('"no-new-privileges:true"', compose)
        self.assertIn("${AUTH_SECRET:?Set AUTH_SECRET locally before starting}", compose)
        self.assertIn("/tmp:uid=1000,gid=1000,mode=0700", compose)
        self.assertNotIn("privileged:", compose)
        self.assertNotIn("/var/run/docker.sock", compose)
        for name, value in generated.items():
            self.assertTrue(value.endswith("\n"), name)
            self.assertNotIn("\r", value)
        self.assertIn("*.sh text eol=lf", generated[".gitattributes"])
        self.assertIn(".env.*", generated[".gitignore"])
        ignores = generated[".dockerignore"].splitlines()
        for required in ("build/", "rootfs/", "licenses/", "LICENSE", "NOTICE", "apk-lock/", "tests/"):
            self.assertNotIn(required, ignores)

    def test_strict_attributes_profile_preserves_baseline_bytes(self):
        meta, catalog = fixture()
        standard = sc.generate(meta, catalog)
        meta["attributes_profile"] = "standard"
        self.assertEqual(standard, sc.generate(meta, catalog))
        meta["attributes_profile"] = "preserve-baseline-bytes"
        generated = sc.generate(meta, catalog)
        suffix = ("\n# Preserve reviewed repository baseline bytes and existing global LF policy.\n"
                  "* text=auto eol=lf\ndocs/baseline/** -text\n")
        self.assertEqual(generated[".gitattributes"], standard[".gitattributes"] + suffix)
        for name in standard:
            if name != ".gitattributes":
                self.assertEqual(standard[name], generated[name])
        sc.output(generated, self.root, False)
        sc.output(generated, self.root, True)
        for value in ("* -text", "preserve-baseline-bytes\n* -text", None, ["standard"]):
            meta["attributes_profile"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "attributes profile"):
                sc.generate(meta, catalog)

    def test_exact_protected_license_paths_and_byte_verification(self):
        meta, catalog = fixture()
        raw = b"Signed release license\r\nExact bytes\n"
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        name = "LICENSES/node-v24.24.0-LICENSE"
        meta["attributes_profile"] = "preserve-baseline-bytes"
        meta["preserve_license_paths"] = [{"path": name, "sha256": digest}]
        files = sc.generate(meta, catalog)
        self.assertTrue(files[".gitattributes"].endswith("docs/baseline/** -text\n" + name + " -text\n"))
        self.assertIn(digest, files["README.md"])
        self.assertIn(name, files["README.md"])
        license_path = self.root / name
        license_path.parent.mkdir()
        license_path.write_bytes(raw)
        self.assertEqual(sc.verify_protected_licenses(meta, self.root), {name: digest})
        sc.output(files, self.root, False)
        sc.output(files, self.root, True)
        self.assertEqual(license_path.read_bytes(), raw)
        license_path.write_bytes(raw.replace(b"\r\n", b"\n"))
        with self.assertRaisesRegex(ValueError, "byte hash differs"):
            sc.verify_protected_licenses(meta, self.root)
        license_path.unlink()
        with self.assertRaisesRegex(ValueError, "missing or unsafe"):
            sc.verify_protected_licenses(meta, self.root)
        outside = self.root / "not-a-license"
        outside.write_bytes(raw)
        license_path.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "missing or unsafe"):
            sc.verify_protected_licenses(meta, self.root)

    def test_protected_license_paths_reject_arbitrary_attributes(self):
        meta, catalog = fixture()
        digest = "sha256:" + "a" * 64
        invalid_names = ["LICENSES/../LICENSE", "LICENSES/sub/LICENSE", "LICENSES/*.txt",
                         "LICENSES/file with space", "LICENSES/file\n* -text", "LICENSES/file\\license",
                         "LICENSES/file.", "LICENSES/CON.txt", "licenses/exact.txt", "LICENSES/a..b"]
        for name in invalid_names:
            bad = copy.deepcopy(meta)
            bad["preserve_license_paths"] = [{"path": name, "sha256": digest}]
            with self.subTest(name=name), self.assertRaises(ValueError):
                sc.generate(bad, catalog)
        for entries in (
            [{"path": "LICENSES/Notice", "sha256": "latest"}],
            [{"path": "LICENSES/Notice", "sha256": digest, "directive": "text"}],
            [{"path": "LICENSES/Notice", "sha256": digest}, {"path": "LICENSES/Notice", "sha256": digest}],
            [{"path": "LICENSES/Notice", "sha256": digest}, {"path": "LICENSES/notice", "sha256": digest}],
        ):
            bad = copy.deepcopy(meta)
            bad["preserve_license_paths"] = entries
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                sc.generate(bad, catalog)
        no_profile = sc.generate(meta, catalog)
        meta["preserve_license_paths"] = []
        self.assertEqual(no_profile, sc.generate(meta, catalog))

    def test_base_and_dependent_service(self):
        meta, catalog = fixture()
        meta["kind"] = "base"
        meta["compose"] = None
        meta["source"]["revision"] = None
        meta["source"].update(artifact="official-base-derived")
        meta["source"]["digest"] = "sha256:" + "c" * 64
        catalog["images"][0]["targets"][0].pop("source_commit")
        files = sc.generate(meta, catalog)
        self.assertNotIn("compose.yml", files)
        self.assertNotIn("docker compose", files["README.md"])
        self.assertIn("Base image OCI digest: `" + meta["source"]["digest"] + "`", files["README.md"])
        self.assertIn("not a source revision", files["README.md"])
        self.assertNotIn("Source digest:", files["README.md"])
        meta["source"]["artifact"] = "official-artifact-derived"
        self.assertIn("Pinned upstream artifact digest:", sc.generate(meta, catalog)["README.md"])
        meta, catalog = fixture()
        meta["variants"][0]["dependencies"] = ["base/default"]
        catalog["images"][0]["targets"][0]["dependencies"] = ["base/default"]
        files = sc.generate(meta, catalog)
        self.assertNotIn("build:", files["compose.yml"])
        self.assertIn("prebuilt local candidate", files["README.md"])
        self.assertIn("verify_reviewed_worktree || exit 1", files["README.md"])
        self.assertNotIn("docker build -f", files["README.md"])
        self.assertNotIn("docker compose build", files["README.md"])

    def test_distinct_reference_source_archive_and_reviewed_seed_environment(self):
        meta, catalog = fixture()
        digest = "sha256:" + "c" * 64
        meta["source"]["source_archive"] = {"url": "https://codeload.github.com/example/sample/tar.gz/" + "a" * 40,
                                             "digest": digest}
        catalog["images"][0]["targets"][0]["source_sha256"] = digest
        meta["source"].update(artifact="official-artifact-derived", digest="sha256:" + "d" * 64)
        generated = sc.generate(meta, catalog)["README.md"]
        self.assertIn("Pinned upstream artifact digest: `sha256:" + "d" * 64, generated)
        self.assertIn("Source archive reference:", generated)
        self.assertIn(digest, generated)
        self.assertIn("not binary build equivalence", generated)
        for change in ({"digest": "sha256:" + "e" * 64}, {"url": "https://github.com/example/sample/archive/main.tar.gz"}):
            bad = copy.deepcopy(meta)
            bad["source"]["source_archive"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                sc.generate(bad, catalog)
        meta["runtime"]["environment"][0]["required"] = False
        meta["compose"]["seed_environment"] = ["AUTH_SECRET"]
        files = sc.generate(meta, catalog)
        self.assertIn("${AUTH_SECRET:-}", files["compose.yml"])
        self.assertNotIn("${AUTH_SECRET:?", files["compose.yml"])
        self.assertIn("First-launch bootstrap inputs for this example", files["README.md"])
        self.assertIn("rejects missing bootstrap values", files["README.md"])
        metadata = self.root / "sample.json"
        metadata.write_text(json.dumps(meta), encoding="utf-8")
        env_checks = []
        def record_config(*args, **kwargs):
            env_checks.append(kwargs["env"].get("AUTH_SECRET"))
            return mock.Mock(returncode=0)
        with mock.patch.object(sc.subprocess, "run", side_effect=record_config):
            self.assertEqual(sc.validate_directory(self.root, catalog, True)["validated"], ["sample"])
        self.assertEqual(env_checks, ["synthetic-config-check", None])
        bad = copy.deepcopy(meta)
        bad["runtime"]["environment"][0]["required"] = True
        with self.assertRaises(ValueError):
            sc.generate(bad, catalog)
        for seed in (["UNREVIEWED"], ["AUTH_SECRET","AUTH_SECRET"]):
            bad = copy.deepcopy(meta)
            bad["compose"]["seed_environment"] = seed
            with self.assertRaises(ValueError):
                sc.generate(bad, catalog)

    def test_reject_bad_metadata(self):
        changes = [
            lambda m: m.update(extra="unexpected"),
            lambda m: m.update(slug="../elsewhere"),
            lambda m: m.update(kind="base"),
            lambda m: m.update(recipe_commit="main"),
            lambda m: m.update(recipe_commit="d" * 40),
            lambda m: m["source"].update(url="https://example.com@evil.test/project"),
            lambda m: m["source"].update(url="javascript:alert(1)"),
            lambda m: m["source"].update(revision="c" * 40),
            lambda m: m["source"].update(revision=None),
            lambda m: m["source"].update(digest="latest"),
            lambda m: m["source"].update(artifact="official-artifact-derived"),
            lambda m: m["source"].update(archives=[{"platform":"linux/amd64","url":"https://github.com/example/sample/releases/download/v1/archive","digest":"sha256:"+"a"*64}]),
            lambda m: m["variants"][0].update(platforms=["linux/amd64"]),
            lambda m: m["variants"][0].update(platforms=["linux/amd64", "linux/arm64", "linux/arm64"]),
            lambda m: m["variants"][0].update(version="2.0.0"),
            lambda m: m["variants"][0].update(dockerfile="../Dockerfile"),
            lambda m: m["compose"].update(privileged=True),
            lambda m: m["compose"]["ports"][0].update(host="0.0.0.0:8080"),
            lambda m: m["compose"]["ports"][0].update(container=42),
            lambda m: m["compose"]["volumes"][0].update(name="./host-secret"),
            lambda m: m["runtime"]["volumes"][0].update(path="/proc/1"),
            lambda m: m["compose"]["volumes"][0].update(path="/var/run/docker.sock"),
            lambda m: m["compose"].update(tmpfs=["/tmp:exec"]),
            lambda m: m["compose"].update(tmpfs=["/data"]),
            lambda m: m["compose"].update(environment=[]),
            lambda m: m["compose"].update(environment=["UNREVIEWED"]),
            lambda m: m["compose"].update(command=["${SECRET}"]),
            lambda m: m["evidence"][0].update(status="pending"),
            lambda m: m["compose"].update(tested_evidence=""),
            lambda m: m.update(dockerignore_extra=["build/"]),
            lambda m: m.update(description="line one\n<img>"),
        ]
        for i, change in enumerate(changes):
            meta, catalog = fixture()
            change(meta)
            with self.subTest(change=i), self.assertRaises(ValueError):
                sc.generate(meta, catalog)

    def test_plain_markdown_data_cannot_inject_links_or_html(self):
        meta, catalog = fixture()
        meta["description"] = "fake [link](https://evil.invalid) <script> | table"
        rendered = sc.generate(meta, catalog)["README.md"]
        self.assertNotIn("[link](", rendered)
        self.assertNotIn("<script>", rendered)
        self.assertIn("\\| table", rendered)

    def test_safe_create_check_refuse_overwrite_and_stale_compose(self):
        meta, catalog = fixture()
        files = sc.generate(meta, catalog)
        sc.output(files, self.root, False)
        sc.output(files, self.root, True)
        sc.output(files, self.root, False)
        before = (self.root / ".gitignore").read_bytes()
        (self.root / "README.md").write_text("manual content")
        with self.assertRaises(ValueError):
            sc.output(files, self.root, False)
        with self.assertRaises(ValueError):
            sc.output(files, self.root, True)
        self.assertEqual(before, (self.root / ".gitignore").read_bytes())
        (self.root / "README.md").write_bytes(files["README.md"].encode())
        meta["compose"] = None
        with self.assertRaisesRegex(ValueError, "stale generated compose|refuse overwrite"):
            sc.output(sc.generate(meta, catalog), self.root, False)

    def test_release_notes_require_exact_ledger_receipt_never_authorize(self):
        record, receipt, catalog = release_fixture()
        raw = json.dumps(receipt, sort_keys=True).encode()
        digest = hashlib.sha256(raw).hexdigest()
        p = self.root / (digest + ".json")
        p.write_bytes(raw)
        ledger = {"schema": 1, "releases": [dict(record, receipt_sha256="sha256:" + digest)]}
        r = sc.draft_release(ledger, catalog, self.root, record["target"], record["version"])
        self.assertFalse(r["publishable"])
        self.assertFalse(r["signature_verified"])
        self.assertEqual(r["status"], "hold")
        self.assertIn("Not publication evidence", r["notes"])
        self.assertEqual(r, sc.draft_release(ledger, catalog, self.root, record["target"], record["version"]))
        with self.assertRaises(ValueError):
            sc.draft_release(ledger, catalog, self.root, record["target"], "1.0.0-hhf.1")
        p.write_text("{}")
        with self.assertRaises(ValueError):
            sc.draft_release(ledger, catalog, self.root, record["target"], record["version"])

    def test_render_all_deterministic_artifact_only_and_catalog_registration(self):
        meta, catalog = fixture()
        metadata = self.root / "metadata"
        metadata.mkdir()
        (metadata / "sample.json").write_text(json.dumps(meta), encoding="utf-8")
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        manifest = sc.render_all(metadata, catalog, artifacts, False)
        self.assertEqual(manifest, sc.render_all(metadata, catalog, artifacts, True))
        self.assertFalse(manifest["publishable"])
        (artifacts / "sample" / "local-secret.env").write_text("test dummy")
        with self.assertRaisesRegex(ValueError, "unexpected file"):
            sc.render_all(metadata, catalog, artifacts, True)
        catalog["images"].append({"slug":"new", "targets":[{"variant":"default","recipe_commit":"e"*40}]})
        with self.assertRaisesRegex(ValueError, "registered recipe"):
            sc.validate_directory(metadata, catalog, False)

    def test_validate_directory_compose_uses_synthetic_env(self):
        meta, catalog = fixture()
        (self.root / "sample.json").write_text(json.dumps(meta), encoding="utf-8")
        with mock.patch.dict(sc.os.environ, {"AUTH_SECRET": "must-not-leak"}), \
             mock.patch.object(sc.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            result = sc.validate_directory(self.root, catalog, True)
            args, kwargs = run.call_args
            self.assertEqual(args[0][:2], ["docker", "compose"])
            self.assertEqual(kwargs["env"]["AUTH_SECRET"], "synthetic-config-check")
            self.assertNotIn("must-not-leak", str(kwargs))
            self.assertEqual(result["validated"], ["sample"])
            self.assertFalse(result["publishable"])
        (self.root / "sample.json").write_text('{"schema":1,"schema":1}', encoding="utf-8")
        with self.assertRaises(ValueError):
            sc.validate_directory(self.root, catalog, False)


if __name__ == "__main__":
    unittest.main()
