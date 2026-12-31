import copy
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("plan", ROOT / "scripts/workflow-plan.py")
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)

class PlanTests(unittest.TestCase):
    entry = {"id":"redis/default", "repository":"hhftechnology/hhf-image-redis", "sha":"a"*40,
             "source_commit":"b"*40, "source_sha256":"sha256:"+"c"*64,
             "context":".", "dockerfile":"Dockerfile", "build_args":{"APP_VERSION":"8.12.2"},
             "platforms":["linux/amd64", "linux/arm64", "linux/arm/v7"], "test":"tests/smoke.sh"}

    def file(self, entries):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)/"targets.json"
        path.write_text(json.dumps({"targets":entries}), encoding="utf-8")
        return path

    def test_native_matrix_and_arm_v7(self):
        entry = plan.select(self.entry["id"], self.entry["sha"], self.file([self.entry]))
        self.assertEqual([m["runner"] for m in plan.matrix(entry)["include"]],
                         ["ubuntu-24.04", "ubuntu-24.04-arm", "ubuntu-24.04-arm"])

    def test_unknown_or_wrong_sha_refused(self):
        for target, sha in [("redis/default", "b"*40), ("redis/other", "a"*40), ("redis/default", "main")]:
            with self.assertRaises(ValueError):
                plan.select(target, sha, self.file([self.entry]))
        with self.assertRaises(ValueError):
            plan.select(self.entry["id"], self.entry["sha"], self.file([]))

    def test_bad_entries_refused(self):
        for key, value in [("repository", "attacker/redis"), ("sha", "main"), ("context", "../"),
                           ("test", "/tmp/test"), ("test", "."), ("dockerfile", "nested/../a"),
                           ("platforms", ["linux/arm64", "linux/arm64"]),
                           ("platforms", ["linux/s390x"]), ("build_args", {"APP_X":"a\nb"}),
                           ("build_args", {"SECRET":"bad"}), ("id", "redis;echo/default")]:
            with self.subTest(key=key, value=value):
                entry = copy.deepcopy(self.entry)
                entry[key] = value
                with self.assertRaises(ValueError):
                    plan.read_plan(self.file([entry]))
        with self.assertRaises(ValueError):
            plan.read_plan(self.file([self.entry, self.entry]))

    def test_authoritative_plan_must_match(self):
        catalog_target = {"id":self.entry["id"], "recipe_commit":self.entry["sha"],
                          "recipe_repository":self.entry["repository"], "source_commit":self.entry["source_commit"],
                          "source_sha256":self.entry["source_sha256"], "platforms":list(reversed(self.entry["platforms"])),
                          "version":self.entry["build_args"]["APP_VERSION"]}
        catalog = {"schema":1, "dry_run":True, "changed":[self.entry["id"]], "targets":[catalog_target]}
        plan.check_catalog_entry(self.entry, catalog)
        for key, val in [("recipe_commit","d"*40), ("source_commit","d"*40),
                         ("source_sha256","sha256:"+"e"*64), ("platforms",["linux/amd64"]),
                         ("version","8.12.3"), ("recipe_repository","not/hhf")]:
            bad = copy.deepcopy(catalog)
            bad["targets"][0][key] = val
            with self.assertRaises(ValueError):
                plan.check_catalog_entry(self.entry, bad)
        with_dependency=copy.deepcopy(catalog)
        with_dependency["targets"].append({**catalog_target,"id":"go/default"})
        with self.assertRaises(ValueError):
            plan.check_catalog_entry(self.entry,with_dependency)
        empty = copy.deepcopy(catalog)
        empty["targets"] = []
        with self.assertRaises(ValueError):
            plan.check_catalog_entry(self.entry, empty)

    def test_foundation_images_require_allowed_immutable_digest(self):
        for image in ("docker.io/library/golang:1.27.5@sha256:"+"d"*64,):
            entry = copy.deepcopy(self.entry)
            entry["build_args"]["GO_IMAGE"] = image
            plan.read_plan(self.file([entry]))
        for image in ("ghcr.io/hhftechnology/go:latest",
                      "ghcr.io/hhftechnology/go@sha256:"+"c"*64,
                      "ghcr.io/hhftechnology/unrelated@sha256:"+"c"*64,
                      "docker.io/hhftechnology/go@sha256:"+"c"*64,
                      "docker.io/unreviewed-provider/go@sha256:"+"c"*64,
                      "ghcr.io/other/go@sha256:"+"d"*64,
                      "docker.io/library/golang@sha256:short"):
            entry = copy.deepcopy(self.entry)
            entry["build_args"]["BASE_IMAGE"] = image
            with self.assertRaises(ValueError):
                plan.read_plan(self.file([entry]))

    def test_duplicate_json_keys_refused(self):
        path = self.file([])
        path.write_text('{"targets":[],"targets":[]}', encoding="utf-8")
        with self.assertRaises(ValueError):
            plan.read_plan(path)

    def test_paths_exist_inside_recipe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root/"Dockerfile").write_text("FROM scratch", encoding="utf-8")
            self.assertEqual(plan.locate(root, "Dockerfile"), root/"Dockerfile")
            with self.assertRaises(OSError):
                plan.locate(root, "tests/missing.sh")

    def test_actions_are_pinned_and_no_untrusted_publish_capability(self):
        files = sorted((ROOT/".github/workflows").glob("*.y*ml"))
        self.assertTrue({"build-candidate.yml", "validate-workflows.yml", "poll.yml", "promote.yml", "rescan.yml", "native-pilot.yml"}.issubset({file.name for file in files}))
        for file in files:
            content = file.read_text(encoding="utf-8")
            for ref in re.findall(r"(?m)^\s*(?:-\s*)?uses:\s*(\S+)", content):
                self.assertRegex(ref, r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_./-]+@[a-f0-9]{40}$")
            public = content
            if file.name == "auto-merge.yml":
                public, protected = content.split("\n  merge:", 1)
                self.assertIn("schedule:", public)
                self.assertIn("workflow_dispatch:", public)
                self.assertNotIn("pull_request:", content)
                self.assertNotIn("pull_request_target", content)
                self.assertIn("needs.plan.outputs.enabled == 'true'", protected)
                self.assertIn("vars.FACTORY_AUTO_MERGE_ENABLED == 'true'", protected)
                self.assertIn("github.ref == 'refs/heads/main'", protected)
                self.assertIn("environment: production-promotion", protected)
                self.assertIn("repositories: ${{ matrix.repository_name }}", protected)
                self.assertEqual(set(re.findall(r"secrets\.([A-Z_]+)", protected)), {"FACTORY_APP_PRIVATE_KEY"})
                self.assertEqual(set(re.findall(r"(?m)^\s*permission-([a-z-]+):\s*(read|write)\s*$", protected)),
                                 {("administration","read"),("actions","read"),("checks","read"),("statuses","read"),
                                  ("contents","write"),("contents","read"),("pull-requests","write"),("pull-requests","read")})
                self.assertNotRegex(protected, r"\bwrite-all\b|packages:\s*write|id-token:\s*write|DOCKERHUB_TOKEN|docker\s+(push|login)|\bgit\s+push|permission-workflows")
                self.assertIn("repositories: hhf-image-factory", protected)
                self.assertLess(protected.index("scripts/auto-merge.py central-guard"), protected.index("id: app"))
                self.assertIn('scripts/auto-merge.py apply --repository "$REPOSITORY" --execute', protected)
                writer, rehearsal = protected.split("\n  rehearse:",1)
                self.assertIn("inputs.rehearsal == false", writer)
                self.assertIn("inputs.rehearsal == true", rehearsal)
                self.assertIn("vars.FACTORY_AUTO_MERGE_ENABLED == 'false'", rehearsal)
                self.assertIn("repositories: hhf-image-ash", rehearsal)
                self.assertIn("scripts/auto-merge.py central-guard --rehearsal", rehearsal)
                self.assertIn("scripts/auto-merge.py apply --repository hhftechnology/hhf-image-ash --rehearsal", rehearsal)
                self.assertNotIn("--execute", rehearsal)
                self.assertNotRegex(rehearsal,r"permission-[a-z-]+: write")

            if file.name == "promote.yml":
                public, protected = content.split("\n  publish-verified-release:",1)
                self.assertIn("workflow_dispatch:", public)
                self.assertNotIn("pull_request:", content)
                self.assertNotIn("schedule:", content)
                self.assertIn("needs.authorize-publication.outputs.authorized == 'true'", protected)
                self.assertIn("github.ref == 'refs/heads/main'", protected)
                self.assertIn("github.actor == 'hhftechnology'", protected)
                self.assertIn("environment: production-promotion", protected)
                self.assertIn("scripts/live-promotion.py authorize", public)
                self.assertIn("scripts/live-promotion.py authorize", protected)
                self.assertIn("default: false\n        type: boolean", public)
                self.assertEqual(set(re.findall(r"(?m)^      ([a-z-]+):\s*write\s*$", protected)),
                                 {"packages","attestations","id-token"})
                self.assertEqual(set(re.findall(r"secrets\.([A-Z_]+)", protected)),
                                 {"DOCKERHUB_TOKEN","FACTORY_APP_PRIVATE_KEY"})
                self.assertNotRegex(protected, r"\bwrite-all\b|docker\s+(push|login)|\bgit\s+push")
                self.assertIn("permission-administration: read", protected)
            elif file.name == "fleet-rollout.yml":
                public, protected = content.split("\n  propose:", 1)
                self.assertNotIn("paths:", public.split("jobs:",1)[0])
                self.assertIn("pull_request:", public)
                self.assertIn("branches: [main]", public)
                self.assertIn("environment: production-promotion", protected)
                self.assertIn("github.ref == 'refs/heads/main'", protected)
                self.assertIn("github.actor == 'hhftechnology'", protected)
                self.assertIn("github.triggering_actor == 'hhftechnology'", protected)
                self.assertIn("needs.authorize.result == 'success'", protected)
                self.assertIn("scripts/fleet-rollout.py authorize", public)
                self.assertIn("scripts/fleet-rollout.py authorize", protected)
                self.assertIn("needs.select.outputs.enabled == 'true'", public)
                self.assertEqual(set(re.findall(r"secrets\.([A-Z_]+)", protected)), {"FACTORY_APP_PRIVATE_KEY"})
                self.assertEqual(set(re.findall(r"(?m)^          ([a-z-]+):\s*write\s*$", protected)),
                                 {"permission-contents", "permission-pull-requests", "permission-workflows"})
                self.assertEqual(protected.count("permission-workflows: write"), 1)
                self.assertIn("if: needs.authorize.outputs.workflow == 'true'", protected)
                self.assertIn("permission-administration: read", protected)
                managed_writer, central_writer = protected.split("\n  central-propose:", 1)
                self.assertIn("needs.discover.outputs.proposal_enabled == 'true'", central_writer)
                self.assertIn("github.event_name == 'schedule'", central_writer)
                self.assertIn("environment: production-promotion", central_writer)
                self.assertIn("repositories: hhf-image-factory", central_writer)
                self.assertIn("scripts/fleet-rollout.py proposal-authorize", central_writer)
                self.assertNotIn("permission-workflows: write", central_writer)
                self.assertEqual(set(re.findall(r"secrets\.([A-Z_]+)", central_writer)), {"FACTORY_APP_PRIVATE_KEY"})
                for writer, verifier, mint in ((managed_writer, "scripts/fleet-rollout.py verify-central", "id: recipe-app"),
                                                (central_writer, "scripts/fleet-rollout.py proposal-verify-central", "id: central-app")):
                    self.assertLess(writer.index("id: central-proof"), writer.index(verifier))
                    self.assertLess(writer.index(verifier), writer.index(mint))
                    self.assertIn("repositories: hhf-image-factory", writer)
                    self.assertIn("permission-contents: read", writer)
                    self.assertIn("FLEET_CENTRAL_PROOF_TOKEN", writer)
                self.assertNotRegex(protected, r"\bwrite-all\b|packages:\s*write|id-token:\s*write|docker\s+(push|login)|\bgit\s+push|DOCKERHUB_TOKEN")
            for forbidden in (r"\bsecrets\.", r"\bwrite-all\b", r"\bwrite\b:",
                              r"\bpackages:\s*write", r"\bid-token:\s*write",
                              r"docker\s+(push|login)", r"\bgit\s+push", r"\bnpm\s", r"\bnpx\s",
                              r"pull_request_target", r"(?m)^\s+[a-z-]+:\s*write\s*(?:#.*)?$"):
                self.assertNotRegex(public, forbidden)


if __name__ == "__main__":
    unittest.main()
