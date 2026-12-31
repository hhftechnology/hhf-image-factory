import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build", ROOT/"scripts/workflow-build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)

class BuildSequenceTests(unittest.TestCase):
    entry = {"id":"redis/default", "repository":"hhftechnology/hhf-image-redis",
             "sha":"a"*40, "source_commit":"b"*40, "source_sha256":"sha256:"+"c"*64,
             "context":".", "dockerfile":"Dockerfile", "build_args":{"APP_VERSION":"8.12.2"},
             "platforms":["linux/amd64"], "test":"test.sh"}

    def run_case(self, *, changed_id=False, mutate_archive=False, bad_test=False):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        recipe = root/"recipe"
        recipe.mkdir()
        (recipe/"Dockerfile").write_text("FROM scratch", encoding="utf-8")
        (recipe/"test.sh").write_text("# test fixture", encoding="utf-8")
        evidence = root/"evidence"
        calls = []
        ids = iter(["sha256:fixed", "sha256:fixed", "sha256:changed" if changed_id else "sha256:fixed"])
        def fake_run(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("git", "rev-parse"):
                return self.entry["sha"]
            if args[:2] == ("git", "status"):
                return ""
            if args[:3] == ("docker", "image", "inspect"):
                return next(ids)
            if args[:2] == ("docker", "save"):
                Path(args[args.index("--output")+1]).write_bytes(b"immutable archive")
        def fake_test(args, **kwargs):
            calls.append(tuple(args))
            if bad_test:
                raise build.subprocess.CalledProcessError(3, args)
            if mutate_archive:
                (evidence/"image.tar").write_bytes(b"changed archive")
        cli = ["workflow-build.py", "--target", self.entry["id"], "--sha", self.entry["sha"],
               "--platform","linux/amd64","--builder","reviewed-local","--recipe-root",str(recipe),"--evidence",str(evidence)]
        with patch.object(sys, "argv", cli), patch.object(build.plan, "select", return_value=self.entry), \
             patch.object(build.plan, "verify_catalog"), patch.object(build, "run", side_effect=fake_run), \
             patch.object(build.subprocess, "run", side_effect=fake_test):
            if bad_test or changed_id or mutate_archive:
                with self.assertRaises((ValueError, build.subprocess.CalledProcessError)):
                    build.main()
                self.assertFalse((evidence/"candidate.json").exists())
            else:
                build.main()
                candidate = json.loads((evidence/"candidate.json").read_text())
                self.assertTrue(candidate["integration_passed"])
                self.assertEqual(candidate["archive_sha256"], build.digest(evidence/"image.tar"))
                self.assertEqual(candidate["source_commit"], self.entry["source_commit"])
        self.assertEqual(sum(call[:3] == ("docker", "buildx", "build") for call in calls), 1)
        save = next(i for i,c in enumerate(calls) if c[:2] == ("docker","save"))
        load = next(i for i,c in enumerate(calls) if c[:2] == ("docker","load"))
        test = next(i for i,c in enumerate(calls) if c[0] == "bash")
        self.assertLess(save,load)
        self.assertLess(load,test)
        self.assertFalse(any(call[:2] in (("docker","push"),("docker","login")) for call in calls))

    def test_saves_and_loads_one_artifact_before_testing(self):
        self.run_case()

    def test_test_failure_is_not_promotable(self):
        self.run_case(bad_test=True)

    def test_archive_mutation_is_not_promotable(self):
        self.run_case(mutate_archive=True)

    def test_tag_mutation_is_not_promotable(self):
        self.run_case(changed_id=True)
