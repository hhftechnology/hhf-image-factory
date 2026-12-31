import copy
import json
import tempfile
import unittest
from pathlib import Path
from test_recipe_scaffold import fixture, sc
import test_onboarding_plan as onboarding_tests
from test_workflow_plan import plan
import test_live_promotion as policy_tests


class SourceOnlyAliasTests(unittest.TestCase):
    def test_scaffold_uses_reviewed_alias_not_canonical_slug(self):
        meta, catalog = fixture()
        item = catalog["images"][0]
        item["distribution_name"] = "neutral-package"
        item["targets"][0]["recipe_repository"] = "hhftechnology/hhf-image-neutral-package"
        meta["title"] = "HHF Neutral Package"
        files = sc.generate(meta, catalog)
        self.assertIn("/hhf-image-neutral-package/tree/", files["README.md"])
        self.assertIn("../hhf-image-neutral-package-reviewed", files["README.md"])
        self.assertIn("hhf-local/neutral-package:candidate", files["README.md"])
        self.assertIn("independently maintained HHF packaging", files["README.md"])
        self.assertIn(meta["source"]["url"], files["README.md"])
        self.assertIn("  neutral-package:", files["compose.yml"])
        self.assertIn("hhf-local/neutral-package:candidate", files["compose.yml"])
        self.assertNotIn("hhf-image-sample", files["README.md"])
        item["targets"][0]["recipe_repository"] = "hhftechnology/hhf-image-sample"
        with self.assertRaises(ValueError): sc.generate(meta, catalog)

    def test_yaml_ambiguous_keys_remain_string_service_names(self):
        for alias in ("null", "true", "false", "yes", "no", "on", "off", "y", "n",
                      "123", "1e3", "0x123", "2026-12-31"):
            with self.subTest(alias=alias):
                meta, catalog = fixture()
                item = catalog["images"][0]
                item["distribution_name"] = alias
                item["targets"][0]["recipe_repository"] = "hhftechnology/hhf-image-" + alias
                compose = sc.generate(meta, catalog)["compose.yml"]
                self.assertIn(f'  "{alias}":\n', compose)
                self.assertIn(f'"hhf-local/{alias}:candidate"', compose)

    def test_invalid_alias_and_global_collisions(self):
        meta, catalog = fixture()
        for value in (None, "", "../other", "BAD", "hhf-image-other", "sample", True):
            bad = copy.deepcopy(catalog)
            bad["images"][0]["distribution_name"] = value
            with self.subTest(value=value), self.assertRaises(ValueError): sc.rescan.distribution_names(bad)
        for rows in ([{"slug":"sample","distribution_name":"other"},{"slug":"other"}],
                     [{"slug":"sample","distribution_name":"neutral"},{"slug":"other","distribution_name":"neutral"}]):
            with self.assertRaises(ValueError): sc.rescan.distribution_names({"schema":1,"images":rows})

    def test_onboarding_requires_alias_bound_evidence(self):
        case = onboarding_tests.NamespacePlanTests(); case.setUp()
        case.catalog["images"][0]["distribution_name"] = "neutral-base"
        case.record["github_repo"] = "hhf-image-neutral-base"
        with self.assertRaises(ValueError): case.result()
        case.record["distribution_name"] = "neutral-base"
        result = case.result()
        self.assertEqual(result["slug"], "alpine")
        self.assertEqual(result["repository"], "hhftechnology/hhf-image-neutral-base")
        self.assertEqual(result["registries"], ["ghcr.io/hhftechnology/neutral-base", "docker.io/hhftechnology/neutral-base"])
        self.assertFalse(result["authorized_to_publish"])
        self.assertFalse(result["authorized_to_create"])

    def test_release_paths_refuse_alias_to_prevent_wrong_subjects(self):
        meta, catalog = fixture()
        item = catalog["images"][0]
        item["distribution_name"] = "neutral-package"
        item["targets"][0]["recipe_repository"] = "hhftechnology/hhf-image-neutral-package"
        item["state"] = "ready"
        with self.assertRaisesRegex(ValueError, "source-only"): sc.rescan.graph(catalog)
        item["state"] = "pending"
        item["targets"][0]["state"] = "ready"
        with self.assertRaisesRegex(ValueError, "source-only"): sc.rescan.graph(catalog)
        entry = {"id":"sample/default","repository":"hhftechnology/hhf-image-neutral-package","sha":"a"*40,
                 "source_commit":"b"*40,"source_sha256":"sha256:"+"c"*64,"context":".","dockerfile":"Dockerfile",
                 "build_args":{"APP_VERSION":"1.2.3"},"platforms":["linux/amd64"],"test":"tests/smoke.sh"}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"workflow-targets.json"
            p.write_text(json.dumps({"targets":[entry]}),encoding="utf-8")
            with self.assertRaisesRegex(ValueError,"wrong recipe repository"): plan.read_plan(p)
        policy = policy_tests.PolicyTests(); policy.setUp()
        try:
            policy.entry["repository"] = "hhftechnology/hhf-image-neutral-package"
            with self.assertRaisesRegex(ValueError,"approval differs"): policy.check()
        finally:
            policy.doCleanups()
