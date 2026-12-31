import datetime as dt
import importlib.util
import pathlib
import unittest

p = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "onboarding-plan.py"
spec = importlib.util.spec_from_file_location("onboarding", p)
onboarding = importlib.util.module_from_spec(spec)
spec.loader.exec_module(onboarding)

class NamespacePlanTests(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)
        self.catalog = {"schema": 1, "images": [{"slug": "alpine", "state": "pending"}]}
        self.record = {"slug": "alpine", "github_repo": "hhf-image-alpine", "github_repo_exists": False,
                       "ghcr_name_status": "free", "docker_hub_public_name_exists": False,
                       "docker_hub_private_name_status": "free"}
        self.evidence = {"owner": "hhftechnology", "catalog_count": 1, "checked_utc": self.now.isoformat(),
                         "ghcr_authenticated_owner_package_count": 0,
                         "docker_hub_public_inventory_complete": True,
                         "docker_hub_private_inventory_verified": True, "records": [self.record]}
    def result(self):
        return onboarding.plan(self.catalog, self.evidence, [], self.now)["results"][0]
    def test_clear_is_snapshot_only(self):
        result = self.result()
        self.assertEqual(result["namespace_review"], "clear_snapshot_only")
        self.assertFalse(result["authorized_to_create"])
        self.assertFalse(result["authorized_to_publish"])
    def test_public_collision(self):
        self.record["docker_hub_public_name_exists"] = True
        self.assertIn("docker_hub_public_exists", self.result()["reasons"])
    def test_existing_repo_never_adopt(self):
        self.record["github_repo_exists"] = True
        self.assertIn("existing_repository_no_create_or_adopt", self.result()["reasons"])
    def test_private_inventory_missing(self):
        self.evidence["docker_hub_private_inventory_verified"] = False
        self.record["ghcr_name_status"] = "unknown"
        self.evidence["ghcr_authenticated_owner_package_count"] = None
        self.assertEqual(self.result()["namespace_review"], "hold")
        self.assertIn("ghcr_authenticated_inventory_missing", self.result()["reasons"])
        self.assertIn("docker_hub_authenticated_inventory_missing", self.result()["reasons"])
    def test_catalog_blocked(self):
        self.catalog["images"][0]["state"] = "blocked"
        self.assertIn("catalog_blocked", self.result()["reasons"])
    def test_stale_snapshot_rejected(self):
        self.evidence["checked_utc"] = (self.now - dt.timedelta(hours=25)).isoformat()
        with self.assertRaises(ValueError):
            self.result()
    def test_missing_rows_rejected(self):
        self.evidence["records"] = []
        with self.assertRaises(ValueError):
            self.result()
    def test_duplicate_rows_rejected(self):
        self.evidence["records"].append(self.record)
        with self.assertRaises(ValueError):
            self.result()
    def test_unknown_repo_rejected(self):
        self.record["github_repo"] = "existing-unrelated"
        with self.assertRaises(ValueError):
            self.result()
    def test_unknown_slug_rejected(self):
        with self.assertRaises(ValueError):
            onboarding.plan(self.catalog, self.evidence, ["../../other"], self.now)
    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            onboarding.no_duplicates([("owner", "a"), ("owner", "b")])

if __name__ == "__main__":
    unittest.main()
