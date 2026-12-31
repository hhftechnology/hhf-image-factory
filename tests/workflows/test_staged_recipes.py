import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")

class StagedRecipeTests(unittest.TestCase):
    def test_staged_receipts_never_authorize_publication(self):
        catalog = json.loads((ROOT/"catalog/catalog.json").read_text(encoding="utf-8"))
        staged = json.loads((ROOT/"catalog/staged-recipes.json").read_text(encoding="utf-8"))
        self.assertEqual(staged["schema"], 1)
        images = {i["slug"]: i for i in catalog["images"]}
        seen = set()
        for row in staged["records"]:
            key = row["slug"], row["variant"]
            self.assertNotIn(key, seen)
            seen.add(key)
            image = images[row["slug"]]
            matches = [t for t in image.get("targets", []) if t["variant"] == row["variant"]]
            self.assertEqual(len(matches), 1, key)
            self.assertIn(row["release_state"], ("pending", "blocked"), key)
            self.assertEqual(image["state"], row["release_state"])
            self.assertEqual(matches[0]["state"], row["release_state"])
            self.assertIs(row["publication_approved"], False)
            self.assertEqual(row["recipe_repository"], "hhftechnology/hhf-image-"+image.get("distribution_name",row["slug"]))
            self.assertTrue(set(row["platforms_tested"]).issubset(set(row["platforms_defined"])))
            if row["platforms_tested"]:
                self.assertRegex(row["tested_image_config"], DIGEST)
            if row["kind"] == "official-base-derived":
                self.assertIsNone(row["source_archive_sha256"], "OCI digest is not source archive")
                self.assertRegex(row["base_index"], DIGEST)
            for name, digest in row.get("file_sha256", {}).items():
                self.assertFalse(Path(name).is_absolute())
                self.assertNotIn("..", Path(name).parts)
                self.assertNotIn("\\", name)
                self.assertNotIn(":", name)
                self.assertRegex(digest, HEX)
            self.assertTrue(row["release_gates"], key)
        self.assertTrue(seen)
