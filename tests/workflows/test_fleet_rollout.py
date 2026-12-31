import copy
import importlib.util
import io
import subprocess
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("fleet", ROOT / "scripts/fleet-rollout.py")
fleet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fleet)

BASE = "a" * 40
TREE = "b" * 40
COMMIT = "c" * 40
NEW_TREE = "d" * 40
OLD = {"version": "1.2.3", "source_commit": "e" * 40, "source_sha256": "sha256:" + "f" * 64}
NEW = {"version": "1.2.4", "source_commit": "1" * 40, "source_sha256": "sha256:" + "2" * 64}
REPO = "hhftechnology/hhf-image-neutral"
TARGET = "upstream/default"
SOURCE = "https://github.com/example/upstream"
OLD_DATA = b"old\n"
NEW_DATA = b"new\n"
OLD_BLOB, NEW_BLOB = fleet.blob_sha(OLD_DATA), fleet.blob_sha(NEW_DATA)
BRANCH_PROTECTION = {"enforce_admins": {"enabled": True}, "required_pull_request_reviews": {
    "required_approving_review_count": 1, "dismiss_stale_reviews": True,
    "bypass_pull_request_allowances": {"users": [], "teams": [], "apps": []}},
    "required_status_checks": {"strict": True, "contexts": ["native"]},
    "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False}}


class API:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def request(self, path, method="GET", payload=None, missing=False):
        self.calls.append((method, path, payload))
        key = (method, path)
        if key not in self.routes:
            if missing:
                return None
            raise AssertionError("unexpected API call " + repr(key))
        value = self.routes[key]
        if isinstance(value, Exception):
            raise value
        if callable(value):
            return value(payload)
        return copy.deepcopy(value)


def tree(path="README.md", sha=OLD_BLOB, mode="100644"):
    return [{"path": path, "type": "blob", "mode": mode, "sha": sha}]


class FleetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "catalog").mkdir()
        (self.root / "fleet-assets/change").mkdir(parents=True)
        self.catalog = {"schema": 1, "images": [{"slug": "upstream", "distribution_name": "neutral", "source": SOURCE,
            "state": "pending", "targets": [{"variant": "default", "state": "pending", "recipe_repository": REPO,
            "recipe_commit": BASE, **OLD}]}]}
        self.policy = {"schema": 1, "entries": [{"target": TARGET, "repository": SOURCE,
                  "adapter": "github-release-semver", "tag_prefix": "v"}]}
        self.row = {"target": TARGET, "upstream": None, "files": [{"path": "README.md",
            "before": fleet.digest(OLD_DATA), "after": fleet.digest(NEW_DATA), "asset": "change/readme.txt"}]}
        self.change = {"id": "change", "kind": "docs", "scope": "single", "workflow_review": False,
                       "targets": [self.row]}
        self.managed = {"target": TARGET, "repository": REPO, "repository_id": 123, "base_sha": BASE, "render": []}
        self.manifest = {"schema": 1, "apply_enabled": False, "auto_on_merge": False, "active_change": None,
                         "bot_login": "factory[bot]", "bot_id": 42, "central_proposals_enabled": False, "central_repository_id": 0, "central_required_checks": [{"context": "Validate factory gate", "app_id": 15368, "workflow_id": 111, "workflow_path": ".github/workflows/validate-workflows.yml"}, {"context": "Validate fleet rollout", "app_id": 15368, "workflow_id": 222, "workflow_path": ".github/workflows/fleet-rollout.yml"}], "managed": [self.managed], "changes": [self.change]}
        (self.root / "fleet-assets/change/readme.txt").write_bytes(NEW_DATA)
        self.write()

    def write(self):
        for name, data in (("catalog.json", self.catalog), ("poll-policy.json", self.policy),
                           ("fleet-rollout.json", self.manifest)):
            (self.root / "catalog" / name).write_text(json.dumps(data))

    def validated(self):
        self.write()
        return fleet.validate(self.root)

    def api(self, current=OLD_DATA, extra=None):
        blob = fleet.blob_sha(current)
        prefix = "/repos/" + REPO
        routes = {
            ("GET", prefix): {"id": 123, "full_name": REPO, "owner": {"login": "hhftechnology"},
                             "default_branch": "main", "private": False, "fork": False, "archived": False, "disabled": False},
            ("GET", prefix + "/branches/main"): {"name": "main", "protected": True, "commit": {"sha": BASE}},
            ("GET", prefix + "/branches/main/protection"): BRANCH_PROTECTION,
            ("GET", prefix + "/git/commits/" + BASE): {"sha": BASE, "tree": {"sha": TREE}},
            ("GET", prefix + "/git/trees/" + TREE + "?recursive=1"): {"sha": TREE, "truncated": False,
                                                                   "tree": tree(sha=blob)},
            ("GET", prefix + "/git/blobs/" + blob): {"sha": blob, "size": len(current), "encoding": "base64",
                                                    "content": fleet.base64.b64encode(current).decode()},
        }
        routes.update(extra or {})
        return API(routes)

    def preflight(self, api, apply=False):
        _, managed, changes, _, _ = self.validated()
        return fleet.preflight(self.root, api, changes["change"], managed, [], apply=apply)

    def test_valid_alias_and_unchanged_source_catalog(self):
        _, managed, _, _, _ = self.validated()
        self.assertEqual(managed[TARGET]["repository"], REPO)
        self.catalog["images"][0]["distribution_name"] = ""
        with self.assertRaises(ValueError):
            self.validated()

    def blocked_ash(self):
        # Use the real checked-in blocked Ash metadata and exact deterministic renderer.
        self.catalog = json.loads((ROOT / "catalog/catalog.json").read_text())
        meta = json.loads((ROOT / "catalog/repository-docs/ash.json").read_text())
        target = next(i for i in self.catalog["images"] if i["slug"] == "ash")
        self.assertEqual(target["state"], "blocked")
        self.assertEqual(target["targets"][0]["state"], "blocked")
        spec = importlib.util.spec_from_file_location("scaffold", ROOT / "scripts/recipe-scaffold.py")
        scaffold = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(scaffold)
        readme = scaffold.generate(meta, self.catalog)["README.md"].encode()
        (self.root / "catalog/repository-docs").mkdir()
        (self.root / "catalog/repository-docs/ash.json").write_text(json.dumps(meta))
        (self.root / "catalog/publication-policy.json").write_text(json.dumps({"schema":1,"enabled":False,"releases":[]}))
        (self.root / "fleet-assets/change/readme.txt").write_bytes(readme)
        self.managed.update(target="ash/default", repository="hhftechnology/hhf-image-ash",
                            repository_id=1519239698, base_sha=meta["recipe_commit"], docs_only=True)
        self.row.update(target="ash/default")
        self.row["files"][0]["after"] = fleet.digest(readme)
        return readme

    def test_blocked_ash_explicit_docs_only_and_no_readiness_change(self):
        self.blocked_ash()
        old = copy.deepcopy(self.catalog)
        manifest, managed, changes, _, _ = self.validated()
        self.assertTrue(managed["ash/default"]["docs_only"])
        self.assertEqual(changes["change"]["kind"], "docs")
        self.assertFalse(manifest["apply_enabled"])
        self.assertEqual(self.catalog, old)
        self.managed.pop("docs_only")
        with self.assertRaisesRegex(ValueError, "blocked managed target"):
            self.validated()

    def test_blocked_ash_source_workflow_fleet_wrong_path_and_identity_denied(self):
        self.blocked_ash()
        for kind, scope, workflow in (("source","single",False), ("workflow","single",True), ("docs","fleet",False)):
            self.change.update(kind=kind, scope=scope, workflow_review=workflow)
            with self.assertRaisesRegex(ValueError, "docs-only target"):
                self.validated()
        self.change.update(kind="docs", scope="single", workflow_review=False)
        file = self.row["files"][0]
        for path in ("compose.yml", "Dockerfile", ".github/workflows/native.yml"):
            file["path"] = path
            with self.assertRaisesRegex(ValueError, "exact README"):
                self.validated()
        file["path"] = "README.md"
        for key, value in (("repository_id", 123), ("render", [{"path":"Dockerfile"}])):
            old = self.managed[key]
            self.managed[key] = value
            with self.assertRaisesRegex(ValueError, "restricted to exact Ash"):
                self.validated()
            self.managed[key] = old

    def test_blocked_ash_no_publication_and_exact_renderer_bytes(self):
        readme = self.blocked_ash()
        publication = self.root / "catalog/publication-policy.json"
        for policy in ({"enabled":True,"releases":[]}, {"enabled":False,"releases":[{}]}):
            publication.write_text(json.dumps(policy))
            with self.assertRaisesRegex(ValueError, "disabled publication"):
                self.validated()
        publication.write_text(json.dumps({"enabled":False,"releases":[]}))
        file = self.row["files"][0]
        for invalid in (None, file["after"]):
            old = file["before"]
            file["before"] = invalid
            with self.assertRaisesRegex(ValueError, "changed preimage"):
                self.validated()
            file["before"] = old
        bad = readme + b"unreviewed text"
        (self.root / "fleet-assets/change/readme.txt").write_bytes(bad)
        file["after"] = fleet.digest(bad)
        with self.assertRaisesRegex(ValueError, "reviewed renderer"):
            self.validated()

    def test_blocked_ash_tracked_metadata_and_publication_policy(self):
        self.blocked_ash()
        self.write()
        subprocess.run(["git","init","-q",str(self.root)],check=True,env=fleet.child_env())
        subprocess.run(["git","-C",str(self.root),"add","catalog","fleet-assets"],check=True,env=fleet.child_env())
        subprocess.run(["git","-C",str(self.root),"-c","user.name=test","-c","user.email=test@example.invalid",
                        "commit","-qm","fixture"],check=True,env=fleet.child_env())
        fleet.validate(self.root, require_tracked=True)
        for path in ("catalog/repository-docs/ash.json", "catalog/publication-policy.json"):
            f = self.root / path
            old = f.read_bytes()
            f.write_bytes(old+b" ")
            with self.assertRaisesRegex(ValueError, "tracked"):
                fleet.validate(self.root, require_tracked=True)
            f.write_bytes(old)

    def test_wrong_repository_and_id_and_stale_pin(self):
        for k, v in (("repository", "other/hhf-image-neutral"), ("base_sha", COMMIT), ("repository_id", 0)):
            with self.subTest(k=k), self.assertRaises(ValueError):
                old = self.managed[k]
                try:
                    self.managed[k] = v
                    self.validated()
                finally:
                    self.managed[k] = old

    def test_unapproved_paths_asset_hash_and_traversal(self):
        f = self.row["files"][0]
        for k, v in (("path", ".github/workflows/promote.yml"), ("path", "../README.md"),
                     ("asset", "../escape"), ("after", fleet.digest(b"bad"))):
            with self.subTest(k=k), self.assertRaises(ValueError):
                old = f[k]
                try:
                    f[k] = v
                    self.validated()
                finally:
                    f[k] = old

    def test_single_and_fleet_scope_not_implicit(self):
        self.change["scope"] = "fleet"
        self.validated()
        second = copy.deepcopy(self.catalog["images"][0])
        second["slug"] = second["distribution_name"] = "second"
        second["targets"][0]["recipe_repository"] = "hhftechnology/hhf-image-second"
        self.catalog["images"].append(second)
        self.manifest["managed"].append({"target": "second/default", "repository": "hhftechnology/hhf-image-second",
                                        "repository_id": 124, "base_sha": BASE, "render": []})
        with self.assertRaisesRegex(ValueError, "enumerate"):
            self.validated()
        self.change["targets"].append({**copy.deepcopy(self.row), "target": "second/default"})
        self.validated()
        self.change["scope"] = "single"
        with self.assertRaises(ValueError):
            self.validated()

    def test_workflow_separate_scope_and_push_not_allowed(self):
        self.change["kind"] = "workflow"
        self.row["files"][0]["path"] = ".github/workflows/native.yml"
        with self.assertRaises(ValueError):
            self.validated()
        self.change["workflow_review"] = True
        self.validated()
        self.manifest.update({"apply_enabled": True, "auto_on_merge": True, "active_change": "change", "central_repository_id": 999})
        with self.assertRaises(ValueError):
            self.validated()

    def test_plan_is_read_only_and_noop(self):
        api = self.api()
        result = self.preflight(api)
        self.assertEqual(result[0]["replacements"][0]["blob"], NEW_BLOB)
        self.assertTrue(all(method == "GET" for method, _, _ in api.calls))
        self.assertEqual(self.preflight(self.api(NEW_DATA))[0]["replacements"], [])

    def test_current_head_protection_and_blob_drift(self):
        for api in (self.api(b"unreviewed edit"),
                    self.api(extra={("GET", "/repos/" + REPO + "/branches/main"):
                        {"name": "main", "protected": False, "commit": {"sha": BASE}}}),
                    self.api(extra={("GET", "/repos/" + REPO + "/branches/main"):
                        {"name": "main", "protected": True, "commit": {"sha": COMMIT}}})):
            self.assertTrue(self.preflight(api)[0]["hold"])

    def test_symlink_and_truncated_tree_are_rejected(self):
        for rows, truncated in ((tree(mode="120000"), False), (tree(), True)):
            api = self.api(extra={("GET", "/repos/" + REPO + "/git/trees/" + TREE + "?recursive=1"):
                                   {"sha": TREE, "truncated": truncated, "tree": rows}})
            self.assertTrue(self.preflight(api)[0]["hold"])

    def test_strict_protection_required_for_apply(self):
        bad = copy.deepcopy(BRANCH_PROTECTION)
        bad["required_pull_request_reviews"]["bypass_pull_request_allowances"]["apps"] = [{"slug": "factory"}]
        self.assertTrue(self.preflight(self.api(extra={("GET", "/repos/" + REPO + "/branches/main/protection"): bad}), True)[0]["hold"])
        with self.assertRaisesRegex(ValueError, "disabled"):
            fleet.trusted_env(self.manifest, self.change)

    def test_one_target_hold_does_not_block_independent_ready_target(self):
        managed = {TARGET: self.managed, "second/default": {**self.managed, "target": "second/default",
                                                            "repository": "hhftechnology/hhf-image-second"}}
        change = {**self.change, "scope": "selected", "targets": [self.row, {**self.row, "target": "second/default"}]}
        with patch.object(fleet, "preflight_target", side_effect=[ValueError("stale"), {"repository": "hhftechnology/hhf-image-second", "replacements": []}]):
            results = fleet.preflight(self.root, API({}), change, managed, [])
        self.assertTrue(results[0]["hold"])
        self.assertEqual(results[1]["repository"], "hhftechnology/hhf-image-second")

    def test_app_scope_only_ready_subset_from_manifest(self):
        second = {**self.managed, "target": "second/default", "repository": "hhftechnology/hhf-image-second",
                  "repository_id": 456}
        managed = {TARGET: self.managed, "second/default": second}
        change = {**self.change, "scope": "selected", "targets": [self.row, {**self.row, "target": "second/default"}]}
        narrowed, repositories = fleet.approved_subset(change, managed, second["repository"])
        self.assertEqual([r["target"] for r in narrowed["targets"]], ["second/default"])
        self.assertEqual(repositories, {second["repository"]: 456})
        for names in ("", REPO + "," + REPO, "attacker/target", REPO + ",attacker/target"):
            with self.assertRaises(ValueError):
                fleet.approved_subset(change, managed, names)

    def test_source_update_requires_monotonic_locks_and_exact_dockerfile(self):
        self.change["kind"] = "source"
        self.row["upstream"] = {"from": OLD.copy(), "to": NEW.copy()}
        self.row["files"][0]["path"] = "arch.dockerfile"
        with self.assertRaisesRegex(ValueError, "bind exact"):
            self.validated()
        data = ("ADD --checksum=" + NEW["source_sha256"] + " https://codeload.github.com/example/upstream/tar.gz/" + NEW["source_commit"] + " /tmp/src.tar.gz").encode()
        (self.root / "fleet-assets/change/readme.txt").write_bytes(data)
        self.row["files"][0]["after"] = fleet.digest(data)
        self.validated()
        for version in ("1.2.3", "1.2.2", "1.2.5-rc1", "01.2.5"):
            with self.assertRaises(ValueError):
                self.row["upstream"]["to"]["version"] = version
                self.validated()

    def test_signature_and_proposal_verified_or_hold(self):
        m, _, _, catalog, approved = self.validated()
        report = {"schema": 1, "dry_run": True, "publishable": False, "results": [
            {"target": TARGET, "repository": SOURCE, "status": "proposal", "current": OLD, "observed": NEW}]}
        path = "/repos/example/upstream/commits/" + NEW["source_commit"]
        for verified, reason, allowed in ((True, "valid", True), (True, "unknown_key", False), (False, "unsigned", False)):
            api = API({("GET", path): {"sha": NEW["source_commit"],
                       "commit": {"verification": {"verified": verified, "reason": reason}}}})
            result = fleet.observed(self.root, catalog, approved, api, report)
            self.assertEqual(result[0]["eligible_for_review"], allowed)
        # A mutated same-version lock, false proposal, or failed GitHub request cannot be upgraded.
        bad = copy.deepcopy(report)
        bad["results"][0]["observed"]["version"] = OLD["version"]
        self.assertEqual(fleet.observed(self.root, catalog, approved, API({}), bad)[0]["status"], "hold")
        self.assertEqual(fleet.observed(self.root, catalog, approved,
                                       API({("GET", path): ValueError("rate limit")}), report)[0]["status"], "hold")

    def test_locked_source_renderer_exact_and_deterministic(self):
        data = (OLD["version"] + "\\n" + OLD["source_commit"] + "\\n" + OLD["source_sha256"]).encode()
        rule = {"before": fleet.digest(data), "path": "arch.dockerfile", "version_count": 1,
                "commit_count": 1, "digest_count": 1}
        self.assertEqual(fleet.render_lock(data, OLD, NEW, rule),
                         (NEW["version"] + "\\n" + NEW["source_commit"] + "\\n" + NEW["source_sha256"]).encode())
        with self.assertRaises(ValueError):
            fleet.render_lock(data, OLD, NEW, {**rule, "version_count": 2})
        with self.assertRaises(ValueError):
            fleet.render_lock(data + b"changed", OLD, NEW, rule)

    def test_discovery_templates_require_enrolled_renderer(self):
        observation = {"target": TARGET, "status": "proposal", "eligible_for_review": True,
                       "current": OLD, "proposed": NEW}
        self.assertEqual(fleet.generate_updates(API({}), {TARGET: self.managed}, [observation])[0]["status"], "hold")

    def test_client_rate_limit_stops_following_network_calls(self):
        api = fleet.GitHub()
        with patch.object(api.opener, "open", side_effect=fleet.urllib.error.HTTPError(
                "https://api.github.com/repos/example/upstream", 429, "rate limited", {}, None)) as attempt:
            with self.assertRaisesRegex(ValueError, "rate-limit"):
                api.request("/repos/example/upstream")
            with self.assertRaisesRegex(ValueError, "access refused"):
                api.request("/repos/example/other")
            self.assertEqual(attempt.call_count, 1)

    def test_installation_inventory_pagination_and_mismatch(self):
        rows = [{"full_name": "hhftechnology/hhf-image-" + str(i), "id": i + 1} for i in range(101)]
        api = API({("GET", "/installation/repositories?per_page=100&page=1"): {"total_count": 101, "repositories": rows[:100]},
                   ("GET", "/installation/repositories?per_page=100&page=2"): {"total_count": 101, "repositories": rows[100:]}})
        self.assertEqual(len(fleet.installation_repos(api)), 101)
        api.routes[("GET", "/installation/repositories?per_page=100&page=2")]["total_count"] = 102
        with self.assertRaises(ValueError):
            fleet.installation_repos(api)

    def test_apply_exact_branch_pr_and_replay_owner_refused(self):
        api = self.api()
        row = self.preflight(api, True)[0]
        prefix = "/repos/" + REPO
        branch = "factory/rollout-" + fleet.semantic_id(self.change, row)
        pr = {"number": 7, "state": "open", "draft": False, "user": {"login": "factory[bot]", "id": 42},
              "head": {"repo": {"full_name": REPO}, "ref": branch, "sha": COMMIT},
              "base": {"repo": {"full_name": REPO}, "ref": "main", "sha": BASE}}
        api.routes.update({
            ("POST", prefix + "/git/blobs"): {"sha": NEW_BLOB},
            ("POST", prefix + "/git/trees"): {"sha": NEW_TREE},
            ("GET", prefix + "/git/trees/" + NEW_TREE + "?recursive=1"): {
                "sha": NEW_TREE, "truncated": False, "tree": tree(sha=NEW_BLOB)},
            ("POST", prefix + "/git/commits"): {"sha": COMMIT},
            ("GET", prefix + "/git/commits/" + COMMIT): {"sha": COMMIT, "tree": {"sha": NEW_TREE}, "parents": [{"sha": BASE}]},
            ("POST", prefix + "/git/refs"): {"ref": "refs/heads/" + branch, "object": {"sha": COMMIT}},
            ("POST", prefix + "/pulls"): pr})
        receipt = fleet.create_pr(api, self.manifest, self.change, row, lambda: None)
        self.assertEqual(receipt["head_sha"], COMMIT)
        self.assertFalse(receipt["publishable"])
        posts = [(p, d) for m, p, d in api.calls if m == "POST"]
        self.assertEqual(len(posts), 5)
        self.assertEqual(posts[3][1]["ref"], "refs/heads/" + branch)
        self.assertEqual(posts[4][1]["base"], "main")
        self.assertFalse(posts[4][1]["draft"])
        api.routes.update({
            ("GET", prefix + "/git/ref/heads/" + branch): {"ref": "refs/heads/" + branch, "object": {"type": "commit", "sha": COMMIT}},
            ("GET", prefix + "/git/commits/" + COMMIT): {"sha": COMMIT, "tree": {"sha": NEW_TREE}, "parents": [{"sha": BASE}]},
            ("GET", prefix + "/pulls?state=open&base=main&head=hhftechnology:" + branch + "&per_page=100"): [pr]})
        api.calls.clear()
        self.assertEqual(fleet.create_pr(api, self.manifest, self.change, row, lambda: None), receipt)
        self.assertTrue(all(m == "GET" for m, _, _ in api.calls))
        pr["user"] = {"login": "hhftechnology", "id": 42}
        with self.assertRaises(ValueError):
            fleet.create_pr(api, self.manifest, self.change, row, lambda: None)

    def test_tree_unexpected_side_effects_rejected_before_commit(self):
        api = self.api()
        row = self.preflight(api)[0]
        api.routes[("GET", "/repos/" + REPO + "/git/trees/" + NEW_TREE + "?recursive=1")] = {
            "sha": NEW_TREE, "truncated": False, "tree": tree(sha=NEW_BLOB)+tree("secret.yml")}
        with self.assertRaises(ValueError):
            fleet.verify_delta(api, row, NEW_TREE)

    def source_update(self, target=TARGET, asset="source-test/file-0.txt"):
        data = ("FROM scratch\\n# " + NEW["version"] + " " + NEW["source_commit"] + " " + NEW["source_sha256"]).encode()
        row = {"target": target, "upstream": {"from": OLD.copy(), "to": NEW.copy()},
               "files": [{"path": "arch.dockerfile", "before": fleet.digest(b"old"), "after": fleet.digest(data), "asset": asset}]}
        return {"target": target, "status": "review", "change": {"id": "generated", "kind": "source", "scope": "single",
                 "workflow_review": False, "targets": [row]}, "assets": [{"path": "fleet-assets/" + asset,
                 "sha256": fleet.digest(data), "base64": fleet.base64.b64encode(data).decode()}]}

    def test_central_proposal_generation_deterministic_and_keeps_policy(self):
        update = self.source_update()
        candidate = fleet.proposal_manifest(self.root, self.manifest, [copy.deepcopy(update)])
        change, data, assets = candidate
        self.assertEqual(candidate, fleet.proposal_manifest(self.root, self.manifest, [copy.deepcopy(update)]))
        new_manifest = fleet.decode(data)
        self.assertEqual(new_manifest["active_change"], change["id"])
        self.assertEqual(new_manifest["changes"][-1], change)
        self.assertFalse(new_manifest["central_proposals_enabled"])
        self.assertFalse(new_manifest["apply_enabled"])
        self.assertEqual(new_manifest["managed"], self.manifest["managed"])
        self.assertEqual(len(assets), 1)
        self.assertEqual(self.manifest["active_change"], None)
        self.assertIsNone(fleet.proposal_manifest(self.root, new_manifest, [copy.deepcopy(update)]))

    def test_central_occupied_asset_holds_one_update_not_independent(self):
        second = copy.deepcopy(self.catalog["images"][0])
        second["slug"] = second["distribution_name"] = "second"
        second["targets"][0]["recipe_repository"] = "hhftechnology/hhf-image-second"
        self.catalog["images"].append(second)
        self.manifest["managed"].append({"target": "second/default", "repository": "hhftechnology/hhf-image-second",
                                        "repository_id": 124, "base_sha": BASE, "render": []})
        self.policy["entries"].append({**self.policy["entries"][0], "target": "second/default"})
        self.validated()
        first, other = self.source_update(), self.source_update("second/default", "source-other/file-0.txt")
        occupied = self.root / first["assets"][0]["path"]
        occupied.parent.mkdir(parents=True)
        occupied.write_bytes(b"already-exists")
        candidate = fleet.proposal_manifest(self.root, self.manifest, [first, other])
        self.assertEqual(first["status"], "hold")
        self.assertEqual([r["target"] for r in candidate[0]["targets"]], ["second/default"])

    def central_api(self):
        prefix = "/repos/" + fleet.FACTORY
        local = (self.root / "catalog/fleet-rollout.json").read_bytes()
        sha = fleet.blob_sha(local)
        api = API({("GET", prefix + "/branches/main"): {"name": "main", "protected": True, "commit": {"sha": BASE}},
                   ("GET", prefix + "/branches/main/protection"): BRANCH_PROTECTION,
                   ("GET", prefix + "/git/commits/" + BASE): {"sha": BASE, "tree": {"sha": TREE}},
                   ("GET", prefix + "/git/trees/" + TREE + "?recursive=1"): {"sha": TREE, "truncated": False,
                                  "tree": tree("catalog/fleet-rollout.json", sha)},
                   ("GET", prefix + "/git/blobs/" + sha): {"sha": sha, "size": len(local), "encoding": "base64",
                                                        "content": fleet.base64.b64encode(local).decode()}})
        return api

    def test_central_only_pr_creation_exact_tree_and_stale_base(self):
        candidate = fleet.proposal_manifest(self.root, self.manifest, [self.source_update()])
        api = self.central_api()
        change, row = fleet.central_row(self.root, api, BASE, candidate)
        self.assertEqual(row["repository"], fleet.FACTORY)
        branch = "factory/upstream-" + fleet.semantic_id(change, row)
        prefix = "/repos/" + fleet.FACTORY
        new_entries = [{"path": f["path"], "sha": f["blob"], "mode": "100644", "type": "blob"} for f in row["replacements"]]
        pr = {"number": 20, "state": "open", "draft": False, "user": {"login": "factory[bot]", "id": 42},
              "head": {"repo": {"full_name": fleet.FACTORY}, "ref": branch, "sha": COMMIT},
              "base": {"repo": {"full_name": fleet.FACTORY}, "ref": "main", "sha": BASE}}
        api.routes.update({
            ("POST", prefix + "/git/blobs"): lambda body: {"sha": fleet.blob_sha(fleet.base64.b64decode(body["content"]))},
            ("POST", prefix + "/git/trees"): {"sha": NEW_TREE},
            ("GET", prefix + "/git/trees/" + NEW_TREE + "?recursive=1"): {"sha": NEW_TREE, "truncated": False, "tree": new_entries},
            ("POST", prefix + "/git/commits"): {"sha": COMMIT},
            ("GET", prefix + "/git/commits/" + COMMIT): {"sha": COMMIT, "tree": {"sha": NEW_TREE}, "parents": [{"sha": BASE}]},
            ("POST", prefix + "/git/refs"): {"ref": "refs/heads/" + branch, "object": {"sha": COMMIT}},
            ("POST", prefix + "/pulls"): pr})
        receipt = fleet.create_pr(api, self.manifest, change, row, lambda: None, central=True)
        self.assertEqual(receipt["number"], 20)
        self.assertTrue(all(path.startswith(prefix) for method, path, _ in api.calls if method == "POST"))
        self.assertFalse(receipt["publishable"])
        api.routes[("GET", prefix + "/branches/main")]["commit"]["sha"] = COMMIT
        api.calls.clear()
        with self.assertRaisesRegex(ValueError, "stale"):
            fleet.central_row(self.root, api, BASE, candidate)
        self.assertFalse(any(method == "POST" for method, _, _ in api.calls))
        with self.assertRaises(ValueError):
            fleet.create_pr(api, self.manifest, change, row, lambda: None, central=False)

    def test_central_pending_inventory_duplicate_and_mutation_hold(self):
        update = self.source_update()
        candidate = fleet.proposal_manifest(self.root, self.manifest, [copy.deepcopy(update)])
        api = self.central_api()
        change, row = fleet.central_row(self.root, api, BASE, candidate)
        prefix = "/repos/" + fleet.FACTORY
        branch = "factory/upstream-" + fleet.semantic_id(change, row)
        pr = {"state": "open", "draft": False, "user": {"login": "factory[bot]", "id": 42},
              "head": {"repo": {"full_name": fleet.FACTORY}, "ref": branch, "sha": COMMIT},
              "base": {"repo": {"full_name": fleet.FACTORY}, "ref": "main"}}
        new_entries = [{"path": f["path"], "sha": f["blob"], "mode": "100644", "type": "blob"} for f in row["replacements"]]
        api.routes.update({("GET", prefix + "/pulls?state=open&base=main&per_page=100&page=1"): [pr],
                   ("GET", prefix + "/git/commits/" + COMMIT): {"sha": COMMIT, "tree": {"sha": NEW_TREE}, "parents": [{"sha": BASE}]},
                   ("GET", prefix + "/git/trees/" + NEW_TREE + "?recursive=1"): {"sha": NEW_TREE, "truncated": False, "tree": new_entries}})
        for file in row["replacements"]:
            api.routes[("GET", prefix + "/git/blobs/" + file["blob"])] = {"sha": file["blob"], "size": len(file["data"]),
                  "encoding": "base64", "content": fleet.base64.b64encode(file["data"]).decode()}
        exact = copy.deepcopy(update)
        fleet.quarantine_pending_central(api, self.manifest, [exact], BASE)
        self.assertEqual(exact["status"], "no-op")
        mutated = copy.deepcopy(update)
        mutated["change"]["targets"][0]["upstream"]["to"]["source_commit"] = "9"*40
        fleet.quarantine_pending_central(api, self.manifest, [mutated], BASE)
        self.assertEqual(mutated["status"], "hold")
        stale = copy.deepcopy(update)
        fleet.quarantine_pending_central(api, self.manifest, [stale], COMMIT)
        self.assertEqual(stale["status"], "hold")
        api.routes[("GET", prefix + "/git/trees/" + NEW_TREE + "?recursive=1")]["tree"].append(
            {"path": "unexpected", "sha": OLD_BLOB, "mode": "100644", "type": "blob"})
        with self.assertRaisesRegex(ValueError, "unexpected changes"):
            fleet.quarantine_pending_central(api, self.manifest, [copy.deepcopy(update)], BASE)
        api.routes[("GET", prefix + "/git/trees/" + NEW_TREE + "?recursive=1")]["tree"].pop()
        pr["head"]["ref"] = "factory/upstream-" + "a"*32
        with self.assertRaisesRegex(ValueError, "not deterministic"):
            fleet.quarantine_pending_central(api, self.manifest, [copy.deepcopy(update)], BASE)
        pr["head"]["ref"] = branch
        pr["user"]["login"] = "hhftechnology"
        with self.assertRaisesRegex(ValueError, "unverified author"):
            fleet.quarantine_pending_central(api, self.manifest, [copy.deepcopy(update)], BASE)

    def test_scheduled_writer_disabled_and_untrusted_context(self):
        with self.assertRaisesRegex(ValueError, "disabled"):
            fleet.trusted_proposal_env(self.manifest)
        self.manifest["central_proposals_enabled"] = True
        self.manifest["central_repository_id"] = 999
        with patch.dict(fleet.os.environ, {"GITHUB_EVENT_NAME": "workflow_dispatch"}, clear=True):
            with self.assertRaisesRegex(ValueError, "not trusted"):
                fleet.trusted_proposal_env(self.manifest)

    def test_asset_symlink_root_parent_final_and_tracked_drift(self):
        asset = self.root / "fleet-assets/change/readme.txt"
        self.assertEqual(fleet.read_asset(self.root, "change/readme.txt"), NEW_DATA)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, env=fleet.child_env())
        subprocess.run(["git", "-C", str(self.root), "add", "fleet-assets/change/readme.txt"], check=True, env=fleet.child_env())
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "fixture"], check=True, env=fleet.child_env())
        self.assertEqual(fleet.read_asset(self.root, "change/readme.txt", True), NEW_DATA)
        asset.write_bytes(b"edited")
        with self.assertRaisesRegex(ValueError, "tracked"):
            fleet.read_asset(self.root, "change/readme.txt", True)
        asset.write_bytes(NEW_DATA)
        untracked = asset.parent / "untracked.txt"
        untracked.write_bytes(NEW_DATA)
        with self.assertRaisesRegex(ValueError, "tracked"):
            fleet.read_asset(self.root, "change/untracked.txt", True)
        asset.unlink()
        asset.symlink_to(untracked)
        with self.assertRaisesRegex(ValueError, "nonsymlink"):
            fleet.read_asset(self.root, "change/readme.txt")
        asset.unlink()
        asset.write_bytes(NEW_DATA)
        parent = asset.parent
        temp_parent = parent.parent / "actual"
        parent.rename(temp_parent)
        parent.symlink_to(temp_parent, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "nonsymlink"):
            fleet.read_asset(self.root, "change/readme.txt")
        parent.unlink()
        temp_parent.rename(parent)
        assets = parent.parent
        real = self.root / "actual-assets"
        assets.rename(real)
        assets.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "nonsymlink"):
            fleet.read_asset(self.root, "change/readme.txt")

    def test_shared_controls_require_tracked_regular_exact_head_bytes(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, env=fleet.child_env())
        subprocess.run(["git", "-C", str(self.root), "add", "catalog", "fleet-assets"], check=True, env=fleet.child_env())
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "fixture"], check=True, env=fleet.child_env())
        fleet.validate(self.root, require_tracked=True)
        for path in fleet.CONTROL_PATHS[:3]:
            file = self.root / path
            original = file.read_bytes()
            file.write_bytes(original + b" ")
            with self.assertRaisesRegex(ValueError, "tracked"):
                fleet.validate(self.root, require_tracked=True)
            file.write_bytes(original)
        file = self.root / "catalog/catalog.json"
        original = file.read_bytes()
        substitute = self.root / "substitute.json"
        substitute.write_bytes(original)
        file.unlink()
        file.symlink_to(substitute)
        with self.assertRaisesRegex(ValueError, "nonsymlink"):
            fleet.validate(self.root, require_tracked=True)

    def test_generated_plan_exactly_rerenders_pinned_executable_dockerfile(self):
        def docker(lock):
            return ("FROM scratch\nADD --checksum=" + lock["source_sha256"] +
                    " https://codeload.github.com/example/upstream/tar.gz/" + lock["source_commit"] +
                    " /tmp/source.tgz\nENV APP_VERSION=" + lock["version"] + "\n").encode()
        previous, replacement = docker(OLD), docker(NEW)
        with self.assertRaisesRegex(ValueError, "executable"):
            fleet.exact_codeload_pin(b"# " + previous.splitlines()[1], SOURCE, OLD)
        fleet.exact_codeload_pin(previous, SOURCE, OLD)
        fleet.exact_codeload_pin(replacement, SOURCE, NEW)
        f = self.row["files"][0]
        f.update({"path": "arch.dockerfile", "before": fleet.digest(previous), "after": fleet.digest(replacement)})
        self.row["upstream"] = {"from": OLD.copy(), "to": NEW.copy()}
        self.change["kind"] = "source"
        self.change["id"] = fleet.version_change_id(self.change["targets"])
        self.managed["render"] = [{"path": "arch.dockerfile", "before": fleet.digest(previous), "version_count": 1,
                                    "commit_count": 1, "digest_count": 1}]
        (self.root / "fleet-assets/change/readme.txt").write_bytes(replacement)
        self.validated()
        blob = fleet.blob_sha(previous)
        prefix = "/repos/" + REPO
        api = self.api(previous, extra={("GET", prefix + "/git/trees/" + TREE + "?recursive=1"):
                                   {"sha": TREE, "truncated": False, "tree": tree("arch.dockerfile", blob)}})
        observed = [{"target": TARGET, "source": SOURCE, "status": "proposal", "eligible_for_review": True,
                     "current": OLD, "proposed": NEW}]
        rows = fleet.preflight(self.root, api, self.change, {TARGET: self.managed}, observed)
        self.assertFalse(rows[0].get("hold", False))
        edited = replacement + b"RUN echo manual\n"
        (self.root / "fleet-assets/change/readme.txt").write_bytes(edited)
        f["after"] = fleet.digest(edited)
        self.change["id"] = fleet.version_change_id(self.change["targets"])
        self.validated()
        self.assertTrue(fleet.preflight(self.root, api, self.change, {TARGET: self.managed}, observed)[0]["hold"])

    def test_prior_unretired_source_plan_blocks_next_version(self):
        old = self.source_update()
        _, data, _ = fleet.proposal_manifest(self.root, self.manifest, [copy.deepcopy(old)])
        manifest = fleet.decode(data)
        changed = self.source_update()
        changed["change"]["targets"][0]["upstream"]["to"]["version"] = "1.2.5"
        self.assertIsNone(fleet.proposal_manifest(self.root, manifest, [changed]))
        self.assertEqual(changed["status"], "hold")

    def test_manual_source_adaptation_cannot_run_on_push(self):
        self.manifest.update({"apply_enabled": True, "auto_on_merge": True, "active_change": "source-manual",
                              "central_repository_id": 999})
        change = {**self.change, "id": "source-manual", "kind": "source"}
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": fleet.FACTORY, "GITHUB_REF": "refs/heads/main",
               "GITHUB_ACTOR": "hhftechnology", "GITHUB_TRIGGERING_ACTOR": "hhftechnology",
               "GITHUB_REF_PROTECTED": "true", "GITHUB_EVENT_NAME": "push"}
        with patch.dict(fleet.os.environ, env, clear=True):
            with self.assertRaisesRegex(ValueError, "not authorized"):
                fleet.trusted_env(self.manifest, change)

    def test_go_child_process_does_not_inherit_any_tokens(self):
        m, _, _, catalog, approved = self.validated()
        report = {"schema": 1, "dry_run": True, "publishable": False, "results": [
                  {"target": TARGET, "repository": SOURCE, "status": "no-op", "current": OLD}]}
        with patch.dict(fleet.os.environ, {"GITHUB_TOKEN": "synthetic", "FLEET_APP_TOKEN": "synthetic",
                         "FLEET_CENTRAL_APP_TOKEN": "synthetic", "FLEET_CENTRAL_PROOF_TOKEN": "synthetic",
                         "DOCKERHUB_TOKEN": "synthetic", "PATH": "/bin"}, clear=True), patch.object(
                         fleet.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=json.dumps(report).encode())) as run:
            fleet.observed(self.root, catalog, approved, API({}))
            env = run.call_args.kwargs["env"]
        self.assertEqual(env, {"PATH": "/bin", "GOTOOLCHAIN": "local"})

    def test_conflicting_reserved_recipe_source_pr_holds_without_posts(self):
        api = self.api()
        row = self.preflight(api)[0]
        prefix = "/repos/" + REPO
        api.routes[("GET", prefix + "/pulls?state=open&base=main&per_page=100&page=1")] = [{
            "state": "open", "head": {"ref": "factory/rollout-" + "9"*32, "repo": {"full_name": REPO}},
            "base": {"ref": "main", "repo": {"full_name": REPO}}}]
        with self.assertRaisesRegex(ValueError, "conflicting"):
            fleet.create_pr(api, self.manifest, {**self.change, "kind": "source"}, row, lambda: None)
        self.assertTrue(all(m == "GET" for m, _, _ in api.calls))

    def test_central_authority_rechecked_before_every_git_mutation(self):
        api = self.api()
        row = self.preflight(api)[0]
        prefix = "/repos/" + REPO
        api.routes[("POST", prefix + "/git/blobs")] = {"sha": NEW_BLOB}
        calls = []
        def guard():
            calls.append(True)
            if len(calls) == 3:
                raise fleet.CentralAuthorityHold("central drift")
        with self.assertRaises(fleet.CentralAuthorityHold):
            fleet.create_pr(api, self.manifest, self.change, row, guard)
        self.assertEqual([path for method, path, _ in api.calls if method == "POST"], [prefix + "/git/blobs"])

    def test_central_global_drift_stops_remaining_targets(self):
        second = {**self.managed, "target": "second/default", "repository": "hhftechnology/hhf-image-second", "repository_id": 124}
        managed = {TARGET: self.managed, "second/default": second}
        change = {**self.change, "scope": "selected", "targets": [self.row, {**self.row, "target": "second/default"}]}
        rows = [{"target": r["target"], "repository": r["repository"], "base_sha": BASE} for r in managed.values()]
        with patch.object(fleet, "validate", return_value=(self.manifest, managed, {"change": change}, {}, {})), patch.object(
                fleet, "trusted_env", return_value=BASE), patch.object(fleet, "mutation_guard", return_value=lambda: None), patch.object(
                fleet, "GitHub", return_value=API({})), patch.object(fleet, "installation_repos", return_value={r["repository"]: r["repository_id"] for r in managed.values()}), patch.object(
                fleet, "preflight", return_value=rows), patch.object(fleet, "create_pr", side_effect=fleet.CentralAuthorityHold("drift")) as create, patch.dict(
                fleet.os.environ, {"FLEET_APP_TOKEN": "synthetic"}, clear=True), patch.object(fleet.sys, "argv", [
                "fleet", "apply", "--change", "change", "--repositories", REPO + "," + second["repository"]]), patch.object(fleet.sys, "stdout", new_callable=io.StringIO) as output:
            with self.assertRaises(ValueError):
                fleet.main()
            self.assertEqual(create.call_count, 1)
            report = json.loads(output.getvalue())
            self.assertEqual([r["reason"] for r in report["targets"]], ["central-authority-drift", "central-authority-drift"])

    def test_central_installation_scope_never_includes_recipes(self):
        self.manifest["central_repository_id"] = 999
        path = "/installation/repositories?per_page=100&page=1"
        api = API({("GET", path): {"total_count": 1, "repositories": [{"full_name": fleet.FACTORY, "id": 999}]}})
        fleet.central_installation(api, self.manifest)
        api.routes[("GET", path)]["repositories"].append({"full_name": REPO, "id": 123})
        api.routes[("GET", path)]["total_count"] = 2
        with self.assertRaisesRegex(ValueError, "not factory-only"):
            fleet.central_installation(api, self.manifest)

    def test_strict_central_proof_refuses_weak_settings_or_wrong_scope(self):
        self.manifest["central_repository_id"] = 999
        prefix = "/repos/" + fleet.FACTORY
        path = "/installation/repositories?per_page=100&page=1"
        strict = copy.deepcopy(BRANCH_PROTECTION)
        strict["required_status_checks"]["checks"] = [{k: r[k] for k in ("context", "app_id")} for r in self.manifest["central_required_checks"]]
        routes = {("GET", path): {"total_count": 1, "repositories": [{"full_name": fleet.FACTORY, "id": 999}]},
                  ("GET", prefix): {"id": 999, "full_name": fleet.FACTORY, "owner": {"login": "hhftechnology"},
                    "default_branch": "main", "private": False, "fork": False, "archived": False, "disabled": False},
                  ("GET", prefix + "/branches/main"): {"name": "main", "protected": True, "commit": {"sha": BASE}},
                  ("GET", prefix + "/branches/main/protection"): strict}
        for index, expected in enumerate(self.manifest["central_required_checks"], start=1):
            wid, context, workflow_path = expected["workflow_id"], expected["context"], expected["workflow_path"]
            root = prefix + "/actions/workflows/" + str(wid)
            rid, jid = 900+index, 800+index
            routes[("GET", root)] = {"id": wid, "path": workflow_path, "state": "active"}
            routes[("GET", root + "/runs?branch=main&head_sha=" + BASE + "&per_page=100")] = {
                "total_count": 1, "workflow_runs": [{"id": rid, "workflow_id": wid, "path": workflow_path,
                    "head_sha": BASE, "head_branch": "main", "event": "push", "run_number": 1, "run_attempt": 1,
                    "repository": {"id": 999}, "head_repository": {"id": 999}, "status": "completed", "conclusion": "success"}]}
            routes[("GET", prefix + f"/actions/runs/{rid}/attempts/1/jobs?per_page=100")] = {
                "total_count": 1, "jobs": [{"id": jid, "name": context, "head_sha": BASE, "run_id": rid, "run_attempt": 1,
                  "status": "completed", "conclusion": "success", "check_run_url": f"https://api.github.com/repos/{fleet.FACTORY}/check-runs/{jid}"}]}
            routes[("GET", prefix + f"/check-runs/{jid}")] = {"id": jid, "name": context, "head_sha": BASE,
                                                           "status": "completed", "conclusion": "success", "app": {"id": 15368}}
        fleet.central_proof(self.manifest, BASE, API(routes))
        for key, value in (
            ("enforce_admins", {"enabled": False}),
            ("required_status_checks", {"strict": False, "contexts": ["native"]}),
            ("required_pull_request_reviews", {"required_approving_review_count": 1, "dismiss_stale_reviews": False}),
            ("required_pull_request_reviews", {"required_approving_review_count": 1, "dismiss_stale_reviews": True,
                                               "bypass_pull_request_allowances": {"apps": [{"slug": "factory"}]}})):
            changed = copy.deepcopy(routes)
            changed[("GET", prefix + "/branches/main/protection")][key] = value
            with self.assertRaisesRegex(ValueError, "strict branch protection"):
                fleet.central_proof(self.manifest, BASE, API(changed))
        changed = copy.deepcopy(routes)
        changed[("GET", prefix + "/branches/main/protection")]["required_status_checks"]["checks"][0]["app_id"] = -1
        with self.assertRaisesRegex(ValueError, "pin trusted App"):
            fleet.central_proof(self.manifest, BASE, API(changed))
        changed = copy.deepcopy(routes)
        changed[("GET", prefix + "/branches/main/protection")]["required_status_checks"]["checks"].pop()
        with self.assertRaisesRegex(ValueError, "differs from exact"):
            fleet.central_proof(self.manifest, BASE, API(changed))
        scheduled = copy.deepcopy(routes)
        fleet_root = prefix + "/actions/workflows/222/runs?branch=main&head_sha=" + BASE + "&per_page=100"
        scheduled[("GET", fleet_root)]["workflow_runs"][0].update({"event": "schedule", "status": "in_progress", "conclusion": None})
        fleet.central_proof(self.manifest, BASE, API(scheduled))
        changed = copy.deepcopy(routes)
        root = prefix + "/actions/workflows/111/runs?branch=main&head_sha=" + BASE + "&per_page=100"
        changed[("GET", root)]["workflow_runs"][0]["event"] = "pull_request"
        with self.assertRaises(fleet.PendingCentralValidation):
            fleet.central_proof(self.manifest, BASE, API(changed))
        changed = copy.deepcopy(routes)
        changed[("GET", prefix + "/actions/runs/901/attempts/1/jobs?per_page=100")]["jobs"][0]["run_attempt"] = 2
        with self.assertRaisesRegex(ValueError, "attempt mismatch"):
            fleet.central_proof(self.manifest, BASE, API(changed))
        changed = copy.deepcopy(routes)
        changed[("GET", prefix + "/check-runs/801")]["app"]["id"] = 123
        with self.assertRaisesRegex(ValueError, "check-run identity"):
            fleet.central_proof(self.manifest, BASE, API(changed))
        changed = copy.deepcopy(routes)
        changed[("GET", path)]["total_count"] = 2
        changed[("GET", path)]["repositories"].append({"full_name": REPO, "id": 123})
        with self.assertRaisesRegex(ValueError, "not factory-only"):
            fleet.central_proof(self.manifest, BASE, API(changed))

    def test_proof_waits_only_for_pending_current_validation_before_write_scope(self):
        with patch.dict(fleet.os.environ, {"FLEET_CENTRAL_PROOF_TOKEN": "synthetic"}, clear=True), patch.object(
                fleet, "GitHub", return_value=API({})), patch.object(fleet, "central_proof", side_effect=[
                fleet.PendingCentralValidation("pending"), None]) as proof, patch.object(fleet.time, "sleep") as wait:
            fleet.verify_central_proof(self.manifest, BASE)
            self.assertEqual(proof.call_count, 2)
            wait.assert_called_once_with(8)
        with patch.dict(fleet.os.environ, {"FLEET_CENTRAL_PROOF_TOKEN": "synthetic"}, clear=True), patch.object(
                fleet, "GitHub", return_value=API({})), patch.object(fleet, "central_proof", side_effect=ValueError("failed check")), patch.object(fleet.time, "sleep") as wait:
            with self.assertRaisesRegex(ValueError, "failed check"):
                fleet.verify_central_proof(self.manifest, BASE)
            wait.assert_not_called()

    def test_trusted_scheduled_writer_rejects_actor_or_stale_main(self):
        self.manifest.update({"central_proposals_enabled": True, "central_repository_id": 999})
        prefix = "/repos/" + fleet.FACTORY
        path = prefix + "/environments/production-promotion"
        api = API({("GET", prefix): {"id": 999, "full_name": fleet.FACTORY, "owner": {"login": "hhftechnology"},
                  "default_branch": "main", "private": False, "fork": False, "archived": False, "disabled": False},
                   ("GET", prefix + "/branches/main"): {"name": "main", "protected": True, "commit": {"sha": BASE}},
                   ("GET", path): {"name": "production-promotion", "deployment_branch_policy": {
                       "custom_branch_policies": True, "protected_branches": False}},
                   ("GET", path + "/deployment-branch-policies"): {"total_count": 1,
                       "branch_policies": [{"name": "main", "type": "branch"}]}})
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": fleet.FACTORY, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "schedule", "GITHUB_ACTOR": "hhftechnology", "GITHUB_TRIGGERING_ACTOR": "hhftechnology",
               "GITHUB_REF_PROTECTED": "true", "GITHUB_SHA": BASE}
        with patch.dict(fleet.os.environ, env, clear=True), patch.object(fleet.subprocess, "check_output", return_value=BASE), patch.object(fleet, "GitHub", return_value=api):
            self.assertEqual(fleet.trusted_proposal_env(self.manifest), BASE)
            api.routes[("GET", prefix + "/branches/main")]["commit"]["sha"] = COMMIT
            with self.assertRaisesRegex(ValueError, "stale"):
                fleet.trusted_proposal_env(self.manifest)
            fleet.os.environ["GITHUB_ACTOR"] = "attacker"
            with self.assertRaisesRegex(ValueError, "not trusted"):
                fleet.trusted_proposal_env(self.manifest)
        self.assertTrue(all(method == "GET" for method, _, _ in api.calls))

    def test_environment_exact_main_branch_not_wildcard(self):
        path = "/repos/" + fleet.FACTORY + "/environments/production-promotion"
        api = API({("GET", path): {"name": "production-promotion", "deployment_branch_policy": {
            "custom_branch_policies": True, "protected_branches": False}},
            ("GET", path + "/deployment-branch-policies"): {"total_count": 1,
                "branch_policies": [{"name": "main", "type": "branch"}]}})
        fleet.protected_environment(api)
        api.routes[("GET", path + "/deployment-branch-policies")]["branch_policies"][0]["name"] = "*"
        with self.assertRaisesRegex(ValueError, "not restricted"):
            fleet.protected_environment(api)

    def test_universal_validation_unrelated_push_cannot_select_writer(self):
        self.manifest.update({"apply_enabled": True, "auto_on_merge": True, "active_change": "change"})
        changes={"change":{"id":"change","kind":"docs"}}
        api=object()
        with patch.object(fleet,"merged_plan",side_effect=ValueError("unrelated push")) as proof:
            self.assertIsNone(fleet.select_change(self.manifest,changes,None,"push",COMMIT,api))
            proof.assert_called_once_with(api,COMMIT,self.manifest)
        with patch.object(fleet,"merged_plan") as proof:
            self.assertEqual(fleet.select_change(self.manifest,changes,None,"push",COMMIT,api),"change")
            proof.assert_called_once()
        self.assertIsNone(fleet.select_change(self.manifest,changes,"change","push",COMMIT,api))
        self.assertEqual(fleet.select_change(self.manifest,changes,"change","workflow_dispatch"),"change")
        changes["change"]["kind"]="workflow"
        self.assertIsNone(fleet.select_change(self.manifest,changes,None,"push",COMMIT,api))
        self.manifest["apply_enabled"]=False
        changes["change"]["kind"]="docs"
        self.assertIsNone(fleet.select_change(self.manifest,changes,None,"push",COMMIT,api))

    def merged_api(self, prior, current, before_assets=None, after_assets=None):
        prefix="/repos/" + fleet.FACTORY
        manifest="catalog/fleet-rollout.json"
        before={manifest:json.dumps(prior,sort_keys=True).encode(),**(before_assets or {})}
        after={manifest:json.dumps(current,sort_keys=True).encode(),**(after_assets or {})}
        delta={p for p in before.keys()|after.keys() if before.get(p)!=after.get(p)}
        files=[{"filename":p,"status":"modified" if p in before and p in after else
                "added" if p in after else "removed","sha":fleet.blob_sha(after.get(p,b""))} for p in sorted(delta)]
        routes={("GET",prefix+"/commits/"+COMMIT+"/pulls?per_page=100"):[
                    {"merge_commit_sha":COMMIT,"state":"closed","number":1}],
                ("GET",prefix+"/pulls/1"):{"number":1,"merged":True,"merge_commit_sha":COMMIT,
                    "merged_by":{"login":"hhftechnology"},"base":{"ref":"main","repo":{"full_name":fleet.FACTORY}},
                    "head":{"repo":{"full_name":fleet.FACTORY}},"changed_files":len(files)},
                ("GET",prefix+"/pulls/1/files?per_page=100"):files}
        for ref,tree_id,content in ((BASE,TREE,before),(COMMIT,NEW_TREE,after)):
            routes[("GET",prefix+"/git/commits/"+ref)]={"sha":ref,"tree":{"sha":tree_id},"parents":[{"sha":BASE}]}
            entries=[]
            for p,raw in content.items():
                blob=fleet.blob_sha(raw)
                entries.extend(tree(path=p,sha=blob))
                routes[("GET",prefix+"/git/blobs/"+blob)]={"sha":blob,"encoding":"base64","size":len(raw),
                    "content":fleet.base64.b64encode(raw).decode()}
            routes[("GET",prefix+"/git/trees/"+tree_id+"?recursive=1")]={"sha":tree_id,"truncated":False,"tree":entries}
        return API(routes)

    def test_merged_central_pr_allows_exact_new_or_updated_intent_assets_only(self):
        self.manifest.update({"apply_enabled":True,"auto_on_merge":True,"active_change":"change"})
        prior=copy.deepcopy(self.manifest);prior.update({"active_change":None,"changes":[]})
        path="fleet-assets/change/readme.txt"
        api=self.merged_api(prior,self.manifest,after_assets={path:NEW_DATA})
        fleet.merged_plan(api,COMMIT,self.manifest)
        self.assertEqual(fleet.select_change(self.manifest,{"change":self.change},None,"push",COMMIT,api),"change")
        # Updated active intent is eligible only with exact changed assets.
        older=copy.deepcopy(self.manifest)
        older["changes"][0]["targets"][0]["files"][0]["after"]=fleet.digest(OLD_DATA)
        fleet.merged_plan(self.merged_api(older,self.manifest,{path:OLD_DATA},{path:NEW_DATA}),COMMIT,self.manifest)
        for changed in (
            self.merged_api(prior,self.manifest,after_assets={path:NEW_DATA,".github/workflows/fleet-rollout.yml":b"changed"}),
            self.merged_api(prior,self.manifest,after_assets={path:NEW_DATA,"fleet-assets/other/readme.txt":b"unrelated"}),
            self.merged_api(prior,self.manifest,after_assets={path:b"wrong"}),
            self.merged_api(prior,self.manifest,{path:NEW_DATA},{path:NEW_DATA})):
            with self.assertRaises(ValueError):
                fleet.merged_plan(changed,COMMIT,self.manifest)
        altered=copy.deepcopy(self.manifest);altered["bot_id"]=43
        with self.assertRaisesRegex(ValueError,"same merge"):
            fleet.merged_plan(self.merged_api(prior,altered,after_assets={path:NEW_DATA}),COMMIT,altered)

    def test_unchanged_active_replay_and_inactive_append_never_select_automatic(self):
        self.manifest.update({"apply_enabled":True,"auto_on_merge":True,"active_change":"change"})
        prior=copy.deepcopy(self.manifest)
        inactive=copy.deepcopy(self.change);inactive["id"]="other"
        inactive["targets"][0]["files"][0]["asset"]="other/readme.txt"
        updated=copy.deepcopy(self.manifest);updated["changes"].append(inactive)
        path="fleet-assets/change/readme.txt"; other="fleet-assets/other/readme.txt"
        api=self.merged_api(prior,updated,{path:NEW_DATA},{path:NEW_DATA,other:NEW_DATA})
        with self.assertRaisesRegex(ValueError,"active intent unchanged"):
            fleet.merged_plan(api,COMMIT,updated)
        self.assertIsNone(fleet.select_change(updated,{"change":self.change,"other":inactive},None,"push",COMMIT,api))
        # Updating active bytes while appending another inactive plan is also a HOLD.
        older=copy.deepcopy(prior);older["changes"][0]["targets"][0]["files"][0]["after"]=fleet.digest(OLD_DATA)
        api=self.merged_api(older,updated,{path:OLD_DATA},{path:NEW_DATA,other:NEW_DATA})
        with self.assertRaisesRegex(ValueError,"unrelated inactive intents"):
            fleet.merged_plan(api,COMMIT,updated)
        self.assertIsNone(fleet.select_change(updated,{"change":self.change,"other":inactive},None,"push",COMMIT,api))
        # A truncated/incorrect PR file list cannot hide a changed leaf.
        old=copy.deepcopy(prior);old.update({"active_change":None,"changes":[]})
        api=self.merged_api(old,self.manifest,after_assets={path:NEW_DATA,other:NEW_DATA})
        prefix="/repos/"+fleet.FACTORY
        pr=api.routes[("GET",prefix+"/pulls/1")]
        pr["changed_files"]=2
        files=api.routes[("GET",prefix+"/pulls/1/files?per_page=100")]
        files[:]=[f for f in files if f["filename"]!=other]
        with self.assertRaisesRegex(ValueError,"exact selected intent"):
            fleet.merged_plan(api,COMMIT,self.manifest)
        self.assertIsNone(fleet.select_change(self.manifest,{"change":self.change},None,"push",COMMIT,api))

if __name__ == "__main__":
    unittest.main()
