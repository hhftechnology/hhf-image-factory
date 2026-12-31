import base64
import copy
import datetime as dt
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("automerge", Path(__file__).parents[2] / "scripts" / "auto-merge.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)

REPO = "hhftechnology/hhf-image-demo"
BASE = "a" * 40
HEAD = "b" * 40
BLOB = "c" * 40
MERGED = "d" * 40
NOW = dt.datetime(2026, 12, 31, 12, tzinfo=dt.timezone.utc)
CATALOG = {"images": [{"slug": "demo", "targets": [{"recipe_repository": REPO}]}]}
READ = b"# reviewed generated README\n"


def fixture(lane="source"):
    checks = [{"name": "CI", "app_id": 10, "role": "ci"},
              {"name": "Independent review", "app_id": 20, "role": "review"},
              {"name": "Security policy", "app_id": 30, "role": "security"}]
    if lane == "source":
        checks += [{"name": "Native AMD64 runtime", "app_id": 10, "role": "native-amd64"},
                   {"name": "Native ARM64 runtime", "app_id": 10, "role": "native-arm64"}]
    row = {"slug": "demo", "repository": REPO, "repository_id": 100,
           "factory_app_id": 99, "factory_bot_login": "factory[bot]", "factory_bot_id": 101,
           "reviewer_ids": [102], "lanes": [lane], "checks": checks}
    path = "Dockerfile" if lane == "source" else "README.md"
    intent = {"repository": REPO, "number": 7, "base_sha": BASE, "head_sha": HEAD,
              "lane": lane, "reviewed_at": "2026-12-31T11:00:00Z",
              "files": [{"path": path, "status": "modified", "blob_sha": BLOB}],
              "checked_runs": [{"name": c["name"], "app_id": c["app_id"], "run_id": 200+i}
                               for i, c in enumerate(checks)],
              "vulnerability_hold": lane == "source", "publication_denied": True}
    return row, intent


class Fake:
    def __init__(self, row, intent):
        self.mutations = []
        self.before_get = None
        self.counts = {}
        self.merge_reply = {"merged": True, "sha": MERGED}
        self.threads = False
        r = {"id": row["repository_id"], "full_name": REPO}
        self.pr = {"number": intent["number"], "changed_files": len(intent["files"]), "state": "open", "draft": False, "locked": False,
                   "mergeable": True, "mergeable_state": "clean", "merged": False,
                   "user": {"type": "Bot", "id": 101, "login": "factory[bot]"},
                   "head": {"sha": HEAD, "ref": "factory/rollout-reviewed", "repo": dict(r)},
                   "base": {"sha": BASE, "ref": "main", "repo": dict(r)}}
        checks = [{"context": c["name"], "app_id": c["app_id"]} for c in row["checks"]]
        info = dict(r, default_branch="main", archived=False, disabled=False, allow_squash_merge=True)
        self.data = {
            f"/repos/{REPO}": info,
            f"/repos/{REPO}/pulls/7": self.pr,
            f"/repos/{REPO}/branches/main": {"protected": True, "commit": {"sha": BASE}},
            f"/repos/{REPO}/rulesets?includes_parents=true&per_page=100": [],
            f"/repos/{REPO}/branches/main/protection": {
                "required_status_checks": {"strict": True, "contexts": [c["context"] for c in checks], "checks": checks},
                "enforce_admins": {"enabled": True}, "required_conversation_resolution": {"enabled": True},
                "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False},
                "lock_branch": {"enabled": False},
                "required_pull_request_reviews": {"dismiss_stale_reviews": True,
                    "require_last_push_approval": True, "required_approving_review_count": 1,
                    "bypass_pull_request_allowances": {"users": [], "teams": [], "apps": []}}},
            f"/repos/{REPO}/compare/{BASE}...{HEAD}": {"status": "ahead", "behind_by": 0, "ahead_by": 1},
            f"/repos/{REPO}/pulls/7/files?per_page=100": [{"filename": intent["files"][0]["path"],
                "status": "modified", "sha": BLOB, "patch": "@@ -1 +1 @@\n-ARG V=1\n+ARG V=2"}],
            f"/repos/{REPO}/commits/{HEAD}/check-runs?filter=latest&per_page=100": {
                "total_count": len(checks), "check_runs": [{"id": 200+i, "name": c["context"],
                 "app": {"id": c["app_id"]}, "head_sha": HEAD, "status": "completed", "conclusion": "success", "completed_at": "2026-12-31T10:30:00Z"}
                 for i,c in enumerate(checks)]},
            f"/repos/{REPO}/commits/{HEAD}/status?per_page=100": {"sha": HEAD, "total_count": 0, "statuses": []},
            f"/repos/{REPO}/pulls/7/reviews?per_page=100": [
                {"id": 300, "user": {"id": 102}, "state": "APPROVED", "commit_id": HEAD, "submitted_at": "2026-12-31T10:45:00Z"}],
            f"/repos/{REPO}/contents/README.md?ref={HEAD}": {"type": "file", "path": "README.md", "encoding": "base64",
                "sha": BLOB, "content": base64.b64encode(READ).decode()}
        }

    def get(self, path):
        self.counts[path] = self.counts.get(path, 0) + 1
        if self.before_get:
            self.before_get(path, self.counts[path])
        return copy.deepcopy(self.data[path])

    def unresolved(self, repo, number):
        return self.threads

    def merge(self, repo, number, head):
        self.mutations.append((repo, number, head))
        if self.merge_reply.get("merged"):
            self.pr["merged"] = True
            self.pr["merge_commit_sha"] = self.merge_reply["sha"]
        return self.merge_reply

    def protection(self):
        return self.data[f"/repos/{REPO}/branches/main/protection"]

    def runs(self):
        return self.data[f"/repos/{REPO}/commits/{HEAD}/check-runs?filter=latest&per_page=100"]

    def reviews(self):
        return self.data[f"/repos/{REPO}/pulls/7/reviews?per_page=100"]

    def files(self):
        return self.data[f"/repos/{REPO}/pulls/7/files?per_page=100"]


class AutoMergeTests(unittest.TestCase):
    def setUp(self):
        self.row, self.intent = fixture()
        self.api = Fake(self.row, self.intent)
        self.pub = {"enabled": False, "releases": []}

    def run_gate(self, execute=False):
        return M.apply_one(self.api, self.row, self.intent, self.pub, lambda: READ, execute, NOW)

    def hold(self):
        with self.assertRaises(M.Hold):
            self.run_gate(True)
        self.assertEqual(self.api.mutations, [])

    def test_policy_disabled_and_canonical_alias(self):
        self.assertEqual(M.validate_policy({"schema": 1, "enabled": False, "repositories": []}, CATALOG), {})
        alias = {"images": [{"slug": "demo", "distribution_name": "neutral",
                            "targets": [{"recipe_repository": "hhftechnology/hhf-image-neutral"}]}]}
        M.canonical(alias, "demo", "hhftechnology/hhf-image-neutral")
        with self.assertRaises(M.Hold):
            M.canonical(alias, "demo", REPO)
        alias["images"].append({"slug": "neutral", "targets": []})
        with self.assertRaises(M.Hold):
            M.canonical(alias, "demo", "hhftechnology/hhf-image-neutral")
        alias["images"] = [{"slug":"demo","distribution_name":None,"targets":[]}]
        with self.assertRaises(M.Hold):
            M.canonical(alias, "demo", REPO)

    def test_policy_and_intent_validation(self):
        p = {"schema":1,"enabled":True,"repositories":[self.row]}
        managed = M.validate_policy(p, CATALOG)
        self.assertEqual(M.validate_intents({"schema":1,"intents":[self.intent]}, managed), [self.intent])
        for bad in ("missing_native", "self_review", "duplicate_intent", "unreviewed_run", "wrong_path"):
            with self.subTest(bad=bad), self.assertRaises(M.Hold):
                row, intent = fixture()
                if bad == "missing_native":
                    row["checks"].pop()
                elif bad == "self_review":
                    row["checks"][1]["app_id"] = row["factory_app_id"]
                elif bad == "unreviewed_run":
                    intent["checked_runs"].pop()
                elif bad == "wrong_path":
                    intent["files"][0]["path"] = ".github/workflows/publish.yml"
                managed = M.validate_policy({"schema":1,"enabled":True,"repositories":[row]}, CATALOG)
                M.validate_intents({"schema":1,"intents":[intent,intent] if bad=="duplicate_intent" else [intent]}, managed)

    def test_dry_run_never_writes(self):
        self.assertEqual(self.run_gate()["state"], "eligible-no-write")
        self.assertEqual(self.api.mutations, [])

    def test_exact_merge_and_replay_no_second_write(self):
        self.assertEqual(self.run_gate(True)["state"], "merged")
        self.assertEqual(self.api.mutations, [(REPO, 7, HEAD)])
        with self.assertRaisesRegex(M.Hold, "already merged"):
            self.run_gate(True)
        self.assertEqual(len(self.api.mutations), 1)

    def test_merge_conflict_attempt_exact_head_once(self):
        self.api.merge_reply = {"merged": False}
        with self.assertRaises(M.Hold):
            self.run_gate(True)
        self.assertEqual(self.api.mutations, [(REPO, 7, HEAD)])

    def test_author_branch_head_and_draft_refusals(self):
        for key, value in (("draft",True),("locked",True),("state","closed"),("mergeable",False),("mergeable_state","dirty")):
            with self.subTest(key=key):
                self.setUp(); self.api.pr[key] = value; self.hold()
        for part, key, value in (("user","type","User"),("user","id",123),("user","login","hhftechnology"),
                                 ("head","ref","fix/user"),("head","sha",MERGED),("base","ref","dev"),("base","sha",MERGED)):
            with self.subTest(part=part,key=key):
                self.setUp(); self.api.pr[part][key] = value; self.hold()
        self.setUp(); self.api.pr["head"]["repo"]["id"] = 999; self.hold()
        self.setUp(); self.api.data[f"/repos/{REPO}"]["id"] = 999; self.hold()

    def test_stale_intent_and_base_moved(self):
        self.intent["reviewed_at"] = "2026-12-20T10:00:00Z"; self.hold()
        self.setUp(); self.api.data[f"/repos/{REPO}/branches/main"]["commit"]["sha"] = MERGED; self.hold()

    def test_final_head_base_and_check_rerun_races(self):
        for target in ("head", "base", "check", "review"):
            with self.subTest(target=target):
                self.setUp()
                def race(path, count):
                    if target == "head" and path.endswith("/pulls/7") and count == 2:
                        self.api.pr["head"]["sha"] = MERGED
                    if target == "base" and path.endswith("/branches/main") and count == 2:
                        self.api.data[path]["commit"]["sha"] = MERGED
                    if target == "check" and "check-runs" in path and count == 2:
                        self.api.runs()["check_runs"][0]["id"] = 999
                    if target == "review" and "/reviews?" in path and count == 2:
                        self.api.reviews()[0]["state"] = "DISMISSED"
                self.api.before_get = race
                self.hold()

    def test_branch_protection_fail_closed(self):
        for key in ("enforce_admins","required_conversation_resolution"):
            with self.subTest(key=key):
                self.setUp(); self.api.protection()[key]["enabled"] = False; self.hold()
        for key in ("allow_force_pushes","allow_deletions"):
            with self.subTest(key=key):
                self.setUp(); self.api.protection()[key]["enabled"] = True; self.hold()
        self.setUp(); self.api.protection()["required_status_checks"]["strict"] = False; self.hold()
        self.setUp(); self.api.protection()["required_status_checks"]["checks"][0]["app_id"] = -1; self.hold()
        self.setUp(); self.api.protection()["required_pull_request_reviews"]["bypass_pull_request_allowances"]["apps"]=[99]; self.hold()
        self.setUp(); self.api.data[f"/repos/{REPO}/rulesets?includes_parents=true&per_page=100"]=[{"id":1}]; self.hold()
        self.setUp(); self.api.data[f"/repos/{REPO}/branches/main"]["protected"]=False; self.hold()

    def test_check_identity_neutral_pending_and_rerun(self):
        for key,value in (("conclusion","neutral"),("conclusion","failure"),("status","in_progress"),
                          ("head_sha",MERGED),("id",999),("app",{"id":999})):
            with self.subTest(key=key,value=value):
                self.setUp(); self.api.runs()["check_runs"][0][key] = value; self.hold()
        self.setUp(); self.api.runs()["total_count"] += 1; self.hold()
        self.setUp(); self.api.runs()["check_runs"].append(self.api.runs()["check_runs"][0]); self.api.runs()["total_count"]+=1; self.hold()
        self.setUp(); st=self.api.data[f"/repos/{REPO}/commits/{HEAD}/status?per_page=100"]; st["statuses"]=[{"state":"pending"}]; st["total_count"]=1; self.hold()

    def test_review_identity_stale_and_threads(self):
        for key,value in (("state","DISMISSED"),("state","CHANGES_REQUESTED"),("commit_id",BASE),("user",{"id":101})):
            with self.subTest(key=key,value=value):
                self.setUp(); self.api.reviews()[0][key]=value; self.hold()
        self.setUp(); self.api.threads=True; self.hold()
        self.setUp(); self.api.protection()["required_pull_request_reviews"]["required_approving_review_count"]=2; self.hold()

    def test_diff_identity_and_sensitive_source(self):
        for key,value in (("sha",MERGED),("status","removed"),("filename",".github/workflows/test.yml"),("patch",None),
                          ("patch","@@ -1 +1 @@\n+TOKEN=bad")):
            with self.subTest(key=key):
                self.setUp(); self.api.files()[0][key]=value; self.hold()

    def test_docs_reproducible_exact_readme(self):
        self.row,self.intent=fixture("docs"); self.api=Fake(self.row,self.intent)
        self.assertEqual(self.run_gate()["lane"],"docs")
        self.api.data[f"/repos/{REPO}/contents/README.md?ref={HEAD}"]["content"]=base64.b64encode(b"unreviewed").decode()
        self.hold()

    def test_vulnerability_hold_never_authorizes_publication(self):
        self.assertTrue(self.run_gate()["publication_denied"])
        self.pub={"enabled":True,"releases":[{"target":"demo/default","recipe_sha":HEAD}]}
        self.hold()


    def test_actual_merge_api_payload_exact_compare_and_swap(self):
        client = object.__new__(M.GitHub)
        calls = []
        def request(method, path, payload):
            calls.append((method,path,payload))
            return {"merged": True, "sha": MERGED}
        client.request = request
        client.merge(REPO, 7, HEAD)
        self.assertEqual(calls, [("PUT", f"/repos/{REPO}/pulls/7/merge",
                                  {"sha":HEAD,"merge_method":"squash","commit_title":"Factory reviewed change (#7)"})])
        self.assertEqual(self.api.mutations, [])

    def test_central_policy_race_and_token_scope(self):
        def guard():
            raise M.Hold("central main moved")
        with self.assertRaises(M.Hold):
            M.apply_one(self.api,self.row,self.intent,self.pub,lambda:READ,True,NOW,guard)
        self.assertEqual(self.api.mutations,[])
        self.api.data["/installation/repositories?per_page=100"]={"total_count":1,"repositories":[{"id":100,"full_name":REPO}]}
        M.verify_scope(self.api,self.row)
        self.api.data["/installation/repositories?per_page=100"]["total_count"]=2
        with self.assertRaises(M.Hold):
            M.verify_scope(self.api,self.row)
        self.assertEqual(self.api.mutations,[])

    def test_check_and_review_freshness_and_changed_file_count(self):
        self.api.runs()["check_runs"][0]["completed_at"]="2026-12-01T12:00:00Z";self.hold()
        self.setUp(); self.api.reviews()[0]["submitted_at"]="2026-12-01T12:00:00Z";self.hold()
        self.setUp(); self.api.runs()["check_runs"][0]["completed_at"]="2026-12-31T11:30:00Z";self.hold()
        self.setUp(); self.api.pr["changed_files"]=2;self.hold()

    def test_ambiguous_write_stops_without_retry(self):
        def refuse(*args):
            self.api.mutations.append(args)
            raise M.Hold("simulated timeout")
        self.api.merge=refuse
        with self.assertRaises(M.MergeUncertain):
            self.run_gate(True)
        self.assertEqual(self.api.mutations,[(REPO,7,HEAD)])


if __name__ == "__main__":
    unittest.main()
