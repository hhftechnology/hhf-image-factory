import base64
import copy
import datetime as dt
import importlib.util
import hashlib
import unittest
from unittest.mock import patch
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("automerge", Path(__file__).parents[2] / "scripts" / "auto-merge.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)

REPO = "hhftechnology/hhf-image-newt"
BASE = "a" * 40
HEAD = "b" * 40
BLOB = "c" * 40
MERGED = "d" * 40
NOW = dt.datetime(2026, 12, 31, 12, tzinfo=dt.timezone.utc)
CATALOG = {"images": [{"slug": "newt", "targets": [{"recipe_repository": REPO}]}]}
READ = b"# reviewed generated README\n"


def blob_id(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def ash_row():
    repo=M.ASH_REPO
    verifier="d"*40
    workflow=(M.ROOT/"scripts/ash-docs-proof.yml.template").read_text(encoding="utf-8").replace(
        "@@FACTORY_VERIFIER_SHA@@",verifier).encode()
    checks=[{"name":name,"app_id":app,"role":role} for name,app,role in sorted(M.ASH_REQUIRED)]
    ci=next(c for c in checks if c["role"]=="ci")
    ci.update(workflow_id=501,workflow_path=M.ASH_DOCS_WORKFLOW,
              workflow_blob_sha=blob_id(workflow),runtime_steps=list(M.ASH_DOCS_STEPS),verifier_sha=verifier)
    return {"slug":"ash","repository":repo,"repository_id":1519239698,
            "factory_app_id":6478069,"factory_bot_login":"hhf-image-factory[bot]","factory_bot_id":375892830,
            "reviewer_ids":[136622811],"lanes":["docs"],"checks":checks}


def fixture(lane="source"):
    checks = [{"name": "CI", "app_id": 10, "role": "ci"},
              {"name": "Independent review", "app_id": 20, "role": "review"},
              {"name": "Security policy", "app_id": 30, "role": "security"}]
    if lane == "source":
        proof=M.native_profile({"slug":"newt","repository":REPO})
        checks += [{"name": role, "app_id": 15368, "role": role, "workflow_id": 501,
                    "workflow_path": M.NATIVE_WORKFLOW, "workflow_blob_sha": proof[M.NATIVE_WORKFLOW],
                    "proof_files": dict(proof), "runtime_steps": list(M.NATIVE_STEPS)}
                   for role in M.NATIVE_LABEL]
    row = {"slug": "newt", "repository": REPO, "repository_id": 100,
           "factory_app_id": 99, "factory_bot_login": "factory[bot]", "factory_bot_id": 101,
           "reviewer_ids": [102], "lanes": [lane], "checks": checks}
    path = "Dockerfile" if lane == "source" else "README.md"
    intent = {"repository": REPO, "number": 7, "base_sha": BASE, "head_sha": HEAD,
              "lane": lane, "reviewed_at": "2026-12-31T11:00:00Z",
              "files": [{"path": path, "status": "modified", "blob_sha": blob_id(b"ARG V=2\n" if lane == "source" else READ)}],
              "checked_runs": [{"name": c["name"], "app_id": c["app_id"], "run_id": 200+i}
                               for i, c in enumerate(checks)],
              "vulnerability_hold": lane == "source", "publication_denied": True}
    for i, check in enumerate(checks):
        if check["role"] in M.NATIVE_LABEL:
            intent["checked_runs"][i].update({"job_id":400+i,"workflow_run_id":500})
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
                "status": "modified", "sha": intent["files"][0]["blob_sha"], "patch": "@@ -1 +1 @@\n-ARG V=1\n+ARG V=2", "additions":1,"deletions":1,"changes":2}],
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

        self.blob_pair(b"ARG V=1\n", b"ARG V=2\n" if intent["lane"] == "source" else READ, intent)

        for ref in ("e"*40,"f"*40):
            if intent["lane"] == "source":
                self.data[f"/repos/{REPO}/git/trees/{ref}?recursive=1"]["tree"].extend(
                    [{"path":path,"mode":"100644","type":"blob","sha":blob} for path,blob in M.native_profile(row).items()])

        for i, check in enumerate(row["checks"]):
            if check["role"] not in M.NATIVE_LABEL:
                continue
            for ref in (BASE,HEAD):
                self.data[f"/repos/{REPO}/contents/.github/workflows/native-acceptance.yml?ref={ref}"]={
                    "type":"file","path":".github/workflows/native-acceptance.yml","sha":check["workflow_blob_sha"]}
            self.data[f"/repos/{REPO}/actions/runs/500"] = {
                "id":500,"workflow_id":501,"path":".github/workflows/native-acceptance.yml",
                "event":"pull_request","head_branch":"factory/rollout-reviewed","head_sha":HEAD,
                "status":"completed","conclusion":"success","run_attempt":2,
                "repository":{"id":100},"head_repository":{"id":100},
                "pull_requests":[{"number":7,"base":{"sha":BASE},"head":{"sha":HEAD}}]}
            self.data[f"/repos/{REPO}/actions/jobs/{400+i}"] = {
                "id":400+i,"run_id":500,"run_attempt":2,"head_sha":HEAD,"name":check["name"],
                "check_run_url":f"https://api.github.com/repos/{REPO}/check-runs/{200+i}",
                "status":"completed","conclusion":"success","labels":[M.NATIVE_LABEL[check["role"]]],
                "runner_group_name":"GitHub Actions","runner_name":"GitHub Actions 100001",
                "completed_at":"2026-12-31T10:30:00Z",
                "steps":[{"name":n,"status":"completed","conclusion":"success"} for n in M.NATIVE_STEPS]}

    def blob_pair(self, old, new, intent):
        path = intent["files"][0]["path"]
        for ref, tree, raw in ((BASE, "e"*40, old), (HEAD, "f"*40, new)):
            blob = blob_id(raw)
            self.data[f"/repos/{REPO}/git/commits/{ref}"] = {"sha":ref,"tree":{"sha":tree}}
            prior = self.data.get(f"/repos/{REPO}/git/trees/{tree}?recursive=1",{}).get("tree",[])
            preserved = [e for e in prior if e["path"] in M.native_profile({"slug":"newt","repository":REPO})]
            self.data[f"/repos/{REPO}/git/trees/{tree}?recursive=1"] = {"sha":tree,"truncated":False,
                "tree":[{"path":path,"mode":"100644","type":"blob","sha":blob}]+preserved}
            self.data[f"/repos/{REPO}/git/blobs/{blob}"] = {"sha":blob,"size":len(raw),"encoding":"base64",
                "content":base64.b64encode(raw).decode()}
        intent["files"][0]["blob_sha"] = blob_id(new)
        self.files()[0].update({"filename":path,"sha":blob_id(new)})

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

    def test_patch_tree_and_noop_harness_refusals(self):
        for path in ("tests/smoke.sh", "tests/native.sh"):
            with self.subTest(path=path):
                self.setUp();self.intent["files"][0]["path"]=path
                self.api.blob_pair(b"curl localhost\n",b"true\n",self.intent)
                self.api.files()[0]["patch"]="@@ -1 +1 @@\n-curl localhost\n+true"
                self.hold()
        for new, patch, plus, minus in [
            (b"ARG V=2\nTOKEN=denied\n","@@ -1 +1 @@\n-ARG V=1\n+ARG V=2",1,1),
            (b"++TOKEN=denied\n","@@ -1 +1 @@\n-ARG V=1\n+++TOKEN=denied",1,1),
            (b"ARG V=2\n","@@ -1 +2 @@\n-ARG V=1\n+ARG V=2",1,1),
            (b"ARG V=2\n","@@ -1 +1 @@\n-ARG V=1\n+ARG V=2",2,1)]:
            with self.subTest(new=new,patch=patch):
                self.setUp();self.api.blob_pair(b"ARG V=1\n",new,self.intent)
                self.api.files()[0].update(patch=patch,additions=plus,deletions=minus,changes=plus+minus)
                self.hold()
        self.setUp(); self.api.blob_pair(b"--TOKEN=denied\n",b"ARG V=2\n",self.intent)
        self.api.files()[0]["patch"]="@@ -1 +1 @@\n---TOKEN=denied\n+ARG V=2"
        self.hold()
        key=f"/repos/{REPO}/git/trees/{'f'*40}?recursive=1"
        for mode,kind in (("100755","blob"),("120000","blob"),("160000","commit")):
            with self.subTest(mode=mode):
                self.setUp();self.api.data[key]["tree"][0].update(mode=mode,type=kind);self.hold()
        self.setUp();self.api.data[key]["truncated"]=True;self.hold()
        self.setUp()
        proof_path="tests/native.py"
        proof_new=blob_id(b"true\n")
        next(e for e in self.api.data[key]["tree"] if e["path"] == proof_path)["sha"]=proof_new
        self.intent["files"].append({"path":proof_path,"status":"modified","blob_sha":proof_new})
        self.api.pr["changed_files"]=2
        self.api.files().append({"filename":proof_path,"status":"modified","sha":proof_new,
            "patch":"@@ -1 +1 @@\n-curl localhost\n+true","additions":1,"deletions":1,"changes":2})
        with self.assertRaisesRegex(M.Hold,"proof dependency changed"):
            self.run_gate(True)
        self.assertEqual(self.api.mutations,[])
        self.setUp();self.api.data[key]["tree"].append({"path":"tests/hidden.sh","mode":"100644","type":"blob","sha":BLOB});self.hold()
        self.setUp(); self.api.data[f"/repos/{REPO}/git/blobs/{self.intent['files'][0]['blob_sha']}"]["size"]=999;self.hold()
        for kind in ("workflow-only","arbitrary-path","changed-smoke-blob","arbitrary-steps"):
            with self.subTest(kind=kind):
                self.setUp(); check=self.row["checks"][-1]
                if kind == "workflow-only":
                    check["proof_files"]={M.NATIVE_WORKFLOW:check["workflow_blob_sha"]}
                elif kind == "arbitrary-path":
                    check["proof_files"]["build/native-proof.sh"]=BLOB
                elif kind == "changed-smoke-blob":
                    check["proof_files"]["tests/smoke.sh"]=BLOB
                else:
                    check["runtime_steps"]=["Untrusted success"]
                with self.assertRaises(M.Hold):
                    M.validate_policy({"schema":1,"enabled":True,"repositories":[self.row]},CATALOG)
                self.hold()

    def test_ash_only_rehearsal_owner_dispatch_writer_disabled(self):
        repo="hhftechnology/hhf-image-ash"
        managed={repo:ash_row()}
        intents=[{"repository":repo,"lane":"docs"}]
        env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":M.FACTORY,"GITHUB_REF":"refs/heads/main",
             "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_ACTOR":"hhftechnology",
             "GITHUB_TRIGGERING_ACTOR":"hhftechnology","GITHUB_REF_PROTECTED":"true",
             "FACTORY_AUTO_MERGE_ENABLED":"false"}
        with patch.dict(M.os.environ,env,clear=True):
            M.rehearsal_context(managed,intents)
            for wrong in ([],intents*2,[{"repository":repo,"lane":"source"}]):
                with self.assertRaises(M.Hold):
                    M.rehearsal_context(managed,wrong)
            with self.assertRaises(M.Hold):
                M.rehearsal_context({**managed,"other":{"repository_id":1}},intents)
        for key,value in (("FACTORY_AUTO_MERGE_ENABLED","true"),("GITHUB_ACTOR","other"),
                          ("GITHUB_TRIGGERING_ACTOR","other"),("GITHUB_EVENT_NAME","schedule"),
                          ("GITHUB_REF_PROTECTED","false")):
            with self.subTest(key=key), patch.dict(M.os.environ,{**env,key:value},clear=True):
                with self.assertRaises(M.Hold):
                    M.rehearsal_context(managed,intents)

    def test_ash_docs_profile_exact_check_and_run_job_provenance(self):
        row=ash_row(); repo=row["repository"]; ci=next(c for c in row["checks"] if c["role"]=="ci")
        cat={"images":[{"slug":"ash","targets":[{"recipe_repository":repo}]}]}
        managed=M.validate_policy({"schema":1,"enabled":True,"repositories":[row]},cat)
        intent={"repository":repo,"number":7,"base_sha":BASE,"head_sha":HEAD,"lane":"docs",
            "reviewed_at":"2026-12-31T11:00:00Z","files":[{"path":"README.md","status":"modified","blob_sha":blob_id(READ)}],
            "checked_runs":[{"name":c["name"],"app_id":c["app_id"],"run_id":200+i} for i,c in enumerate(row["checks"])],
            "vulnerability_hold":False,"publication_denied":True}
        receipt=next(c for c in intent["checked_runs"] if c["name"]==ci["name"])
        receipt.update(job_id=400,workflow_run_id=500)
        M.validate_intents({"schema":1,"intents":[intent]},managed)
        api=self.api
        path=f"/repos/{repo}/actions/workflows/501"
        api.data[path]={"id":501,"path":M.ASH_DOCS_WORKFLOW,"state":"active"}
        for ref in (BASE,HEAD):
            api.data[f"/repos/{repo}/contents/{M.ASH_DOCS_WORKFLOW}?ref={ref}"]={
                "type":"file","path":M.ASH_DOCS_WORKFLOW,"sha":ci["workflow_blob_sha"]}
        run_path=f"/repos/{repo}/actions/runs/500"
        job_path=f"/repos/{repo}/actions/jobs/400"
        api.data[run_path]={"id":500,"workflow_id":501,"path":M.ASH_DOCS_WORKFLOW,"event":"pull_request",
            "head_branch":"factory/rollout-reviewed","head_sha":HEAD,"status":"completed","conclusion":"success",
            "run_attempt":1,"repository":{"id":row["repository_id"]},"head_repository":{"id":row["repository_id"]},
            "pull_requests":[{"number":7,"head":{"sha":HEAD},"base":{"sha":BASE}}]}
        api.data[job_path]={"id":400,"run_id":500,"run_attempt":1,"head_sha":HEAD,"name":ci["name"],
            "check_run_url":f"https://api.github.com/repos/{repo}/check-runs/{receipt['run_id']}",
            "status":"completed","conclusion":"success","labels":["ubuntu-24.04"],"runner_group_name":"GitHub Actions",
            "runner_name":"GitHub Actions 100001","completed_at":"2026-12-31T10:30:00Z",
            "steps":[{"name":n,"status":"completed","conclusion":"success"} for n in M.ASH_DOCS_STEPS]}
        M.native_jobs_pass(api,repo,row,intent,"factory/rollout-reviewed",NOW)
        for record,key,value in [(api.data[path],"path",".github/workflows/fake.yml"),
                                 (api.data[run_path],"head_sha",BASE),(api.data[job_path],"name","CI"),
                                 (api.data[job_path],"steps",[]),(api.data[job_path],"run_attempt",2)]:
            with self.subTest(key=key):
                old=record[key];record[key]=value
                with self.assertRaises(M.Hold):
                    M.native_jobs_pass(api,repo,row,intent,"factory/rollout-reviewed",NOW)
                record[key]=old
        for change in ("wrong_app","wrong_reviewer","wrong_template","wrong_lane"):
            with self.subTest(change=change):
                bad=copy.deepcopy(row)
                if change=="wrong_app":
                    next(c for c in bad["checks"] if c["role"]=="ci")["app_id"]=999
                elif change=="wrong_reviewer":
                    bad["reviewer_ids"]=[999]
                elif change=="wrong_template":
                    next(c for c in bad["checks"] if c["role"]=="ci")["workflow_blob_sha"]=BLOB
                else:
                    bad["lanes"]=["source"]
                with self.assertRaises(M.Hold):
                    M.validate_policy({"schema":1,"enabled":True,"repositories":[bad]},cat)
        receipt.pop("job_id")
        with self.assertRaises(M.Hold):
            M.validate_intents({"schema":1,"intents":[intent]},managed)

    def test_exact_profile_template_and_unknown_test_tree(self):
        source=(M.ROOT/"scripts/native-pr-proof.py.template").read_text(encoding="utf-8")
        namespace={}
        exec(compile(source,"native-pr-proof.py.template","exec"),namespace)
        self.assertEqual(namespace["NATIVE"]["amd64"],("x86_64","X64"))
        event={"pull_request":{"number":7,"head":{"repo":{"full_name":REPO},"sha":HEAD},
            "base":{"repo":{"full_name":REPO},"sha":BASE,"ref":"main"}}}
        env={"GITHUB_EVENT_NAME":"pull_request","GITHUB_REPOSITORY":REPO,
             "RECIPE_BASE_SHA":BASE,"RECIPE_PR_NUMBER":"7"}
        with patch.dict(namespace["os"].environ,env,clear=True):
            namespace["check_pr"](event,REPO,HEAD)
            with self.assertRaises(ValueError):
                namespace["check_pr"](event,REPO,BASE)
            event["pull_request"]["head"]["repo"]["full_name"]="fork/other"
            with self.assertRaises(ValueError):
                namespace["check_pr"](event,REPO,HEAD)
        profile=M.native_profile(self.row)
        self.assertEqual(set(profile),{M.NATIVE_WORKFLOW,"tests/native.py","tests/test_native.py","tests/smoke.sh"})
        self.assertEqual(profile["tests/native.py"],blob_id(source.encode()))
        with self.assertRaises(M.Hold):
            M.native_profile({"slug":"unsupported","repository":REPO})
        for ref in ("e"*40,"f"*40):
            self.api.data[f"/repos/{REPO}/git/trees/{ref}?recursive=1"]["tree"].append(
                {"path":"tests/undocumented-helper.sh","mode":"100644","type":"blob","sha":BLOB})
        with self.assertRaisesRegex(M.Hold,"canonical native verifier tree"):
            self.run_gate(True)
        self.assertEqual(self.api.mutations,[])

    def test_complete_added_and_no_newline_patch(self):
        M.inspect_patch(b"",b"version",{"patch":"@@ -0,0 +1 @@\n+version\n\\ No newline at end of file",
            "additions":1,"deletions":0,"changes":1})

    def test_docs_reproducible_exact_readme(self):
        self.row,self.intent=fixture("docs"); self.api=Fake(self.row,self.intent)
        self.assertEqual(self.run_gate()["lane"],"docs")
        self.api.blob_pair(b"old", b"unreviewed", self.intent)
        self.hold()

    def test_vulnerability_hold_never_authorizes_publication(self):
        self.assertTrue(self.run_gate()["publication_denied"])
        self.pub={"enabled":True,"releases":[{"target":"newt/default","recipe_sha":HEAD}]}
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

    def test_central_read_scope_and_strict_protection(self):
        r = {"id":M.FACTORY_ID,"full_name":M.FACTORY,"default_branch":"main","archived":False,"disabled":False}
        self.api.data["/installation/repositories?per_page=100"]={"total_count":1,"repositories":[r]}
        self.api.data[f"/repos/{M.FACTORY}"]=r
        self.api.data[f"/repos/{M.FACTORY}/branches/main"]={"protected":True,"commit":{"sha":BASE}}
        self.api.data[f"/repos/{M.FACTORY}/rulesets?includes_parents=true&per_page=100"]=[]
        prot=copy.deepcopy(self.api.protection())
        prot["required_status_checks"]["checks"]=[{"context":c["name"],"app_id":c["app_id"]} for c in M.FACTORY_REQUIRED_CHECKS]
        prot["required_status_checks"]["contexts"]=[c["name"] for c in M.FACTORY_REQUIRED_CHECKS]
        self.api.data[f"/repos/{M.FACTORY}/branches/main/protection"]=prot
        evidence=[]
        for index,(name,wid,wpath) in enumerate(M.CENTRAL_WORKFLOW_PROFILES,1):
            wf=f"/repos/{M.FACTORY}/actions/workflows/{wid}";rid=900+index; jid=800+index
            self.api.data[wf]={"id":wid,"path":wpath,"state":"active"}
            run={"id":rid,"workflow_id":wid,"path":wpath,
                 "head_branch":"main","head_sha":BASE,"event":"push","status":"completed","conclusion":"success",
                 "run_attempt":2,"repository":{"id":M.FACTORY_ID},"head_repository":{"id":M.FACTORY_ID}}
            inventory={"total_count":1,"workflow_runs":[run]}
            self.api.data[wf+f"/runs?branch=main&event=push&head_sha={BASE}&per_page=100"]=inventory
            latest=copy.deepcopy(run)
            self.api.data[f"/repos/{M.FACTORY}/actions/runs/{rid}"]=latest
            job={"id":jid,"run_id":rid,"run_attempt":2,"head_sha":BASE,"name":name,
                 "status":"completed","conclusion":"success","labels":["ubuntu-24.04"],"runner_group_name":"GitHub Actions",
                 "check_run_url":f"https://api.github.com/repos/{M.FACTORY}/check-runs/{jid}"}
            jobs={"total_count":1,"jobs":[job]}
            self.api.data[f"/repos/{M.FACTORY}/actions/runs/{rid}/attempts/2/jobs?per_page=100"]=jobs
            check={"id":jid,"head_sha":BASE,"name":name,"status":"completed","conclusion":"success","app":{"id":15368}}
            self.api.data[f"/repos/{M.FACTORY}/check-runs/{jid}"]=check
            evidence.extend([(run,"workflow_id",999),(run,"event","pull_request"),(run,"head_sha",HEAD),
                             (run,"conclusion","cancelled"),(job,"name","validate"),(job,"run_attempt",1),
                             (job,"conclusion","neutral"),(job,"check_run_url","https://api.github.com/fake"),
                             (latest,"run_attempt",3),(check,"app",{"id":999}),(check,"head_sha",HEAD),
                             (jobs,"jobs",[]),(inventory,"workflow_runs",[])])
        M.verify_central(self.api, BASE)
        # Fleet validation job may already be successful while other jobs in
        # that same exact main push remain in progress.
        run["status"]="in_progress";run["conclusion"]=None
        latest["status"]="in_progress";latest["conclusion"]=None
        jobs["jobs"].append({"name":"unrelated plan","status":"in_progress"});jobs["total_count"]=2
        M.verify_central(self.api, BASE)
        jobs["jobs"].pop();jobs["total_count"]=1
        run["status"]="completed";run["conclusion"]="success"
        latest["status"]="completed";latest["conclusion"]="success"
        with patch.object(M,"verify_ash_verifier_pin") as pin:
            ash=ash_row()
            M.verify_central(self.api,BASE,{M.ASH_REPO:ash})
            pin.assert_called_once_with(self.api,BASE,ash)
        # Fleet validation is independently mandatory at the branch and run.
        evidence.extend([(prot,"enforce_admins",{"enabled":False}),
                         (prot["required_status_checks"],"strict",False),
                         (prot,"required_status_checks",{"strict":True,"checks":[{"context":M.FACTORY_REQUIRED_CHECKS[0]["name"],"app_id":15368}],"contexts":[M.FACTORY_REQUIRED_CHECKS[0]["name"]]}),
                         (prot,"required_status_checks",{"strict":True,"checks":prot["required_status_checks"]["checks"]+[{"context":"unverified","app_id":15368}],"contexts":prot["required_status_checks"]["contexts"]+["unverified"]}),
                         (prot["required_status_checks"],"checks",[prot["required_status_checks"]["checks"][0]]),
                         (prot["required_status_checks"],"contexts",[M.FACTORY_REQUIRED_CHECKS[0]["name"]]),
                         (prot["required_status_checks"]["checks"][1],"app_id",-1),
                         (prot["required_pull_request_reviews"],"bypass_pull_request_allowances",{"apps":[99]}),
                         (self.api.data[f"/repos/{M.FACTORY}/branches/main"],"commit",{"sha":HEAD}),
                         (self.api.data["/installation/repositories?per_page=100"],"total_count",2)])
        for target,key,val in evidence:
            with self.subTest(key=key):
                old=target[key];target[key]=val
                with self.assertRaises(M.Hold):
                    M.verify_central(self.api,BASE)
                target[key]=old
        self.assertEqual(self.api.mutations,[])

    def test_ash_verifier_pin_independent_ancestry_and_complete_closure(self):
        row=ash_row()
        ci=next(c for c in row["checks"] if c["role"]=="ci")
        pin=ci["verifier_sha"]
        # The attacker can recompute a convincing target workflow template for
        # any arbitrary hex pin. Only the central scope proves ancestry+bytes.
        M.validate_ash_docs_profile(row)
        cmp=f"/repos/{M.FACTORY}/compare/{pin}...{BASE}"
        relation={"status":"ahead","behind_by":0,"ahead_by":1,"base_commit":{"sha":pin},
                  "merge_base_commit":{"sha":pin}}
        self.api.data[cmp]=relation
        entries=[]
        for i,path in enumerate(M.ASH_VERIFIER_FILES):
            raw=f"trusted {path}\n".encode()
            blob=blob_id(raw)
            entries.append({"path":path,"mode":"100644","type":"blob","sha":blob})
            self.api.data[f"/repos/{M.FACTORY}/git/blobs/{blob}"]={"sha":blob,"size":len(raw),"encoding":"base64",
                "content":base64.b64encode(raw).decode()}
        for ref,tree in ((BASE,"e"*40),(pin,"f"*40)):
            self.api.data[f"/repos/{M.FACTORY}/git/commits/{ref}"]={"sha":ref,"tree":{"sha":tree}}
            self.api.data[f"/repos/{M.FACTORY}/git/trees/{tree}?recursive=1"]={"sha":tree,"truncated":False,"tree":copy.deepcopy(entries)}
        M.verify_ash_verifier_pin(self.api,BASE,row)
        for key,val in (("status","diverged"),("behind_by",1),("merge_base_commit",{"sha":HEAD}),
                        ("base_commit",{"sha":HEAD})):
            with self.subTest(key=key):
                old=relation[key];relation[key]=val
                with self.assertRaises(M.Hold):
                    M.verify_ash_verifier_pin(self.api,BASE,row)
                relation[key]=old
        for path_index in range(len(entries)):
            tree=self.api.data[f"/repos/{M.FACTORY}/git/trees/{'f'*40}?recursive=1"]
            old=copy.deepcopy(tree["tree"][path_index])
            for field,val in (("sha",BLOB),("mode","120000"),("type","commit")):
                with self.subTest(index=path_index,field=field):
                    tree["tree"][path_index][field]=val
                    with self.assertRaises(M.Hold):
                        M.verify_ash_verifier_pin(self.api,BASE,row)
                    tree["tree"][path_index]=copy.deepcopy(old)
        tree["tree"].pop()
        with self.assertRaises(M.Hold):
            M.verify_ash_verifier_pin(self.api,BASE,row)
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


    def test_native_run_and_actual_hosted_runner_step_proof(self):
        run_path=f"/repos/{REPO}/actions/runs/500"
        job_path=f"/repos/{REPO}/actions/jobs/403"
        for path,key,value in [
            (run_path,"workflow_id",999),(run_path,"path",".github/workflows/spoof.yml"),
            (run_path,"event","pull_request_target"),(run_path,"head_sha",BASE),
            (run_path,"head_branch","factory/other"),(run_path,"conclusion","cancelled"),
            (run_path,"run_attempt",3),(run_path,"pull_requests",[]),
            (job_path,"labels",["ubuntu-24.04-arm"]),(job_path,"runner_group_name","self-hosted"),
            (job_path,"runner_name","spoofed runner"),(job_path,"check_run_url","https://api.github.com/repos/other/c/check-runs/203"),
            (job_path,"run_attempt",1),(job_path,"head_sha",BASE),(job_path,"name","Fake native proof"),
            (job_path,"conclusion","skipped"),
            (job_path,"steps",[{"name":"Verify native host","status":"completed","conclusion":"success"},
                               {"name":"Build and smoke runtime","status":"completed","conclusion":"skipped"}]),
            (job_path,"steps",[{"name":"Verify native host","status":"completed","conclusion":"success"}])]:
            with self.subTest(path=path,key=key,value=value):
                self.setUp(); self.api.data[path][key]=value; self.hold()
        self.setUp(); self.api.data[run_path]["pull_requests"][0]["base"]["sha"]=MERGED; self.hold()
        self.setUp(); self.api.data[f"/repos/{REPO}/contents/.github/workflows/native-acceptance.yml?ref={BASE}"]["sha"]=MERGED; self.hold()

    def test_partial_native_rerun_and_fresh_job_evidence(self):
        self.api.data[f"/repos/{REPO}/actions/jobs/404"]["completed_at"]="2026-12-01T12:00:00Z"; self.hold()
        self.setUp()
        new_run=copy.deepcopy(self.api.data[f"/repos/{REPO}/actions/runs/500"])
        new_run["id"]=501
        self.api.data[f"/repos/{REPO}/actions/runs/501"]=new_run
        self.intent["checked_runs"][-1]["workflow_run_id"]=501
        self.api.data[f"/repos/{REPO}/actions/jobs/404"]["run_id"]=501
        self.hold()


    def test_paginated_or_redirected_api_evidence_fails_closed(self):
        client = object.__new__(M.GitHub)
        client.token = "synthetic-unit-test-token-value"
        class Response:
            headers = {"Link": '<https://api.github.com/example?page=2>; rel="next"'}
            def __enter__(self):
                return self
            def __exit__(self,*args):
                return False
            def read(self,*args):
                raise AssertionError("paginated response body must not be trusted")
        class Opener:
            def open(self,*args,**kwargs):
                return Response()
        client.opener=Opener()
        with self.assertRaisesRegex(M.Hold,"paginated"):
            client.get("/example")
        with self.assertRaisesRegex(M.Hold,"redirect"):
            M.NoRedirect().redirect_request(None,None,302,"redirect",{},"https://example.invalid")


if __name__ == "__main__":
    unittest.main()
