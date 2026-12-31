import base64
import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("ash_proof",ROOT/"scripts/ash-docs-proof.py")
P=importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
M=P.merge
BASE=json.loads((ROOT/"catalog/repository-docs/ash.json").read_text())["recipe_commit"]
HEAD="b"*40
CENTRAL="c"*40
VERIFIER="d"*40


class API:
    def __init__(self):
        self.routes={}
        self.catalog=json.loads((ROOT/"catalog/catalog.json").read_text())
        self.meta=json.loads((ROOT/"catalog/repository-docs/ash.json").read_text())
        self.readme=P.scaffold.generate(self.meta,self.catalog)["README.md"].encode()
        self.original=b"# old README\n"
        self.manifest={"schema":1,"apply_enabled":True,"auto_on_merge":False,"active_change":"ash-docs",
            "bot_login":P.BOT,"bot_id":P.BOT_ID,"managed":[{"target":P.TARGET,"repository":P.ASH,
                "repository_id":P.ASH_ID,"base_sha":BASE,"render":[],"docs_only":True}],
            "changes":[{"id":"ash-docs","kind":"docs","scope":"single","workflow_review":False,
                "targets":[{"target":P.TARGET,"upstream":None,"files":[{"path":"README.md",
                    "before":P.fleet.digest(self.original),"after":P.fleet.digest(self.readme),
                    "asset":"ash-docs/readme.txt"}]}]}],"central_proposals_enabled":False,
            "central_repository_id":M.FACTORY_ID,"central_required_checks":copy.deepcopy(P.CENTRAL_CHECKS)}
        repo={"id":P.ASH_ID,"full_name":P.ASH}
        self.pr={"number":2,"state":"open","draft":False,"changed_files":1,
            "user":{"login":P.BOT,"id":P.BOT_ID,"type":"Bot"},
            "base":{"sha":BASE,"ref":"main","repo":repo},
            "head":{"sha":HEAD,"ref":"factory/rollout-reviewed","repo":repo}}
        self.routes[f"/repos/{P.ASH}/pulls/2"]=self.pr
        for name,rid,sha in ((P.ASH,P.ASH_ID,BASE),(M.FACTORY,M.FACTORY_ID,CENTRAL)):
            self.routes[f"/repos/{name}"]={"id":rid,"full_name":name,"default_branch":"main",
                "archived":False,"disabled":False}
            self.routes[f"/repos/{name}/branches/main"]={"protected":True,"commit":{"sha":sha}}
        self.target_trees={}
        for commit,tree,readme in ((BASE,"e"*40,self.original),(HEAD,"f"*40,self.readme)):
            files={"README.md":readme,P.WORKFLOW:P.rendered_workflow(VERIFIER),"Dockerfile":b"FROM scratch\n"}
            self.target_trees[commit]=self.tree(P.ASH,commit,tree,files)
        self.central_files={p:(ROOT/p).read_bytes() for p in P.TRUSTED_FILES}
        self.central_files.update({"catalog/fleet-rollout.json":json.dumps(self.manifest).encode(),
            "catalog/catalog.json":json.dumps(self.catalog).encode(),
            "catalog/repository-docs/ash.json":json.dumps(self.meta).encode(),
            "catalog/publication-policy.json":b'{"schema":1,"enabled":false,"releases":[]}',
            "fleet-assets/ash-docs/readme.txt":self.readme})
        self.refresh()
        for index,check in enumerate(P.CENTRAL_CHECKS,1):
            context=check["context"]; wid=check["workflow_id"]; path=check["workflow_path"]
            root=f"/repos/{M.FACTORY}/actions/workflows/{wid}"; rid=900+index; jid=800+index
            self.routes[root]={"id":wid,"path":path,"state":"active"}
            self.routes[root+f"/runs?branch=main&head_sha={CENTRAL}&per_page=100"]={
                "total_count":1,"workflow_runs":[{"id":rid,"workflow_id":wid,"path":path,
                    "head_sha":CENTRAL,"head_branch":"main","event":"push","run_number":1,"run_attempt":1,
                    "repository":{"id":M.FACTORY_ID},"head_repository":{"id":M.FACTORY_ID},
                    "status":"completed","conclusion":"success"}]}
            self.routes[f"/repos/{M.FACTORY}/actions/runs/{rid}/attempts/1/jobs?per_page=100"]={
                "total_count":1,"jobs":[{"id":jid,"name":context,"head_sha":CENTRAL,"run_id":rid,
                    "run_attempt":1,"check_run_url":f"https://api.github.com/repos/{M.FACTORY}/check-runs/{jid}",
                    "status":"completed","conclusion":"success"}]}
            self.routes[f"/repos/{M.FACTORY}/check-runs/{jid}"]={"id":jid,"name":context,"head_sha":CENTRAL,
                "status":"completed","conclusion":"success","app":{"id":15368}}

    def tree(self,repo,commit,tree,files):
        entries=[]
        for path,raw in files.items():
            blob=M.blob_sha(raw)
            self.routes[f"/repos/{repo}/git/blobs/{blob}"]={"sha":blob,"size":len(raw),
                "encoding":"base64","content":base64.b64encode(raw).decode()}
            entries.append({"path":path,"sha":blob,"mode":"100644","type":"blob"})
        self.routes[f"/repos/{repo}/git/commits/{commit}"]={"sha":commit,"tree":{"sha":tree}}
        self.routes[f"/repos/{repo}/git/trees/{tree}?recursive=1"]={"sha":tree,"truncated":False,"tree":entries}
        return entries

    def refresh(self):
        self.central_files["catalog/fleet-rollout.json"]=json.dumps(self.manifest).encode()
        self.central_files["catalog/catalog.json"]=json.dumps(self.catalog).encode()
        self.central_files["catalog/repository-docs/ash.json"]=json.dumps(self.meta).encode()
        self.tree(M.FACTORY,CENTRAL,"a"*40,self.central_files)

    def get(self,path):
        return copy.deepcopy(self.routes[path])

    request=get


class AshDocsProofTests(unittest.TestCase):
    def setUp(self):
        self.api=API()
        self.event={"pull_request":copy.deepcopy(self.api.pr)}

    def proof(self):
        return P.verify(self.api,self.event,VERIFIER)

    def hold(self):
        with self.assertRaises((M.Hold,ValueError,KeyError,RuntimeError)):
            self.proof()

    def test_exact_generated_public_docs_only(self):
        result=self.proof()
        self.assertEqual(result["status"],"verified")
        self.assertFalse(result["publishable"])
        self.assertEqual(result["head_sha"],HEAD)
        evidence=json.loads((ROOT/"docs/ash-docs-pilot.json").read_text())
        self.assertFalse(evidence["activation"])
        # The pilot record is historical, not a current renderer golden or
        # an approved asset. Keep its original hashes intact after generator changes.
        self.assertEqual(evidence["rendered_bytes"],4730)
        self.assertEqual(evidence["after_blob"],"67aac870fcc13941ac9bb3f7e65f0fc9267337ab")
        self.assertEqual(evidence["after_sha256"],"sha256:76340fd1513ab8d39d62ba61392978cdee983cf066513fe2265262ed78b05b57")
        self.assertNotEqual(M.blob_sha(self.api.readme),evidence["after_blob"])
        self.assertIn(b"verify_reviewed_worktree || exit 1",self.api.readme)
        self.assertEqual("sha256:"+result["readme_sha256"],P.fleet.digest(self.api.readme))

    def test_unapproved_wrong_base_wrong_asset_or_publish(self):
        for key,value in (("apply_enabled",False),("bot_id",999),("managed",[]),("active_change",None)):
            with self.subTest(key=key):
                self.setUp();self.api.manifest[key]=value;self.api.refresh();self.hold()
        self.setUp();self.api.meta["recipe_commit"]="e"*40;self.api.refresh();self.hold()
        self.setUp();self.api.central_files["fleet-assets/ash-docs/readme.txt"]=b"fake";self.api.refresh();self.hold()
        self.setUp()
        historical=json.loads((ROOT/"docs/ash-docs-pilot.json").read_text())
        self.api.manifest["changes"][0]["targets"][0]["files"][0]["after"]=historical["after_sha256"]
        self.api.refresh();self.hold()
        self.setUp();self.api.central_files["catalog/publication-policy.json"]=b'{"enabled":true,"releases":[{"target":"ash/default","recipe_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}'
        self.api.refresh();self.hold()

    def test_fork_user_draft_and_stale_current_head(self):
        for target,key,value in (("user","login","owner"),("head","ref","user/branch"),("head","sha","e"*40)):
            with self.subTest(key=key):
                self.setUp();self.api.pr[target][key]=value;self.hold()
        self.setUp();self.api.pr["head"]["repo"]["id"]=999;self.hold()
        self.setUp();self.api.pr["draft"]=True;self.hold()
        self.setUp();self.api.routes[f"/repos/{P.ASH}/branches/main"]["commit"]["sha"]=HEAD;self.hold()
        self.setUp();self.api.routes[f"/repos/{M.FACTORY}/branches/main"]["protected"]=False;self.hold()

    def test_untrusted_recipe_tree_and_workflow_rejected(self):
        self.api.target_trees[HEAD].append({"path":"build/evil.sh","sha":"e"*40,"type":"blob","mode":"100644"})
        self.hold()
        self.setUp();next(e for e in self.api.target_trees[HEAD] if e["path"]=="README.md")["mode"]="120000";self.hold()
        self.setUp();next(e for e in self.api.target_trees[BASE] if e["path"]==P.WORKFLOW)["sha"]="e"*40;self.hold()
        self.setUp();self.api.central_files["scripts/recipe-scaffold.py"]=b"fake";self.api.refresh();self.hold()
        self.setUp();self.api.routes[f"/repos/{M.FACTORY}/check-runs/801"]["conclusion"]="neutral";self.hold()

    def test_template_never_checks_out_or_executes_recipe_pr(self):
        yaml=P.rendered_workflow(VERIFIER).decode()
        self.assertIn("repository: hhftechnology/hhf-image-factory",yaml)
        self.assertIn("ref: '"+VERIFIER+"'",yaml)
        self.assertIn("persist-credentials: false",yaml)
        self.assertIn("python3 -I -B scripts/ash-docs-proof.py",yaml)
        self.assertNotIn("secrets.",yaml)
        self.assertNotIn("pull_request_target",yaml)
        self.assertNotIn(": write",yaml)


if __name__=="__main__":
    unittest.main()
