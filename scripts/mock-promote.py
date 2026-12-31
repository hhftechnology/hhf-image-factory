#!/usr/bin/env python3
"""Collision-safe promotion state machine, executable only against local mock registries."""
import argparse
import fcntl
import importlib.util
import json
import re
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

spec=importlib.util.spec_from_file_location("rescan",Path(__file__).with_name("independent-rescan.py"))
rescan=importlib.util.module_from_spec(spec)
spec.loader.exec_module(rescan)
promotion, plan, need=rescan.promotion,rescan.plan,rescan.need
REGISTRIES=("ghcr.io","docker.io")
POLICY="hhf-local-mock-registry-v1"

class Hold(ValueError):
    pass

def hold(condition, message):
    if not condition:
        raise Hold(message)

def request(entry, receipt, tag, aliases):
    version=entry["build_args"]["APP_VERSION"]
    hold(re.fullmatch(re.escape(version)+r"-hhf\.[1-9][0-9]{0,8}",tag) is not None,
         "immutable tag is not the approved version with HHF revision")
    slug=entry["id"].split("/")[0]
    hold(entry["repository"] == "hhftechnology/hhf-image-" + slug, "distribution aliases are source-only")
    permitted={"stable",version.split(".")[0],".".join(version.split(".")[:2])}
    hold(set(aliases)<=permitted and tag not in aliases,"unapproved alias")
    for value in aliases.values():
        hold(value is None or re.fullmatch(promotion.DIGEST,value), "invalid prior alias digest")
    hold(receipt.get("publishable") is False and receipt.get("target")==entry["id"]
         and receipt.get("recipe_sha")==entry["sha"] and re.fullmatch(promotion.DIGEST,receipt["index_sha256"]),
         "candidate receipt differs")
    return {"target":entry["id"],"recipe_sha":entry["sha"],"index_sha256":receipt["index_sha256"],
            "tag":tag,"aliases":dict(sorted(aliases.items())),
            "registries":[f"{registry}/hhftechnology/{slug}" for registry in REGISTRIES],
            "publishable":False,"mode":"local-mock-only"}

def reconcile(backends, release, layout, entry, apply):
    """All immutable tags verified before touching aliases. Compensate partial alias CAS."""
    digest=release["index_sha256"]
    tag=release["tag"]
    summary={"schema":1,"publishable":False,"request":release,"status":"planned",
             "immutable_verified":[],"alias_updates":[],"rollback":[]}
    performed=[]
    uncertain=False
    try:
        hold(tuple(x.name for x in backends)==tuple(release["registries"]),"registry identity differs")
        # Auth/namespace proof and both collision checks happen before writes.
        for backend in backends:
            backend.preflight()
            found=backend.read(tag,"immutable")
            hold(found is None or found==digest,f"immutable tag collision: {backend.name}")
            if found==digest:
                backend.verify(tag,digest,entry,"immutable")
            for alias, previous in release["aliases"].items():
                current=backend.read(alias,"alias")
                hold(current==previous or current==digest,f"alias drift: {backend.name}/{alias}")
                if current is not None:
                    backend.verify(alias,current,entry if current==digest else None,"alias",release["target"])
        if not apply:
            return summary
        for backend in backends:
            existing=backend.read(tag,"immutable")
            if existing is None:
                backend.immutable_create(tag,digest,layout,entry)
            else:
                hold(existing==digest,f"immutable tag collision: {backend.name}")
            backend.verify(tag,digest,entry,"immutable")
            summary["immutable_verified"].append(backend.name)
        # Re-read both after primary and mirror, independent of acknowledgments.
        for backend in backends:
            backend.verify(tag,digest,entry,"immutable")
        # Alias CAS is strictly after both complete. Mid-stage failure is not atomic across registries.
        for alias, previous in release["aliases"].items():
            for backend in backends:
                current=backend.read(alias,"alias")
                if current==digest:
                    backend.verify(alias,digest,entry,"alias",release["target"])
                    continue
                hold(current==previous,f"alias drift: {backend.name}/{alias}")
                # Record ownership only after a successful CAS. A failed CAS with
                # changed state is ambiguous; do not compensate another actor.
                try:
                    backend.alias_cas(alias,previous,digest)
                except (Hold, ValueError, OSError):
                    try:
                        uncertain = backend.read(alias,"alias") != previous
                    except (Hold, ValueError, OSError):
                        uncertain = True
                    raise
                performed.append((backend,alias,previous))
                backend.verify(alias,digest,entry,"alias",release["target"])
                summary["alias_updates"].append({"registry":backend.name,"alias":alias,"from":previous,"to":digest})
        for backend in backends:
            for alias in release["aliases"]:
                backend.verify(alias,digest,entry,"alias",release["target"])
        summary["status"]="verified-mock"
    except (Hold, ValueError, OSError) as error:
        summary["status"]="hold-partial-alias-manual-reconcile" if uncertain else "hold"
        summary["error"]=str(error)
        # Compensate only a write from this attempt, conditional on unchanged desired digest.
        for backend,alias,previous in reversed(performed):
            try:
                current=backend.read(alias,"alias")
                if current==digest:
                    backend.alias_cas(alias,digest,previous)
                elif current!=previous:
                    raise Hold("alias changed concurrently")
                if previous is not None:
                    backend.verify(alias,previous,None,"alias",release["target"])
                else:
                    hold(backend.read(alias,"alias") is None,"alias rollback did not remove newly created mock alias")
                summary["rollback"].append({"registry":backend.name,"alias":alias,"restored":previous})
            except (Hold, ValueError, OSError) as rollback_error:
                summary["status"]="hold-partial-alias-manual-reconcile"
                summary["rollback"].append({"registry":backend.name,"alias":alias,"error":str(rollback_error)})
        # No immutable tag is removed or overwritten in compensation.
    return summary

class DiskRegistry:
    """Mock registry with local atomic state, not a network registry client."""
    def __init__(self, root, name):
        self.root=root
        self.name=name
        self.state_path=root/"state.json"

    def state(self):
        state=promotion.read_json(self.state_path)
        hold(state.get("policy")==POLICY and state.get("name")==self.name
             and state.get("namespace")=="factory-owned" and state.get("atomic_immutable") is True,
             f"namespace/immutability not proved: {self.name}")
        return state

    def preflight(self):
        self.state()

    def save(self,state):
        with tempfile.NamedTemporaryFile(dir=self.root,delete=False) as handle:
            temp=Path(handle.name)
            handle.write(promotion.json_bytes(state)+b"\n")
        temp.replace(self.state_path)

    def read(self,tag,expected_kind=None):
        # Missing tag is unambiguous only because the local mock state is authenticated by its marker/lock.
        value=self.state()["tags"].get(tag)
        hold(value is None or (isinstance(value,dict) and value.get("kind") in {"immutable","alias"}
             and re.fullmatch(promotion.DIGEST,value.get("digest",""))),f"ambiguous tag response: {self.name}")
        hold(value is None or expected_kind is None or value["kind"] == expected_kind,
             f"tag kind differs: {self.name}/{tag}")
        return None if value is None else value["digest"]

    def object_path(self,digest):
        hold(re.fullmatch(promotion.DIGEST,digest),"invalid object digest")
        return self.root/"objects"/digest[7:]

    def verify(self,tag,digest,entry,kind=None,prior_target=None):
        hold(self.read(tag,kind)==digest,f"registry readback digest differs: {self.name}/{tag}")
        self.verify_object(digest,entry,prior_target)

    def verify_object(self,digest,entry,prior_target=None):
        path=self.object_path(digest)
        receipt=promotion.read_json(path/"promotion-receipt.json")
        hold("sha256:"+promotion.file_hash(path/"index.json")==digest
             and receipt.get("index_sha256")==digest and receipt.get("publishable") is False,
             f"registry index readback differs: {self.name}")
        target = receipt.get("target")
        recipe = receipt.get("recipe_commit")
        rows = receipt.get("platforms")
        hold(receipt.get("schema")==1 and isinstance(target,str)
             and re.fullmatch(plan.SLUG + "/" + plan.SLUG,target)
             and isinstance(recipe,str) and re.fullmatch(plan.SHA,recipe)
             and isinstance(rows,list) and 0<len(rows)<=len(plan.RUNNERS),
             "registry receipt lacks exact target, recipe or platform identity")
        platforms = [r["platform"] for r in rows]
        hold(len(set(platforms))==len(platforms) and all(p in plan.RUNNERS for p in platforms),
             "registry receipt has invalid or duplicate platform")
        index=promotion.read_json(path/"index.json")
        index_platforms=[]
        for descriptor in index["manifests"]:
            p=descriptor["platform"]
            index_platforms.append(p["os"]+"/"+p["architecture"]+("/"+p["variant"] if "variant" in p else ""))
        hold(sorted(index_platforms)==sorted(platforms),"registry index/receipt platform set differs")
        if prior_target is not None:
            hold(target==prior_target,"prior alias belongs to another target")
        if entry is not None:
            hold(target==entry["id"] and recipe==entry["sha"]
                 and sorted(platforms)==sorted(entry["platforms"]),
                 "registry platform or identity differs")
        # Verify exact manifests, configs and layer bytes even when reusing an older verified alias.
        for row in receipt["platforms"]:
            promotion.dependency_context(path,receipt["target"],receipt["recipe_commit"],digest,row["platform"])

    def immutable_create(self,tag,digest,layout,entry):
        state=self.state()
        hold(tag not in state["tags"],f"immutable tag already exists: {self.name}/{tag}")
        dest=self.object_path(digest)
        if not dest.exists():
            stage=Path(tempfile.mkdtemp(dir=dest.parent,prefix=".object-"))
            try:
                (stage/"blobs"/"sha256").mkdir(parents=True)
                for file in ("index.json","oci-layout","promotion-receipt.json"):
                    promotion.file_hash(layout/file)
                    shutil.copyfile(layout/file,stage/file)
                receipt=promotion.read_json(stage/"promotion-receipt.json")
                index=promotion.read_json(stage/"index.json")
                for descriptor in index["manifests"]:
                    platform=descriptor["platform"]
                    key=platform["os"]+"/"+platform["architecture"]+("/"+platform["variant"] if "variant" in platform else "")
                    promotion.dependency_context(layout,entry["id"],entry["sha"],digest,key)
                    manifest=promotion.read_json(layout/"blobs"/"sha256"/descriptor["digest"][7:])
                    for blob in [descriptor,manifest["config"],*manifest["layers"]]:
                        value=blob["digest"]
                        src=layout/"blobs"/"sha256"/value[7:]
                        hold("sha256:"+promotion.file_hash(src)==value,"candidate blob differs before mock copy")
                        shutil.copyfile(src,stage/"blobs"/"sha256"/value[7:])
                hold(receipt["index_sha256"]==digest,"candidate index differs")
                stage.rename(dest)
            finally:
                if stage.exists():
                    shutil.rmtree(stage)
        self.verify_object(digest,entry)
        # State changes only after complete object copy/readback; immutable tags never replaced.
        state["tags"][tag]={"kind":"immutable","digest":digest}
        self.save(state)
        self.verify(tag,digest,entry,"immutable")

    def alias_cas(self,alias,expected,value):
        state=self.state()
        current=state["tags"].get(alias)
        hold(current is None or current.get("kind")=="alias","cannot modify immutable tag as alias")
        hold((current["digest"] if current else None)==expected,"alias compare-and-swap failed")
        if value is None:
            state["tags"].pop(alias,None)
        else:
            hold(self.object_path(value).is_dir(),"alias destination missing")
            state["tags"][alias]={"kind":"alias","digest":value}
        self.save(state)

def initialize(root,release):
    hold(not root.exists() and root.parent.is_dir(),"new mock root required")
    root.mkdir()
    (root/"receipts").mkdir()
    (root/"MOCK-REGISTRIES").write_text(POLICY+"\n",encoding="ascii")
    for domain, name in zip(REGISTRIES,release["registries"]):
        folder=root/domain
        (folder/"objects").mkdir(parents=True)
        (folder/"state.json").write_bytes(promotion.json_bytes({"policy":POLICY,"name":name,
                                         "namespace":"factory-owned","atomic_immutable":True,"tags":{}})+b"\n")

def run_mock(root,release,layout,entry,apply):
    marker=root/"MOCK-REGISTRIES"
    hold(root.is_dir() and not root.is_symlink() and marker.is_file() and not marker.is_symlink()
         and marker.read_text(encoding="ascii")==POLICY+"\n","refusing non-mock registry root")
    for folder in [root/"receipts",*(root/domain for domain in REGISTRIES),
                   *(root/domain/"objects" for domain in REGISTRIES)]:
        hold(folder.is_dir() and not folder.is_symlink(),"invalid mock registry directory")
    lock_path=root/"rehearsal.lock"
    hold(not lock_path.is_symlink(),"invalid mock registry lock")
    with lock_path.open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        backends=[DiskRegistry(root/domain,name) for domain,name in zip(REGISTRIES,release["registries"])]
        result=reconcile(backends,release,layout,entry,apply)
        path=root/"receipts"/(uuid.uuid4().hex+".json")
        with path.open("xb") as output:
            output.write(promotion.json_bytes(result)+b"\n")
        return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",required=True)
    parser.add_argument("--sha",required=True)
    parser.add_argument("--tag",required=True)
    parser.add_argument("--bundle",required=True,type=Path)
    parser.add_argument("--rescan",required=True,type=Path)
    parser.add_argument("--mock-root",required=True,type=Path)
    parser.add_argument("--aliases",type=Path,help="JSON object alias -> previous digest or null, rehearsal only")
    parser.add_argument("--initialize",action="store_true")
    parser.add_argument("--apply",action="store_true",help="Apply to local mock only, never a live registry")
    opts=parser.parse_args()
    entry=plan.select(opts.target,opts.sha)
    plan.verify_catalog(entry)
    receipt=rescan.verify_rescan(opts.bundle.resolve(),entry,opts.rescan.resolve(),datetime.now(timezone.utc))
    aliases=promotion.read_json(opts.aliases) if opts.aliases else {}
    need(isinstance(aliases,dict),"invalid alias map")
    release=request(entry,receipt,opts.tag,aliases)
    if opts.initialize:
        initialize(opts.mock_root,release)
    result=run_mock(opts.mock_root,release,opts.bundle/"oci",entry,opts.apply)
    print(json.dumps(result,indent=2))
    return 1 if result["status"].startswith("hold") else 0

if __name__=="__main__":
    try:
        sys.exit(main())
    except (ValueError,OSError,KeyError,TypeError,AttributeError) as error:
        print(f"Mock promotion refused: {error}",file=sys.stderr)
        sys.exit(1)
