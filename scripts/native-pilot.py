#!/usr/bin/env python3
"""Build and smoke-test the four approved native pilot recipes. Never a release candidate."""
import argparse
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

spec=importlib.util.spec_from_file_location("promotion",Path(__file__).with_name("promotion-rehearsal.py"))
promotion=importlib.util.module_from_spec(spec)
spec.loader.exec_module(promotion)
need=promotion.need
PILOTS={
    "distroless":("5cf3bdbfd0ecafbcaca005214c7de0779f352128","Dockerfile"),
    "go":("3fc13f2e2ed1dd4909dfdee475e127c2949d070f","Dockerfile"),
    "caddy":("5fabe5be5f8ed22a918dae5c59b9ae8a4f3db866","arch.dockerfile"),
    "node":("facb7cc29b26438b612e36e88fe8f121db715ac9","arch.dockerfile"),
}
NATIVE={"linux/amd64":("x86_64","X64"),"linux/arm64":("aarch64","ARM64")}
OWNER="hhftechnology"
LOCAL="hhf-native-pilot"
MAX_LOG=32*1024*1024

def run(*args,cwd=None,env=None,log=None,timeout=90):
    if env is None:
        env={key:os.environ[key] for key in ("PATH","HOME","LANG","LC_ALL","TMPDIR") if key in os.environ}
    if log is not None:
        try:
            with log.open("x",encoding="utf-8") as stream:
                subprocess.run(args,cwd=cwd,env=env,stdout=stream,stderr=subprocess.STDOUT,check=True,timeout=timeout)
        finally:
            if log.exists() and log.stat().st_size>MAX_LOG:
                with log.open("r+b") as stream:
                    stream.truncate(MAX_LOG)
                raise ValueError("pilot log exceeds evidence limit")
        return ""
    result=subprocess.run(args,cwd=cwd,env=env,text=True,capture_output=True,check=True,timeout=timeout)
    return result.stdout.strip()

def native_proof(arch, builder, host=None, runner=None, executor=run):
    need(arch in NATIVE,"only approved native platforms are permitted")
    need(isinstance(builder,str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}",builder),"invalid local builder name")
    machine, runner_arch=NATIVE[arch]
    host=host or platform.machine()
    runner=runner or os.environ.get("RUNNER_ARCH")
    need(host==machine and runner==runner_arch,"host/runner is not requested native architecture")
    need(os.environ.get("DOCKER_HOST","") in {"","unix:///var/run/docker.sock"}
         and os.environ.get("DOCKER_CONTEXT","") in {"","default"},"unexpected Docker endpoint override")
    context=executor("docker","context","show")
    need(context=="default","pilot requires local default Docker context")
    endpoint=executor("docker","context","inspect","default","--format","{{.Endpoints.docker.Host}}")
    need(endpoint=="unix:///var/run/docker.sock","pilot requires local Docker socket")
    info=executor("docker","info","--format","{{.OSType}}/{{.Architecture}}")
    need(info=="linux/"+machine,"Docker daemon is not requested native architecture")
    description=executor("docker","buildx","inspect",builder)
    # Buildx can render the verified default context as its exact socket URI.
    need(re.search(r"(?m)^Driver:\s+docker-container\s*$",description)
         and re.findall(r"(?m)^Endpoint:\s*(\S+)\s*$",description) in (["default"],[endpoint])
         and re.findall(r"(?m)^Status:\s*(\S+)\s*$",description)==["running"],"builder is not one local running Docker node")
    platforms=re.findall(r"(?m)^Platforms:\s*(.+)$",description)
    need(len(platforms)==1 and arch in {p.strip().rstrip("*") for p in platforms[0].split(",")},
         "builder lacks native platform")
    return {"requested":arch,"host":host,"runner_arch":runner,"daemon":info,
            "endpoint":endpoint,"builder":builder,"native":True}

def fetch(name,path,executor=run):
    sha,dockerfile=PILOTS[name]
    url=f"https://github.com/{OWNER}/hhf-image-{name}.git"
    # Anonymous immutable fetch. Do not inherit Git credentials or run any external workflow.
    env={key:os.environ[key] for key in ("PATH","HOME","LANG","LC_ALL","TMPDIR") if key in os.environ}
    env.update({"GIT_TERMINAL_PROMPT":"0","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
                "GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"credential.helper","GIT_CONFIG_VALUE_0":""})
    path.mkdir()
    executor("git","init","--quiet",cwd=path,env=env)
    executor("git","-c","protocol.file.allow=never","fetch","--depth=1","--no-tags",url,sha,
             cwd=path,env=env,timeout=300)
    executor("git","-c","core.hooksPath=/dev/null","checkout","--detach","FETCH_HEAD",cwd=path,env=env)
    need(executor("git","rev-parse","HEAD",cwd=path,env=env)==sha,"pilot recipe commit differs")
    need(not executor("git","status","--porcelain","--untracked-files=all",cwd=path,env=env),"pilot checkout not clean")
    for file in (dockerfile,"tests/smoke.sh"):
        target=(path/file)
        need(target.is_file() and not target.is_symlink() and target.resolve().is_relative_to(path.resolve()),
             "reviewed recipe file missing")
    return {"repository":f"{OWNER}/hhf-image-{name}","sha":sha,"dockerfile":dockerfile}

def inspect(tag,arch,recipe,executor=run):
    data=json.loads(executor("docker","image","inspect",tag))
    need(isinstance(data,list) and len(data)==1,"image inspection unclear")
    image=data[0]
    layers=image.get("RootFS",{}).get("Layers")
    labels=image.get("Config",{}).get("Labels",{})
    need(image.get("Os")=="linux" and image.get("Architecture")==arch.split("/")[1]
         and re.fullmatch(promotion.DIGEST,image.get("Id","")) and isinstance(layers,list) and layers
         and all(re.fullmatch(promotion.DIGEST,layer) for layer in layers)
         and labels.get("org.opencontainers.image.revision")==recipe["sha"]
         and labels.get("org.opencontainers.image.source")=="https://github.com/"+recipe["repository"],
         "candidate image native platform or recipe identity differs")
    return {"image_id":image["Id"],"layers":layers}

def make_context(work,name,tag,record,arch,executor=run):
    archive=work/(name+".tar")
    executor("docker","save","--output",str(archive),tag,timeout=600)
    digest=promotion.file_hash(archive)
    layout=work/(name+"-oci")
    (layout/"blobs"/"sha256").mkdir(parents=True)
    candidate={"archive_sha256":digest,"image_id":record["image_id"],
               "recipe_sha":record["recipe"]["sha"],"recipe_repository":record["recipe"]["repository"]}
    descriptor=promotion.convert_archive(archive,candidate,arch,layout)
    (layout/"index.json").write_bytes(promotion.json_bytes({"schemaVersion":2,
        "mediaType":promotion.OCI+"index.v1+json","manifests":[descriptor]}))
    (layout/"oci-layout").write_bytes(promotion.json_bytes({"imageLayoutVersion":"1.0.0"}))
    need(promotion.file_hash(archive)==digest,"foundation archive changed")
    index="sha256:"+promotion.file_hash(layout/"index.json")
    target=name+"/native-pilot"
    receipt={"schema":1,"publishable":False,"target":target,"recipe_commit":record["recipe"]["sha"],
             "index_sha256":index,"platforms":[{"platform":arch,"tested_config":record["image_id"],
                                                "manifest":descriptor["digest"]}]}
    (layout/"promotion-receipt.json").write_bytes(promotion.json_bytes(receipt)+b"\n")
    return {"archive":archive,"archive_sha256":digest,"manifest":descriptor["digest"],
            "layout":layout,"target":target,"recipe_sha":record["recipe"]["sha"],"index_sha256":index,
            "uri":"oci-layout://"+layout.resolve().as_posix()+"@"+descriptor["digest"]}

def verify_context(context,arch):
    need(promotion.file_hash(context["archive"])==context["archive_sha256"],"exact foundation archive changed")
    uri=promotion.dependency_context(context["layout"],context["target"],context["recipe_sha"],context["index_sha256"],arch)
    need(uri==context["uri"],"exact OCI named context differs")

def build_command(name, recipe, path, tag, arch, builder, contexts):
    cmd=["docker","buildx","build","--builder",builder,"--platform",arch,"--file",str(path/recipe["dockerfile"]),
         "--load","--provenance=false","--sbom=false","--tag",tag,
         "--label","org.opencontainers.image.revision="+recipe["sha"],
         "--label","org.opencontainers.image.source=https://github.com/"+recipe["repository"]]
    if name in {"caddy","node"}:
        need(set(contexts)=={"distroless","go"},"both exact local foundation contexts are required")
        cmd += ["--build-context","hhf_pilot_distroless="+contexts["distroless"]["uri"],
                "--build-context","hhf_pilot_go="+contexts["go"]["uri"],
                "--build-arg","BASE_IMAGE=hhf_pilot_distroless","--build-arg","GO_IMAGE=hhf_pilot_go"]
    return cmd+[str(path)]

def acceptance(arch,builder,output,executor=run,context_maker=make_context,fetcher=fetch,proof=native_proof,context_checker=verify_context):
    need(arch in NATIVE,"unsupported platform")
    need(not output.exists() and output.parent.is_dir(),"pilot evidence output must be new")
    output.mkdir()
    result={"schema":1,"purpose":"native-pilot-acceptance","publishable":False,"platform":arch,
            "status":"failed","pilots":[]}
    tags={}
    unique=uuid.uuid4().hex
    try:
        result["native_proof"]=proof(arch,builder,executor=executor)
        with tempfile.TemporaryDirectory(prefix="hhf-native-pilot-",dir=output.parent) as directory:
            work=Path(directory)
            contexts={}
            records={}
            for name in PILOTS:
                path=work/name
                recipe=fetcher(name,path,executor=executor)
                need(recipe["sha"]==PILOTS[name][0] and recipe["repository"]==f"{OWNER}/hhf-image-{name}",
                     "pilot recipe plan changed")
                tag=f"{LOCAL}/{name}:{unique}"
                # Unique tags are owned solely by this runner; never use registry tags.
                if name in {"caddy","node"}:
                    for context in contexts.values():
                        context_checker(context,arch)
                cmd=build_command(name,recipe,path,tag,arch,builder,contexts)
                executor(*cmd,log=output/(name+"-build.log"),timeout=2700)
                identity=inspect(tag,arch,recipe,executor)
                tags[tag]=identity["image_id"]
                row={"name":name,"recipe":recipe,**identity,"smoke_passed":False}
                records[name]=row
                result["pilots"].append(row)
                if name in {"caddy","node"}:
                    base=records["distroless"]["layers"]
                    need(identity["layers"][:len(base)]==base and len(identity["layers"])>len(base),
                         "runtime image did not derive from exact tested distroless layers")
                    for context in contexts.values():
                        context_checker(context,arch)
                    row["foundation_manifests"]={n:c["manifest"] for n,c in contexts.items()}
                # Execute the exact reviewed smoke script; it may be intentionally quiet.
                executor("bash","tests/smoke.sh",tag,cwd=path,log=output/(name+"-smoke.log"),timeout=900)
                need(inspect(tag,arch,recipe,executor)==identity,"image identity changed during smoke")
                row["smoke_passed"]=True
                if name in {"distroless","go"}:
                    context=context_maker(work,name,tag,row,arch,executor=executor)
                    context_checker(context,arch)
                    contexts[name]=context
                    row["tested_archive_sha256"]=context["archive_sha256"]
                    row["foundation_manifest"]=context["manifest"]
            need(len(records)==len(PILOTS) and all(r["smoke_passed"] for r in records.values()),"pilot incomplete")
        result["status"]="native-pilot-pass"
    except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as error:
        # No success if an image build/test, local named context, or native proof fails.
        result["error"]=str(error)
    finally:
        # Remove only the exact uniquely tagged images that this run successfully inspected.
        cleanup_errors=[]
        for tag,expected in reversed(list(tags.items())):
            try:
                current=executor("docker","image","inspect",tag,"--format","{{.Id}}")
                need(current==expected,"cleanup tag identity differs")
                executor("docker","image","rm",tag)
            except (OSError,ValueError,subprocess.SubprocessError) as error:
                cleanup_errors.append(str(error))
        if cleanup_errors:
            result["status"]="failed"
            result["cleanup_errors"]=cleanup_errors
        (output/"native-pilot-receipt.json").write_bytes(promotion.json_bytes(result)+b"\n")
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform",required=True,choices=tuple(NATIVE))
    parser.add_argument("--builder",required=True)
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    need(os.environ.get("GITHUB_REPOSITORY")=="hhftechnology/hhf-image-factory"
         and os.environ.get("GITHUB_REF")=="refs/heads/main" and os.environ.get("GITHUB_ACTIONS")=="true",
         "native pilot dispatch requires central main")
    result=acceptance(args.platform,args.builder,args.output.resolve())
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="native-pilot-pass" else 1

if __name__=="__main__":
    try:
        sys.exit(main())
    except (ValueError,OSError,TypeError,KeyError) as error:
        print(f"Native pilot refused: {error}",file=sys.stderr)
        sys.exit(1)
