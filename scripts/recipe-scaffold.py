#!/usr/bin/env python3
"""Render reviewed recipe metadata into deterministic, non-publishing repo files."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
OWNER = "hhftechnology"
PLATFORMS = {"linux/amd64", "linux/arm64", "linux/arm/v7"}
ARTIFACTS = {"source-built", "official-artifact-derived", "official-base-derived"}
FILES = ("README.md", ".gitignore", ".gitattributes", ".dockerignore", "compose.yml")
SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"
COMMIT = r"[a-f0-9]{40}"
ENV = r"[A-Z_][A-Z0-9_]{0,63}"
VERSION = r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,127}"
MAX_METADATA = 1024 * 1024

spec = importlib.util.spec_from_file_location("released_rescan", Path(__file__).with_name("released-rescan.py"))
rescan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rescan)
need, fields, match = rescan.need, rescan.fields, rescan.match


def plain(value, limit=400):
    need(isinstance(value, str) and 0 < len(value) <= limit and value == value.strip()
         and value.isprintable(), "expected bounded single-line text")
    return value


def md(value):
    # Never allow metadata to introduce links, markup, headings, tables or HTML.
    return re.sub(r"([\\`*_{}\[\]()<>#+\-.!|&])", r"\\\1", value)


def safe_url(value):
    plain(value, 1024)
    u = urlsplit(value)
    need(u.scheme == "https" and u.netloc and u.hostname == u.netloc
         and not u.query and not u.fragment
         and re.fullmatch(r"[a-z0-9.-]+", u.netloc)
         and re.fullmatch(r"/[a-zA-Z0-9._/~%+\-]+", u.path)
         and all(segment not in (".", "..") for segment in u.path.split("/")),
         "expected simple HTTPS provenance/evidence URL")
    return value


def path(value):
    need(match(value, r"/[a-zA-Z0-9._/-]+", 200)
         and all(p not in ("", ".", "..") for p in value[1:].split("/")),
         "invalid absolute container path")
    need(not (value == "/proc" or value.startswith("/proc/") or
              value == "/sys" or value.startswith("/sys/") or
              value == "/dev" or value.startswith("/dev/") or
              value == "/run/docker.sock" or value == "/var/run/docker.sock"),
         "unsafe container path")
    return value


def tmpfs(value):
    plain(value, 240)
    dest, _, opts = value.partition(":")
    path(dest)
    if opts:
        keys = []
        for option in opts.split(","):
            name, sep, val = option.partition("=")
            need(sep == "=" and name in {"uid", "gid", "mode"} and
                 ((name == "mode" and match(val, r"(?:[01][0-7]{3}|[0-7]{3})")) or
                  (name in {"uid", "gid"} and match(val, r"[1-9][0-9]{0,5}"))),
                 "unsafe tmpfs option")
            keys.append(name)
        unique(keys)
    return dest


def seq(value, limit=40):
    need(isinstance(value, list) and len(value) <= limit, "expected bounded list")
    return value


def unique(values):
    need(len(values) == len(set(values)), "duplicate metadata entries")


def port(value):
    need(type(value) is int and 1 <= value <= 65535, "invalid port")
    return value


def protocol(value):
    need(value in ("tcp", "udp"), "invalid transport protocol")
    return value


def env_name(value):
    need(match(value, ENV, 64), "invalid environment name")
    return value


def protected_licenses(meta):
    """Allow literal, portable LICENSES filenames and exact reviewed content hashes only."""
    entries = seq(meta.get("preserve_license_paths", []), 16)
    names = []
    for entry in entries:
        fields(entry, {"path", "sha256"}, "invalid protected license entry")
        name = entry["path"]
        need(match(name, r"LICENSES/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?", 137)
             and ".." not in name, "invalid literal LICENSES path")
        filename = name.split("/")[1]
        need(filename.split(".")[0].upper() not in
             {"CON", "PRN", "AUX", "NUL", *("COM" + str(i) for i in range(1, 10)),
              *("LPT" + str(i) for i in range(1, 10))}, "nonportable protected license filename")
        need(match(entry["sha256"], rescan.DIGEST), "protected license requires exact SHA256")
        names.append(name.casefold())
    unique(names)
    return sorted(entries, key=lambda entry: entry["path"])


def verify_protected_licenses(meta, recipe_root):
    """Verify protected license bytes from a local recipe checkout, never write them."""
    need(recipe_root.is_dir() and not recipe_root.is_symlink() and recipe_root.resolve() == recipe_root.absolute(),
         "recipe root must be an existing canonical nonsymlink directory")
    verified = {}
    for entry in protected_licenses(meta):
        target = recipe_root / entry["path"]
        need(target.is_file() and not target.is_symlink() and target.resolve() == target.absolute(),
             "missing or unsafe protected license file")
        actual = "sha256:" + hashlib.sha256(rescan.read_bytes(target, 4 * 1024 * 1024)).hexdigest()
        need(actual == entry["sha256"], "protected license byte hash differs: " + entry["path"])
        verified[entry["path"]] = actual
    return verified


def validate(meta, catalog):
    required = {"schema", "slug", "title", "description", "kind", "source", "variants",
                "recipe_commit", "license", "evidence", "runtime", "compose",
                "compose_reason", "dockerignore_extra"}
    optional = {"attributes_profile", "preserve_license_paths"}
    need(isinstance(meta, dict) and required <= set(meta) <= required | optional,
         "invalid recipe docs fields")
    protected_licenses(meta)
    need(meta.get("attributes_profile", "standard") in ("standard", "preserve-baseline-bytes"),
         "invalid reviewed attributes profile")
    need(type(meta["schema"]) is int and meta["schema"] == 1
         and match(meta["slug"], SLUG, 63) and match(meta["recipe_commit"], COMMIT),
         "invalid recipe metadata identity")
    names = rescan.distribution_names(catalog)
    image = [image for image in catalog["images"] if image["slug"] == meta["slug"]]
    need(len(image) == 1, "recipe missing or duplicated in authoritative catalog")
    image = image[0]
    plain(meta["title"], 80)
    plain(meta["description"], 600)
    need(meta["kind"] in {"service", "base", "tool"}, "invalid workload kind")
    source_fields = {"url", "revision", "digest", "artifact", "archives"}
    src = meta["source"]
    need(isinstance(src, dict) and set(src) in (source_fields, source_fields | {"source_archive"}),
         "invalid source fields")
    safe_url(src["url"])
    need((src["revision"] is None or match(src["revision"], COMMIT))
         and (src["digest"] is None or match(src["digest"], rescan.DIGEST))
         and (src["revision"] is not None or src["digest"] is not None),
         "source identity must be exact")
    need(src["artifact"] in ARTIFACTS, "unknown source artifact kind")
    source_archive = src.get("source_archive")
    if "source_archive" in src:
        fields(source_archive, {"url", "digest"}, "invalid source archive metadata")
        need(src["revision"] is not None and src["url"].startswith("https://github.com/")
             and safe_url(source_archive["url"]) ==
             "https://codeload.github.com/" + src["url"].removeprefix("https://github.com/") + "/tar.gz/" + src["revision"]
             and match(source_archive["digest"], rescan.DIGEST), "source archive must identify exact official revision")
    archive_platforms = []
    for archive in seq(src["archives"], 3):
        fields(archive, {"platform", "url", "digest"}, "invalid source archive fields")
        need(archive["platform"] in PLATFORMS and match(archive["digest"], rescan.DIGEST),
             "invalid source archive identity")
        need(safe_url(archive["url"]).startswith(src["url"] + "/releases/download/"),
             "archive URL differs from official source release")
        archive_platforms.append(archive["platform"])
    unique(archive_platforms)
    known = {v["variant"]: v for v in image.get("targets", [])}
    variants = {}
    for v in seq(meta["variants"], 20):
        fields(v, {"name", "dockerfile", "version", "platforms", "dependencies"}, "invalid variant fields")
        need(match(v["name"], SLUG, 63) and v["name"] not in variants and v["name"] in known,
             "unknown or duplicate variant")
        target = known[v["name"]]
        need(v["dockerfile"] in ("Dockerfile", "arch.dockerfile") and match(v["version"], VERSION),
             "invalid variant Dockerfile or version")
        need(set(seq(v["platforms"], 3)) <= PLATFORMS and len(v["platforms"]) > 0
             and set(v["platforms"]) == set(target.get("platforms", [])), "platforms differ from reviewed catalog")
        unique(v["platforms"])
        need(all(rescan.target_id(d) for d in seq(v["dependencies"])) and
             set(v["dependencies"]) == set(target.get("dependencies", [])), "dependencies differ from reviewed catalog")
        unique(v["dependencies"])
        need(target["recipe_repository"] == f"{OWNER}/hhf-image-{names[meta['slug']]}",
             "catalog recipe repository mismatch")
        # Stage metadata may precede a version pin, but may not contradict one.
        need(not target.get("version") or target["version"] == v["version"], "version differs from catalog")
        need(not target.get("recipe_commit") or target["recipe_commit"] == meta["recipe_commit"],
             "recipe commit differs from catalog")
        need(not target.get("source_commit") or target["source_commit"] == src["revision"],
             "source commit differs from catalog")
        if source_archive is not None:
            need(target.get("source_sha256") == source_archive["digest"],
                 "source archive digest differs from reviewed catalog")
        variants[v["name"]] = v
    need(variants and set(variants) == set(known), "all catalog variants must be represented")
    variant_platforms = {p for v in variants.values() for p in v["platforms"]}
    need(not archive_platforms or set(archive_platforms) == variant_platforms,
         "archive pins must cover every declared platform")
    need(src["artifact"] == "source-built" or src["digest"] or archive_platforms,
         "artifact-derived recipe requires an exact artifact digest or per-platform archive pins")
    plain(meta["license"], 1200)
    for e in seq(meta["evidence"], 30):
        fields(e, {"label", "url", "status", "scope"}, "invalid evidence fields")
        plain(e["label"], 120)
        if e["url"] is not None:
            safe_url(e["url"])
        need(e["status"] in {"pass", "pending", "hold"}, "invalid evidence status")
        plain(e["scope"], 600)
    rt = meta["runtime"]
    fields(rt, {"ports", "volumes", "environment", "notes"}, "invalid runtime fields")
    ports = []
    for p in seq(rt["ports"]):
        fields(p, {"container", "protocol", "purpose"}, "invalid runtime port fields")
        ports.append((port(p["container"]), protocol(p["protocol"])))
        plain(p["purpose"])
    unique(ports)
    volumes = []
    for v in seq(rt["volumes"]):
        fields(v, {"path", "purpose"}, "invalid runtime volume fields")
        volumes.append(path(v["path"]))
        plain(v["purpose"])
    unique(volumes)
    environment = []
    for e in seq(rt["environment"]):
        fields(e, {"name", "description", "required"}, "invalid runtime env fields")
        environment.append(env_name(e["name"]))
        plain(e["description"])
        need(type(e["required"]) is bool, "invalid required flag")
    unique(environment)
    for note in seq(rt["notes"]):
        plain(note, 600)
    plain(meta["compose_reason"], 600)
    c = meta["compose"]
    if c is not None:
        need(meta["kind"] == "service", "compose is only for reviewed services")
        compose_fields = {"variant", "ports", "volumes", "command", "environment", "read_only",
                          "cap_drop_all", "tmpfs", "tested_evidence"}
        need(isinstance(c, dict) and set(c) in (compose_fields, compose_fields | {"seed_environment"}),
             "invalid compose fields")
        need(c["variant"] in variants, "invalid compose variant")
        need(type(c["read_only"]) is bool and type(c["cap_drop_all"]) is bool,
             "invalid compose hardening flags")
        plain(c["tested_evidence"], 600)
        need(any(e["status"] == "pass" for e in meta["evidence"]),
             "compose requires listed passing runtime evidence")
        mappings = []
        for p in seq(c["ports"]):
            fields(p, {"host", "container", "protocol"}, "invalid compose port mapping")
            transport = protocol(p["protocol"])
            need((port(p["container"]), transport) in ports, "compose port not reviewed")
            mappings.append((port(p["host"]), transport))
        unique(mappings)
        names, paths = [], []
        for v in seq(c["volumes"]):
            fields(v, {"name", "path"}, "invalid compose volume")
            need(match(v["name"], SLUG, 63), "invalid volume name")
            names.append(v["name"])
            p = path(v["path"])
            need(p in volumes, "compose volume target not reviewed")
            paths.append(p)
        unique(names)
        unique(paths)
        for arg in seq(c["command"]):
            plain(arg, 200)
            need("$" not in arg and not arg.startswith(("/bin/sh", "/bin/bash")), "unsafe command argument")
        for e in seq(c["environment"]):
            need(env_name(e) in environment and not e.startswith(("DOCKER_", "COMPOSE_"))
                 and e not in {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"},
                 "compose environment not reviewed or reserved host configuration")
        unique(c["environment"])
        seed = seq(c.get("seed_environment", []))
        unique(seed)
        optional_names = {e["name"] for e in rt["environment"] if e["required"] is False}
        need(set(seed) <= set(c["environment"]) & optional_names,
             "seed environment must be reviewed, selected, and runtime-optional")
        for e in rt["environment"]:
            if e["required"]:
                need(e["name"] in c["environment"], "required environment omitted")
        tmp_paths = [tmpfs(p) for p in seq(c["tmpfs"])]
        unique(tmp_paths)
        need(not set(tmp_paths) & set(paths), "tmpfs masks volume")
    # These optional exclusions can never mask source/build input directories.
    extras = seq(meta["dockerignore_extra"], 10)
    unique(extras)
    need(set(extras) <= {".pytest_cache/", ".venv/", ".mypy_cache/", ".ruff_cache/"},
         "unsafe or unreviewed Docker context exclusion")
    return variants


GITIGNORE = """# Generated by HHF Image Factory; local secrets and test outputs only.
.env
.env.*
!.env.example
/secrets/
/local-secrets/
/.evidence/
/artifacts/
__pycache__/
.pytest_cache/
.venv/
*.pyc
"""
ATTRIBUTES = """# Generated by HHF Image Factory. Scripts must remain LF on all hosts.
* text=auto
*.sh text eol=lf
*.py text eol=lf
*.yml text eol=lf
*.yaml text eol=lf
*.json text eol=lf
*.md text eol=lf
Dockerfile text eol=lf
*.dockerfile text eol=lf
.gitignore text eol=lf
.gitattributes text eol=lf
.dockerignore text eol=lf
"""
BASELINE_ATTRIBUTES = """
# Preserve reviewed repository baseline bytes and existing global LF policy.
* text=auto eol=lf
docs/baseline/** -text
"""
DOCKERIGNORE = """# Generated by HHF Image Factory. Do not exclude build/, rootfs/, licenses/ or LICENSE.
.git
.env
.env.*
**/.env
**/.env.*
secrets/
local-secrets/
.evidence/
artifacts/
**/__pycache__/
**/*.pyc
"""


def local_image(name, variant):
    suffix = "candidate" if variant == "default" else "candidate-" + variant
    return "hhf-local/" + name + ":" + suffix


def generate_compose(meta, variants, name):
    c = meta["compose"]
    if c is None:
        return None
    # JSON is a YAML-compatible syntax; quote all data scalars with JSON to prevent
    # YAML typing and injection. Only this fixed structural model can be emitted.
    def q(value):
        return json.dumps(value, ensure_ascii=True)
    # Numeric/timestamp and YAML 1.1/1.2 boolean/null scalars must remain
    # string service keys. Preserve existing unambiguous generated names.
    key = q(name) if name[0].isdigit() or name in {"null", "true", "false", "yes", "no", "on", "off", "y", "n"} else name
    lines = ["# Generated by HHF Image Factory. Local candidate only, not a published image.",
             "services:", f"  {key}:", f"    image: {q(local_image(name, c['variant']))}",
             "    pull_policy: never"]
    if not variants[c["variant"]]["dependencies"]:
        lines.extend(["    build:", '      context: "."',
                      f"      dockerfile: {q(variants[c['variant']]['dockerfile'])}"])
    lines.extend(["    security_opt:", '      - "no-new-privileges:true"'])
    if c["read_only"]:
        lines.append("    read_only: true")
    if c["cap_drop_all"]:
        lines.extend(["    cap_drop:", '      - "ALL"'])
    if c["command"]:
        lines.append("    command:")
        lines.extend("      - " + q(arg) for arg in c["command"])
    if c["ports"]:
        lines.append("    ports:")
        lines.extend("      - " + q(f"127.0.0.1:{p['host']}:{p['container']}/{p['protocol']}")
                     for p in c["ports"])
    if c["volumes"]:
        lines.append("    volumes:")
        lines.extend("      - " + q(f"{v['name']}:{v['path']}") for v in c["volumes"])
    if c["tmpfs"]:
        lines.append("    tmpfs:")
        lines.extend("      - " + q(p) for p in c["tmpfs"])
    if c["environment"]:
        lines.append("    environment:")
        for e in sorted(c["environment"]):
            expr = ("${" + e + ":-}") if e in c.get("seed_environment", []) else ("${" + e + ":?Set " + e + " locally before starting}")
            lines.append(f"      {e}: " + q(expr))
    if c["volumes"]:
        lines.append("volumes:")
        lines.extend(f"  {v['name']}: {{}}" for v in c["volumes"])
    return "\n".join(lines) + "\n"


def generate(meta, catalog):
    variants = validate(meta, catalog)
    src = meta["source"]
    canonical_slug = meta["slug"]
    slug = rescan.distribution_names(catalog)[canonical_slug]
    digest_label = {
        "source-built": "Source archive digest",
        "official-base-derived": "Base image OCI digest",
        "official-artifact-derived": "Pinned upstream artifact digest",
    }[src["artifact"]]
    reviewed_dir = "../hhf-image-" + slug + "-reviewed"
    lines = ["<!-- Generated by HHF Image Factory; update reviewed metadata, not this file. -->",
             f"# {md(meta['title'])}", "", md(meta["description"]), "",
             "## Availability", "",
             "**Source recipe only. No published HHF image is claimed by this documentation.**",
             "", "Each verification entry applies only to its recorded scope, including any identified revision or artifact. "
             "Historical evidence does not establish a fresh test of the reviewed recipe. "
             "No entry establishes acceptance of a later build or release.",
             f"Reviewed recipe: [`{meta['recipe_commit']}`](https://github.com/{OWNER}/hhf-image-{slug}/tree/{meta['recipe_commit']}).",
             "", "## Provenance and license", "",
             f"- Upstream source repository: <{src['url']}>",
             f"- Source revision: {('`' + src['revision'] + '`') if src['revision'] else 'Not available; pinned artifact digest identifies the build input, not a source revision.'}",
             f"- {digest_label}: {('`' + src['digest'] + '`') if src['digest'] else 'See exact per-platform artifacts below.' if src['archives'] else 'No separate archive digest recorded.'}",
             f"- Build foundation: {md(src['artifact'])}",
             f"- License and redistribution: {md(meta['license'])}",
             "- Retain all applicable copyright, license and notice files. Public recipe source does not itself authorize binary redistribution.",
             ]
    if slug != canonical_slug:
        lines.append("- This is independently maintained HHF packaging under a neutral distribution name; upstream project references identify source only and do not imply affiliation or endorsement.")
    for entry in protected_licenses(meta):
        lines.append(f"- Protected [license bytes]({entry['path']}): `{entry['sha256']}`. Verify these exact bytes before applying generated attributes.")
    if src.get("source_archive"):
        archive = src["source_archive"]
        lines.append(f"- Source archive reference: [official source archive]({archive['url']}) — `{archive['digest']}` (reference source, not binary build equivalence).")
    if src["archives"]:
        lines.extend(["", "### Exact upstream binary release archive inputs", ""])
        for archive in sorted(src["archives"], key=lambda item: item["platform"]):
            lines.append(f"- {archive['platform']}: [official archive]({archive['url']}) — `{archive['digest']}`")
    lines.extend(["", "## Build variants", "",
                  "| Variant | Upstream version | Target platforms (not support claims) | Dockerfile | Dependencies |",
                  "| --- | --- | --- | --- | --- |"])
    for v in sorted(variants.values(), key=lambda x: x["name"]):
        lines.append("| " + " | ".join((md(v["name"]), md(v["version"]),
                     ", ".join(sorted(v["platforms"])), "`" + v["dockerfile"] + "`",
                     ", ".join(sorted(v["dependencies"])) or "None")) + " |")
    lines.extend(["", "## Local build and test", "",
                  "Use a native machine matching the selected platform. Keep this documentation checkout (including any generated Compose file) and create a separate worktree at the exact reviewed recipe commit. These commands build/test a local candidate; they do not publish it. If checkout fails, stop and resolve the existing path without deleting work. Each build/test checks the exact revision and rejects tracked, untracked or ignored changes.",
                  "", "```sh", "(", "  set -eu", "  export GIT_NO_REPLACE_OBJECTS=1",
                  f"  git -c core.fsmonitor=false worktree add --detach {reviewed_dir} {meta['recipe_commit']} || exit 1",
                  ")", "```"])
    guard = [
        "  verify_reviewed_worktree() {",
        '    root=$(git -c core.fsmonitor=false rev-parse --show-toplevel) || return 1',
        '    current=$(pwd -P) || return 1',
        '    head=$(git -c core.fsmonitor=false rev-parse --verify HEAD) || return 1',
        '    flags=$(git -c core.fsmonitor=false ls-files -v) || return 1',
        '    if printf "%s\\n" "$flags" | grep -Eq "^[a-zS] "; then echo "Refusing build/test: Git index hides tracked changes." >&2; return 1; else [ "$?" -eq 1 ] || return 1; fi',
        '    state=$(git -c core.filemode=true -c core.fsmonitor=false -c core.untrackedCache=false status --porcelain=v1 --untracked-files=all --ignored=matching --ignore-submodules=none) || return 1',
        f'    [ "$root" = "$current" ] && [ "$head" = "{meta["recipe_commit"]}" ] && [ -z "$state" ] || {{',
        '      echo "Refusing build/test: reviewed worktree must be at the exact commit and completely clean." >&2',
        '      return 1',
        "    }",
        "  }",
    ]
    for v in sorted(variants.values(), key=lambda x: x["name"]):
        if v["dependencies"]:
            lines.extend(["", f"**{md(v['name'])}:** this variant requires reviewed dependency inputs.",
                          "Verify the reviewed worktree below before following the [native pilot procedure](https://github.com/hhftechnology/hhf-image-factory/blob/main/docs/NATIVE-PILOT.md) and recipe provenance for exact dependency construction. Recheck the same guard immediately before each build or smoke test. Do not fill missing build arguments with moving tags.",
                          "", "```sh", "(", "  set -eu", "  export GIT_NO_REPLACE_OBJECTS=1", f"  cd {reviewed_dir} || exit 1", *guard,
                          "  verify_reviewed_worktree || exit 1", ")", "```"])
        else:
            image = local_image(slug, v["name"])
            lines.extend(["", f"**{md(v['name'])}:**", "", "```sh",
                          "(", "  set -eu", "  export GIT_NO_REPLACE_OBJECTS=1", f"  cd {reviewed_dir} || exit 1", *guard,
                          "  verify_reviewed_worktree || exit 1",
                          f"  docker build -f {v['dockerfile']} -t {image} . || exit 1",
                          "  verify_reviewed_worktree || exit 1",
                          f"  sh tests/smoke.sh {image}", ")", "```"])
    lines.extend(["", "## Verification evidence", ""])
    if not meta["evidence"]:
        lines.append("No runtime acceptance evidence recorded yet.")
    for e in meta["evidence"]:
        label = md(e["label"])
        if e["url"]:
            label = "[" + label + "](" + e["url"] + ")"
        lines.append(f"- **{e['status'].upper()}** — {label}: {md(e['scope'])}")
    rt = meta["runtime"]
    lines.extend(["", "## Runtime interface", "", "### Ports", ""])
    lines.extend([f"- `{p['container']}/{p['protocol']}`: {md(p['purpose'])}" for p in rt["ports"]]
                 or ["No reviewed service ports."])
    lines.extend(["", "### Storage", ""])
    lines.extend([f"- `{v['path']}`: {md(v['purpose'])}" for v in rt["volumes"]]
                 or ["No reviewed persistent storage paths."])
    lines.extend(["", "### Environment variables", ""])
    lines.extend([f"- `{e['name']}` ({'required' if e['required'] else 'optional'}): {md(e['description'])}"
                  for e in rt["environment"]] or ["No reviewed deployment environment variables."])
    if rt["notes"]:
        lines.extend(["", "### Operational notes", ""])
        lines.extend("- " + md(note) for note in rt["notes"])
    lines.extend(["", "## Local deployment example", "", md(meta["compose_reason"])])
    if meta["compose"] is not None:
        depends = variants[meta["compose"]["variant"]]["dependencies"]
        if depends:
            lines.extend(["", "The generated [Compose example](compose.yml) requires a prebuilt local candidate. Build the exact reviewed dependency contexts using the factory's reviewed native procedure before tagging that candidate.",
                          f"The example requires a local image tagged `{local_image(slug, meta['compose']['variant'])}`; it will not pull it from a registry."])
        else:
            lines.extend(["", "Use the generated [Compose example](compose.yml) from this documentation checkout, with the local candidate built in the separate reviewed worktree above.",
                          "The optional build section is for local development builds, not proof of the exact reviewed candidate. No released HHF image is pulled."])
        seed = set(meta["compose"].get("seed_environment", []))
        required = set(meta["compose"]["environment"]) - seed
        if required:
            lines.append("**Compose required inputs for every invocation:** " + ", ".join("`" + key + "`" for key in sorted(required)) + ".")
        if seed:
            lines.append("**First-launch bootstrap inputs for this example:** " + ", ".join("`" + key + "`" for key in sorted(seed)) +
                         ". Supply these securely before first launch. The reviewed entrypoint rejects missing bootstrap values for a fresh configuration; after initialization the existing configuration may be used with the seed removed. No default credential is generated by Compose.")
        lines.extend(["Ports bind to loopback only. Provide required environment values securely in your shell; do not commit them.",
                      "This example reflects the reviewed test settings, not production acceptance.",
                      "", "**Runtime coverage:** " + md(meta["compose"]["tested_evidence"]),
                      "", "```sh"])
        lines.extend(["# Run from this documentation checkout, not the detached worktree.",
                      "docker compose up -d --no-build", "docker compose ps", "```"])
    lines.extend(["", "## Updates and security", "",
                  "The [HHF Image Factory](https://github.com/hhftechnology/hhf-image-factory) tracks pinned inputs and exact-candidate evidence.",
                  "Registry package and GitHub release publication remain separate gated operations. Do not assume this repository or passing candidate CI implies a published, supported or vulnerability-free image.",
                  "", "See [HHF security policy](https://github.com/hhftechnology/hhf-image-factory/blob/main/SECURITY.md) for reporting security concerns."])
    attributes = ATTRIBUTES
    if meta.get("attributes_profile", "standard") == "preserve-baseline-bytes":
        attributes += BASELINE_ATTRIBUTES
    for entry in protected_licenses(meta):
        attributes += entry["path"] + " -text\n"
    result = {"README.md": "\n".join(lines) + "\n", ".gitignore": GITIGNORE,
              ".gitattributes": attributes, ".dockerignore": DOCKERIGNORE + "".join(sorted(x + "\n" for x in meta["dockerignore_extra"]))}
    compose = generate_compose(meta, variants, slug)
    if compose is not None:
        result["compose.yml"] = compose
    return result


def draft_release(ledger, catalog, receipts, target, version):
    # Existing ledger validation does not cryptographically authenticate signatures.
    # This artifact may be reviewed but cannot drive GitHub releases or packages.
    rescan.plan(ledger, catalog, receipts)
    records = [r for r in ledger["releases"] if r["target"] == target and r["version"] == version]
    need(len(records) == 1, "exact release receipt not in ledger")
    record = records[0]
    lines = [f"# Review-only release metadata: {target} {version}", "",
             "**Not publication evidence. Cryptographic release verification is unavailable.**", "",
             f"- Recipe commit: `{record['recipe_commit']}`",
             f"- Source commit: `{record['source_commit']}`",
             f"- Source SHA256: `{record['source_sha256']}`",
             f"- Claimed image index: `{record['index_digest']}`",
             f"- Receipt SHA256: `{record['receipt_sha256']}`", "", "## Claimed platform manifests", ""]
    lines.extend(f"- {p['platform']}: `{p['manifest_digest']}`"
                 for p in sorted(record["platforms"], key=lambda x: x["platform"]))
    return {"schema": 1, "publishable": False, "signature_verified": False, "status": "hold",
            "target": target, "version": version, "receipt_sha256": record["receipt_sha256"],
            "notes": "\n".join(lines) + "\n"}


def output(files, directory, check):
    """Write only generated files to an explicitly selected safe root, never delete."""
    need(directory.is_dir() and not directory.is_symlink() and directory.resolve() == directory.absolute(),
         "output must be an existing canonical nonsymlink directory")
    for name in FILES:
        dest = directory / name
        need(not dest.is_symlink(), "refuse symlink output")
        if name not in files:
            need(not dest.exists(), "stale generated compose.yml requires explicit review/removal")
            continue
        data = files[name].encode("utf-8")
        if check:
            need(dest.is_file() and dest.read_bytes() == data, "generated file differs: " + name)
        else:
            # No silent rewrite of existing independently authored files; the
            # integration owner must explicitly review/apply the generated diff.
            need(not dest.exists() or (dest.is_file() and dest.read_bytes() == data),
                 "refuse overwrite: " + name)
    if not check:
        for name, content in files.items():
            dest = directory / name
            if not dest.exists():
                with dest.open("xb") as stream:
                    stream.write(content.encode("utf-8"))


def validate_directory(directory, catalog, check_compose):
    need(directory.is_dir() and not directory.is_symlink(), "missing reviewed metadata directory")
    entries = sorted(directory.glob("*.json"))
    need(entries and len(entries) <= 5000, "invalid reviewed metadata count")
    slugs = []
    for entry in entries:
        meta = rescan.load_json(entry, MAX_METADATA)
        files = generate(meta, catalog)
        need(entry.name == meta["slug"] + ".json", "metadata file name does not match slug")
        slugs.append(meta["slug"])
        if check_compose and "compose.yml" in files:
            with tempfile.TemporaryDirectory(prefix="hhf-compose-validation-") as tmp:
                root = Path(tmp).resolve()
                output(files, root, False)
                # Never interpolate account credentials from process environment.
                env = {k: os.environ[k] for k in ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR",
                                                   "APPDATA", "LOCALAPPDATA", "TEMP", "TMP") if k in os.environ}
                env.update({e: "synthetic-config-check" for e in meta["compose"]["environment"]})
                result = subprocess.run(["docker", "compose", "--project-directory", str(root), "-f",
                                         str(root / "compose.yml"), "config", "--quiet"],
                                        env=env, capture_output=True, timeout=30, check=False)
                need(result.returncode == 0, "Compose syntax/config failed for " + meta["slug"])
                seeds = meta["compose"].get("seed_environment", [])
                if seeds:
                    for seed in seeds:
                        env.pop(seed, None)
                    result = subprocess.run(["docker", "compose", "--project-directory", str(root), "-f",
                                             str(root / "compose.yml"), "config", "--quiet"],
                                            env=env, capture_output=True, timeout=30, check=False)
                    need(result.returncode == 0, "Compose config failed after removing bootstrap input for " + meta["slug"])
    unique(slugs)
    registered = {image["slug"] for image in catalog["images"]
                  if any(v.get("recipe_commit") or v.get("state") == "ready" for v in image.get("targets", []))}
    need(registered <= set(slugs), "registered recipe missing reviewed documentation metadata")
    return {"schema": 1, "publishable": False, "validated": slugs, "compose_config_checked": check_compose}


def render_all(directory, catalog, output_root, check):
    """Render each reviewed recipe into its own explicit artifact directory."""
    report = validate_directory(directory, catalog, False)
    need(output_root.is_dir() and not output_root.is_symlink() and output_root.resolve() == output_root.absolute(),
         "output root must be an existing canonical nonsymlink directory")
    need({p.name for p in output_root.iterdir()} <= set(report["validated"]),
         "unexpected file or directory in artifact output root")
    result = {}
    for slug in report["validated"]:
        files = generate(rescan.load_json(directory / (slug + ".json"), MAX_METADATA), catalog)
        target = output_root / slug
        need(not target.is_symlink(), "unsafe recipe output directory")
        if not check:
            target.mkdir(exist_ok=True)
        need(target.is_dir() and {p.name for p in target.iterdir()} <= set(files),
             "unexpected file or directory in artifact recipe output")
        output(files, target, check)
        result[slug] = {n: hashlib.sha256(s.encode()).hexdigest() for n, s in sorted(files.items())}
    return {"schema": 1, "publishable": False, "files": result}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="command", required=True)
    g = subs.add_parser("render", help="Create new scaffold files or verify exact generated bytes")
    g.add_argument("--metadata", type=Path, required=True)
    g.add_argument("--catalog", type=Path, default=ROOT / "catalog/catalog.json")
    g.add_argument("--output", type=Path, required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--recipe-root", type=Path, help="Verify exact protected license bytes in a local checkout before rendering/checking")
    all_parser = subs.add_parser("render-all", help="Render all reviewed recipe files to per-slug directories")
    all_parser.add_argument("--metadata-dir", type=Path, default=ROOT / "catalog/repository-docs")
    all_parser.add_argument("--catalog", type=Path, default=ROOT / "catalog/catalog.json")
    all_parser.add_argument("--output", type=Path, required=True)
    all_parser.add_argument("--check", action="store_true")
    v = subs.add_parser("validate", help="Validate every reviewed recipe metadata file")
    v.add_argument("--metadata-dir", type=Path, default=ROOT / "catalog/repository-docs")
    v.add_argument("--catalog", type=Path, default=ROOT / "catalog/catalog.json")
    v.add_argument("--compose", action="store_true", help="Check local Compose config with synthetic input")
    r = subs.add_parser("release-review", help="Render non-publishable notes from exact ledger receipt")
    r.add_argument("--catalog", type=Path, default=ROOT / "catalog/catalog.json")
    r.add_argument("--ledger", type=Path, default=ROOT / "catalog/released-ledger.json")
    r.add_argument("--receipts", type=Path, required=True)
    r.add_argument("--target", required=True)
    r.add_argument("--version", required=True)
    a = p.parse_args()
    try:
        catalog = rescan.load_json(a.catalog)
        if a.command == "render":
            meta = rescan.load_json(a.metadata, MAX_METADATA)
            files = generate(meta, catalog)
            report = {"schema": 1, "publishable": False,
                      "files": {n: hashlib.sha256(s.encode()).hexdigest() for n, s in sorted(files.items())}}
            if a.recipe_root is not None:
                report["protected_license_paths_verified"] = verify_protected_licenses(meta, a.recipe_root)
            output(files, a.output, a.check)
            print(json.dumps(report, sort_keys=True))
        elif a.command == "render-all":
            print(json.dumps(render_all(a.metadata_dir, catalog, a.output, a.check), sort_keys=True))
        elif a.command == "validate":
            print(json.dumps(validate_directory(a.metadata_dir, catalog, a.compose), sort_keys=True))
        else:
            report = draft_release(rescan.load_json(a.ledger), catalog, a.receipts, a.target, a.version)
            print(json.dumps(report, sort_keys=True, indent=2))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        p.exit(1, f"scaffold refused: {exc}\n")


if __name__ == "__main__":
    main()
