#!/usr/bin/env python3
"""Transfer the already-verified OCI graph without reconstructing manifest bytes.

Only the two fixed HHF registries are supported. No redirects, tag deletion,
alias updates, blob mounts, or fallback to a mutable mirror tag.
"""
import base64
import hashlib
import http.client
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

DIGEST = r"sha256:[0-9a-f]{64}"
SLUG = r"[a-z0-9][a-z0-9-]{0,62}"
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYERS = {"application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip"}
MAX_JSON = 8 * 1024**2
MAX_BLOB = 16 * 1024**3
ENDPOINTS = {
    "docker.io": ("registry-1.docker.io", "auth.docker.io", "registry.docker.io"),
    "ghcr.io": ("ghcr.io", "ghcr.io", "ghcr.io"),
}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def blob_file(layout, descriptor):
    expected = descriptor.get("digest")
    need(isinstance(expected, str) and re.fullmatch(DIGEST, expected), "invalid OCI descriptor digest")
    size = descriptor.get("size")
    need(type(size) is int and 0 < size <= MAX_BLOB, "invalid OCI descriptor size")
    path = layout / "blobs" / "sha256" / expected[7:]
    need(path.is_file() and not path.is_symlink() and path.stat().st_size == size, "OCI blob size differs")
    with path.open("rb") as stream:
        need("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() == expected,
             "OCI blob digest differs")
    return path


def graph(layout, expected):
    index_path = layout / "index.json"
    need(index_path.is_file() and not index_path.is_symlink() and
         index_path.stat().st_size <= MAX_JSON, "invalid OCI index file")
    raw = index_path.read_bytes()
    need(digest(raw) == expected, "canonical OCI index changed")
    doc = json.loads(raw)
    need(doc.get("schemaVersion") == 2 and doc.get("mediaType") == INDEX, "invalid OCI index media type")
    children = doc.get("manifests")
    need(isinstance(children, list) and 0 < len(children) <= 3, "invalid OCI index children")
    blobs, manifests = {}, {}
    for child in children:
        need(child.get("mediaType") == MANIFEST and child.get("size", MAX_JSON + 1) <= MAX_JSON,
             "invalid child manifest descriptor")
        value = blob_file(layout, child).read_bytes()
        manifest = json.loads(value)
        need(manifest.get("schemaVersion") == 2 and manifest.get("mediaType") == MANIFEST,
             "unexpected manifest schema")
        cfg = manifest["config"]
        layers = manifest["layers"]
        need(cfg.get("mediaType") == CONFIG and isinstance(layers, list) and 0 < len(layers) <= 128,
             "invalid OCI config/layer metadata")
        for layer in layers:
            need(layer.get("mediaType") in LAYERS, "unsupported OCI layer")
        for desc in (cfg, *layers):
            path = blob_file(layout, desc)
            if desc["digest"] in blobs:
                need(blobs[desc["digest"]].stat().st_size == desc["size"], "contradictory descriptor")
            blobs[desc["digest"]] = path
        manifests[child["digest"]] = value
    need(len(manifests) == len(children), "duplicate OCI child manifest")
    return raw, manifests, blobs


def https(host, method, path, headers, data=None, limit=MAX_JSON):
    """Fixed-host HTTPS, with a streamed upload body and no implicit redirect."""
    conn = http.client.HTTPSConnection(host, timeout=120)
    try:
        if isinstance(data, Path):
            with data.open("rb") as body:
                conn.request(method, path, body=body, headers=dict(headers, **{"Content-Length": str(data.stat().st_size)}))
        else:
            conn.request(method, path, body=data, headers=headers)
        reply = conn.getresponse()
        raw = reply.read(limit + 1)
        need(len(raw) <= limit, "oversized registry response")
        return reply.status, {key.lower(): value for key, value in reply.getheaders()}, raw
    except (OSError, http.client.HTTPException):
        raise ValueError("registry request unavailable; no ambiguous write retry") from None
    finally:
        conn.close()


class Registry:
    def __init__(self, domain, slug, user=None, credential=None, http=https):
        need(domain in ENDPOINTS and re.fullmatch(SLUG, slug), "unapproved registry name")
        need((user is None) == (credential is None), "incomplete registry credentials")
        self.domain = domain
        self.name = "hhftechnology/" + slug
        self.host, token_host, service = ENDPOINTS[domain]
        self.http = http
        scope = "repository:" + self.name + (":pull" if user is None else ":pull,push")
        query = urlencode({"service": service, "scope": scope})
        headers = {"Accept": "application/json"}
        if user is not None:
            need(isinstance(user, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", user)
                 and isinstance(credential, str) and 0 < len(credential) <= 8192
                 and not any(c.isspace() for c in credential), "invalid registry credentials")
            headers["Authorization"] = "Basic " + base64.b64encode((user + ":" + credential).encode()).decode("ascii")
        code, _, raw = http(token_host, "GET", "/token?" + query, headers)
        need(code == 200, "registry scoped authentication unavailable")
        doc = json.loads(raw)
        token = doc.get("token") or doc.get("access_token")
        need(isinstance(token, str) and 0 < len(token) <= 16384 and
             not any(c.isspace() for c in token), "invalid scoped bearer token")
        self.auth = {"Authorization": "Bearer " + token}
        self.base = "/v2/" + self.name

    def call(self, method, path, headers=None, data=None):
        return self.http(self.host, method, path, dict(self.auth, **(headers or {})), data)

    def read_manifest(self, ref):
        need(re.fullmatch(DIGEST, ref) or re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", ref),
             "invalid registry manifest reference")
        status, headers, raw = self.call("GET", self.base + "/manifests/" + ref,
                                         {"Accept": INDEX + ", " + MANIFEST})
        if status == 404:
            # Error classification matters. Unauthorized or unknown repository is never absence.
            errors = json.loads(raw).get("errors")
            need(isinstance(errors, list) and errors and
                 all(e.get("code") == "MANIFEST_UNKNOWN" for e in errors), "ambiguous absent manifest")
            return None
        need(status == 200 and headers.get("docker-content-digest") == digest(raw),
             "registry manifest readback invalid or unauthorized")
        if re.fullmatch(DIGEST, ref):
            need(digest(raw) == ref, "registry returned wrong digest")
        return raw

    def has_blob(self, expected, size):
        status, headers, _ = self.call("HEAD", self.base + "/blobs/" + expected)
        if status == 404:
            return False
        need(status == 200 and headers.get("docker-content-digest") == expected
             and headers.get("content-length") == str(size), "registry blob identity not proved")
        return True

    def upload_blob(self, expected, path):
        if self.has_blob(expected, path.stat().st_size):
            return
        status, headers, _ = self.call("POST", self.base + "/blobs/uploads/",
                                       {"Content-Length": "0"}, b"")
        need(status == 202 and isinstance(headers.get("location"), str), "registry upload session refused")
        url = urlsplit(urljoin("https://" + self.host + self.base + "/blobs/uploads/", headers["location"]))
        need(url.scheme == "https" and url.netloc == self.host and not url.fragment
             and re.fullmatch(re.escape(self.base + "/blobs/uploads/") + r"[A-Za-z0-9_.-]{1,256}", url.path),
             "untrusted registry upload location")
        query = parse_qsl(url.query, max_num_fields=16, keep_blank_values=True)
        need(not any(k == "digest" for k, _ in query), "registry upload location already has digest")
        # Preserve original signed query (e.g. Docker Hub _state), appending only digest.
        target = url.path + "?" + (url.query + "&" if url.query else "") + urlencode({"digest": expected})
        status, headers, _ = self.call("PUT", target, {"Content-Type": "application/octet-stream"}, path)
        need(status == 201 and headers.get("docker-content-digest") == expected,
             "registry blob upload digest not acknowledged")
        need(self.has_blob(expected, path.stat().st_size), "registry blob absent after upload")

    def put_manifest(self, ref, data, media):
        old = self.read_manifest(ref)
        if old is not None:
            need(old == data, "registry manifest collision; refusing overwrite")
            return
        status, headers, _ = self.call("PUT", self.base + "/manifests/" + ref,
                                        {"Content-Type": media}, data)
        need(status == 201 and headers.get("docker-content-digest") == digest(data),
             "registry manifest creation/readback not acknowledged")
        need(self.read_manifest(ref) == data, "registry manifest readback bytes differ")

    def check_collision(self, ref, raw):
        old = self.read_manifest(ref)
        need(old is None or old == raw, "registry manifest collision; refusing overwrite")

    def verify(self, ref, raw, manifests, blobs):
        need(self.read_manifest(ref) == raw, "registry index readback differs")
        need(self.read_manifest(digest(raw)) == raw, "registry index digest readback differs")
        for expected, data in manifests.items():
            need(self.read_manifest(expected) == data, "registry child manifest bytes differ")
        for expected, path in blobs.items():
            need(self.has_blob(expected, path.stat().st_size), "registry blob identity absent")

    def copy(self, ref, raw, manifests, blobs, verify_policy):
        self.check_collision(ref, raw)
        for expected, path in blobs.items():
            self.upload_blob(expected, path)
        for expected, data in manifests.items():
            self.put_manifest(expected, data, MANIFEST)
        # Docker primary uses owner-provisioned registry-enforced immutable tag.
        # Mirror uses ONLY the content digest as reference. No mutable transport tag.
        verify_policy()
        self.put_manifest(ref, raw, INDEX)
        self.verify(ref, raw, manifests, blobs)


def publish(primary, mirror, public_primary, public_mirror, tag, raw, manifests, blobs, verify_policy):
    """Preflight both before writes; primary then mirror. Retry only exact bytes."""
    value = digest(raw)
    verify_policy()
    primary.check_collision(tag, raw)
    mirror.check_collision(value, raw)
    primary.copy(tag, raw, manifests, blobs, verify_policy)
    public_primary.verify(tag, raw, manifests, blobs)
    verify_policy()
    mirror.copy(value, raw, manifests, blobs, verify_policy)
    public_mirror.verify(value, raw, manifests, blobs)
    verify_policy()
    public_primary.verify(tag, raw, manifests, blobs)
    public_mirror.verify(value, raw, manifests, blobs)
    return {"dockerhub": value, "ghcr": value}
