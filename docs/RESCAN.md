# Released digest CVE maintenance

The separate secretless daily workflow inventories released artifacts only,
not candidates and not unrelated HHF packages. It presently has no external
scan job: the released ledger is intentionally empty and there are no
actual signed production releases. Hosted candidate, promotion rehearsal
and offline staged OCI receipts are nonpublishable and **cannot** admit a
release. Even a syntactically valid receipt claiming a verified signature
does not prove it. No external registry call, image pull, container
execution, tag change, advisory, PR, credential or signature claim is
performed. The report is fail-closed and always nonpublishable.

    python3 scripts/released-rescan.py plan
    python3 -m unittest discover -s tests/workflows -p test_released_rescan.py -v

The deterministic empty result is no-op. A nonempty shape-validated
ledger yields HOLD and planned immutable GHCR/Docker Hub platform references
for owner review, never scanner execution. The scheduled job uploads the
report before surfacing HOLD as a failed run. Maximum 512 ledger records;
JSON evidence is bounded to 8 MiB, reports to 32 MiB, scanner matches/SBOM
components to 50,000. No mutable image tags or HTTP addresses accepted.

## Ledger admission contract (proposed, not yet activated)

`catalog/released-ledger.json` is a versioned reviewed list of exact
releases. Each record contains:

- target: existing approved catalog `slug/variant`; release repo must be
  `hhftechnology/hhf-image-<slug>` as approved in catalog;
- version: immutable `X.Y.Z-hhf.N` (N >= 1);
- repository, recipe_commit and source_commit (full lower-case 40 hex),
  source_sha256 and index_digest (`sha256:` plus 64 lower-case hex);
- platforms array: unique linux/amd64, linux/arm64 or linux/arm/v7;
  per-platform manifest_digest and config_digest, different from index;
- receipt_sha256, binding exact bytes of the proposed final receipt stored
  in `catalog/release-receipts/<64 lowercase hex>.json`.

The receipt repeats the immutable record fields (not receipt_sha256) and
contains schema 1, status released, publishable true, exact central_sha,
registry_readback with ghcr and dockerhub each matching index_digest; and
signature with issuer https://token.actions.githubusercontent.com,
the exact protected main promote.yml identity, subject_digest matching
the index, attestation_sha256 and verified true. This is a proposed schema
until the actual signer and final release receipt are implemented; it
does not grant any trust. Invalid, duplicate, unknown or disallowed fields,
receipt hash/identity mismatch, wrong repository/target and rehearsal
receipt cause refusal. No emitted plan may enable a scan.

Before enabling live rescans, independently verify an actual protected-main
promotion attestation against the stated identity, issuer, commit, predicate
and subject, verify both registry index and all platform manifest/config
digests read back exactly, confirm the immutable release is an HHF-owned
package with approved license and name clearance, then enable the reviewed
signature-verification/registry adapter. Require real pinned Syft 1.58.0
and Grype 0.124.0 scanner runs against the exact public platform digest,
without executing the container. Add native evidence tests for the
actual report schema before enabling. Prioritized scan batches and
cross-registry failure handling must be bounded; do not scan an existing
unrelated package. Never bypass cryptographic verification by editing a
boolean field or using a rehearsal receipt.

## Offline scanner evidence checks

Once a ledger record and shape-verified receipt are available, assess exact
scanner report files for review (still no release trust):

    python3 scripts/released-rescan.py assess --target caddy/default --version 2.11.9-hhf.1 --platform linux/amd64 --sbom sbom.syft.json --grype grype.json

The offline assessor demands the exact expected manifest and config digest
in both Syft and Grype, nonempty SBOM, scanner versions and high-severity
policy, valid DB no older than five days, scan no older than 24h (five minute
clock skew), and no ignored matches. Missing or stale DB, malformed
evidence or mismatch fails closed. High, Critical and Unknown findings
are deduplicated, retained as review-rebuild recommendations; no-high-
critical-matches is not a release or security guarantee. The report
includes SHA-256 hashes of both scan inputs and the deterministic downstream
dependency impact. It cannot turn a release-trust HOLD into authorization.

The live scan/verification gap is deliberately explicit: no real signed HHF
production artifact exists to prove scanner identity or end-to-end admission.
Until the approved publishing and signing gates complete, the daily
maintenance workflow will emit an inventory report only.
