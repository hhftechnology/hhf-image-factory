# Publication activation and immutable-tag policy

The central live promotion implementation is **disabled** in
`catalog/publication-policy.json` (`enabled:false`, no approvals). Normal
`promote.yml` dispatch still runs the secretless local rehearsal. Requesting
live mode does not grant permission. No registry, repository setting, GitHub
App installation, release, or signing identity was changed by this implementation.

## Approved immutable delivery model

- Docker Hub primary: all tags immutable, version-revision tags only
  (`<upstream-semver>-hhf.<revision>`). No default alias or `latest`.
  [Docker Hub's immutable tag settings](https://docs.docker.com/docker-hub/repos/manage/hub-images/immutable-tags/)
  are independently checked using the
  [repository metadata endpoint](https://docs.docker.com/reference/api/hub/latest/operations/GetRepository/).
- GHCR is a digest-addressed mirror: manifests are uploaded by their exact
  digest (no transport or version tag). GHCR tag immutability is **not**
  claimed. Both public registry references are checked by digest, with
  canonical index and platform manifest byte readback and blob identity/size.
  See [GitHub's Container Registry documentation](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry).
- GitHub Releases: immutable repository setting must already be enabled,
  with preflight and final immutable release/tag/asset-digest readback.
  The exact registry index, candidate/review/scan receipts, architecture SBOMs
  and Grype reports, checksums and signed promotion predicate are release
  assets. No build provenance is claimed for the promotion job; its custom
  attestation binds the already-tested candidate run and independent scan.
  See [immutable releases API](https://docs.github.com/en/rest/repos/repos#check-if-immutable-releases-are-enabled-for-a-repository)
  and [artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

## Required separately owner-approved activation

1. Protect central main with review and no bypass for the automation. Verify
   the existing `production-promotion` environment restricts deployments
   to the main branch. Confirm the owner authorizes the specific destination
   repository and digest before enabling live mode. Runtime checks verify
   central main remains unchanged/protected and the exact environment policy.
2. Complete corresponding source, copyright notices and redistribution/license
   review for the exact recipe and component artifacts. Store sanitized
   review records only; never commit keys, credentials or private inventory.
3. Confirm authenticated complete Docker Hub, GHCR and GitHub namespace
   inventories and exact package identities, with no unrelated collision.
   Provision the selected Docker Hub public repository with **all tags immutable**
   and independently prove on an owner-approved disposable repository that
   changing an immutable tag to another digest is refused and the original
   digest remains. The publishing token must have read/write only, not delete
   or admin; the publisher does not configure registry settings.
4. A separately approved GHCR bootstrap is required: this code requires an
   existing public package with an exact package ID and the recipe repository
   ID link, plus a separately verified grant of package read/write to the
   central workflow token. An authenticated 404 could mean no access to a
   private unrelated package; it is not authority to create/adopt a package.
   Prove digest-only OCI upload and anonymous exact digest readback, including
   durability, on a disposable owner-approved package. This implementation
   fails closed if a registry refuses digest-only push or rewrites a manifest.
5. Enable immutable releases on the exact recipe repository in a separate
   owner-approved settings action. The owner-created GitHub App is not installed.
   An installation token limited to the exact recipe and Contents:write is
   needed for release creation, plus Administration:read for GitHub's immutable
   releases GET endpoint. Administration:read is **not currently granted**;
   it must be separately reviewed, with no administration write permission
   or branch bypass. The workflow cannot enable these repository settings.
6. Review the catalog target and exact recipe/source identity; run a successful
   central-main candidate on native AMD64 and ARM64, including explicit local
   Buildx proof and strict high/critical/unknown vulnerability gate. Only
   independently eligible default-variant targets can currently promote.
   Existing candidate planner rejects unverified HHF dependency contexts.
   ARMv7 emulation is not accepted as native publication evidence.
7. Review the exact canonical index digest and candidate run ID. Commit the
   approval policy and proof files in their own reviewed PR. The candidate
   must be on a prior ancestor of this approval commit, and no file may
   change between candidate and current main besides the approval policy and
   content-addressed proof records. This solves the otherwise circular
   candidate run/approval-commit binding. A subsequent code/catalog/docs
   change requires rerunning the candidate and renewing its approval.

### Approval record contract

The central policy has exactly `schema` (1), `enabled` (boolean), and
`releases` (list). Each release record contains exactly:

- `target` (slug/default), `recipe_sha`, `tag`, `candidate_run_id`,
  `candidate_central_sha`, `index_digest`;
- `recipe_repository_id`, `dockerhub_date_registered`, `ghcr_package_id`;
- `review_sha256` (digest of the reviewed JSON bytes).

Every digest-named evidence file belongs under
`catalog/publication-evidence/<hex>.json`. The review record includes all of
the release fields except `review_sha256`, plus `schema:1`, `source_commit`,
`source_sha256`, `reviewed_at` (within one day), these exact review results:

- `license_source_review: complete-corresponding-source-and-required-notices`
- `namespace_review: authenticated-owner-inventory-clear-and-exact-destinations`
- `registry_refusal_proof: dockerhub-immutable-conflict-refused-ghcr-digest-only-proved`

Its `proof_sha256` map has three content-addressed JSON proof records:
`license_source`, `namespace_inventory` and `registry_experiment`.
Each proof carries `schema:1`, `kind`, `target`, `recipe_sha`, and
`index_digest` to bind the exact approval. Their additional fields are
validated by `scripts/live-promotion.py`: source and corresponding-source/
notices manifest digests; authenticated owner, zero unrelated collisions,
exact package/repository identity, owner-reviewed main/no-bypass and package
permissions; disposable immutable-tag refusal, before/after digest match,
GHCR digest-only public readback and experiment evidence digest. Commit
sanitized genuine proof, never fabricated placeholder evidence. These are
reviewed human evidence records; they do not replace live identity checks
or cryptographic verification.

## Trusted execution and partial-failure handling

Only an owner-triggered dispatch from protected central main can request
publish mode; policy validation runs in a read-only job first. The protected
publisher authenticates the exact successful earlier candidate run, job
and artifact provenance, reassembles the OCI graph from checksum-bound
archives without executing recipe code, and independently rescans each
archive. It rechecks the attempt/artifact identities immediately before
writes, verifies exact destination identity/immutability and signs the
exact promotion predicate with a pinned keyless action. The pinned CLI
cryptographically verifies the bundle against the canonical index and
central workflow identity, and the code checks the complete signed
statement before upload.

Docker Hub is written first by immutable version-revision tag, then GHCR
by digest only. After both copies, another public readback verifies the
exact same OCI index and child manifests; only then are release assets
uploaded to the exact recipe draft. No tags, packages, releases or assets
are deleted or overwritten; the release is finalized only after exact asset
hashes match, and read back as immutable. The job emits a final released
receipt and digest-bound ledger entry only after successful readback.

Cross-registry publication is not transactional. If the mirror fails,
the immutable primary remains; rerun with the same approved candidate
and digest (no replacement or rollback deletion). If a network write is
ambiguous, no blind retry is performed. Exact already-present blobs and
manifests are read and reused; any mismatch, unauthorized/ambiguous
absence, unsupported redirect, setting drift or package identity mismatch
is a hold. An empty matching draft can be resumed. A partial draft with
existing assets, or a complete release from a prior run, requires read-only
reconciliation of the original signed evidence before another action: the
publisher refuses to overwrite an existing release or to invent a receipt.
Administrative drift, unsupported API responses and unexpected tag/package
ownership are blocking, not reasons to weaken checks.

The owner maintains secrets only in the protected central environment.
Current restricted App installation and registry/bootstrap/immutability
proof are outstanding; no live publication has been tested. Existing
post-release rescan inventory remains review-only until signed-release
trust is established for the exact released receipt and ledger entry.

## Verification

The workflow validation job checks all action SHAs and confirms only the
gated production job has write or signing permissions. Unit regressions
cover disabled/default behavior, exact approvals and prior commit binding,
immutable settings, namespace collisions, malformed/modified evidence,
signed statement identity, mock OCI HTTP byte-preserving copy, digest-only
mirror, exact retries and partial failure, ambiguous absence and untrusted
upload locations. These tests never use real tokens or write to registries.
