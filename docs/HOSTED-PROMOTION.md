# Hosted candidate verification and promotion rehearsal

This is a **read-only hosted retrieval + local mock publication rehearsal**. It is not a registry publisher and grants no new GitHub permissions, creates no packages, does not publish, login or sign. All generated receipts explicitly say publishable=false. Neither a locally written receipt nor GitHub artifact metadata is a verified signature.

## Run after a reviewed target is enabled

1. Verify the target's complete provenance, license and dependency approval in the authoritative Go catalog; enable its exact reviewed recipe SHA/platforms in workflow-targets.json. Pending catalog entries remain disabled; do not add fake ready entries.
2. Run **Build and verify reviewed candidate** manually from central main. Its deterministic run title binds target and recipe SHA. A full run (all native architecture jobs) must succeed. A retry must complete the full current attempt; old-attempt artifacts cannot substitute.
3. On the same central main commit, run **Rehearse verified candidate promotion (no publication)** manually with target, recipe SHA, run ID and immutable tag `<approved-version>-hhf.<positive revision>`. A changed central commit, stale build, missing platform, fork/PR, unreviewed recipe or failed job requires a fresh candidate, not a bypass.
4. The workflow reads GitHub REST using its built-in token with contents:read and actions:read, then drops the token from subsequent scanner and registry steps. It validates the central repository ID, exact workflow file/id, central main head and commit, dispatch event, title, full run conclusion, current attempt, expected native runners and successful build/test/SBOM/scan/evidence/upload steps. It accepts only one artifact per expected architecture and verifies the API-provided ZIP SHA256 and exact byte size. Download redirects must be HTTPS to known GitHub artifact storage; Authorization is never forwarded. ZIP extraction allows exactly the six regular evidence files and checks bounded expanded sizes. It verifies archive/config/layer identity, labels and all platform receipts, then rechecks service run/artifact identity before completing retrieval.
5. A clean separate scanner invocation uses the exact tested Docker archives, not recipe code, build scripts or runtime containers. Official pinned Syft 1.58.0 and Grype 0.124.0 release archive SHA256 values are recorded in the workflow; no install script or mutable action. The nonempty SBOM, exact tested image config digest, scanner version, fresh DB, current scan, severity cutoff and absence of ignored matches remain mandatory.
6. The mock registers primary GHCR, then mirror Docker Hub, validates every index, config, manifest and layer byte through readback, and only then compares-and-swaps stable alias. The second invocation must reconcile the exact same digest without re-creating the tags/aliases. Uploaded receipts and fresh scan reports are non-publishable; the mock directory is discarded.

## Collision, interruption and reconciliation

The mock client supports no network addresses or credentials. Its local marker and registry-state files say that it is not a production registry. Read denied/ambiguous is a HOLD, not absence; unrelated namespace, immutable mismatch or missing immutability guarantee are HOLD before any write. Exact digest retry is idempotent; an immutable tag is never replaced or removed, even if mirror fails. Both registries' actual objects must be verified before aliases are changed. Alias policy uses explicit previous digest (or verified absence); a concurrent update does not get overwritten. In a partial alias error, rollback only the alias written by this attempt, conditional on its still being the attempted digest. If rollback is denied or another writer changed that alias, emit hold-partial-alias-manual-reconcile instead of claiming atomicity. No immutable release is removed.

Each attempt writes a distinct local receipt. Reconcile by rerunning the identical reviewed target, index and release tag against the same mock roots. In production, the receipt ledger must be append-only and independently durable. It must not assume cross-registry atomicity.

## Required owner onboarding: not executed

- Authenticate in the existing HHF account and verify the proposed GHCR and Docker Hub package names are unused or explicitly designated factory-owned, including private packages and existing tags. A 401/403, ambiguous 404, 429, timeout or private unknown cannot mean absent. Do not adopt unrelated existing packages; resolve collisions with the owner.
- Enable central main branch protection/ruleset with review, required validation checks, no direct bypass or force-push; protect workflow/catalog/policy changes and reviewers. Complete a negative fork/branch test. The repository is public and the rehearsal checks central main, but this code does not prove branch protection is configured.
- Create a dedicated protected central environment **production-promotion** restricted to main and owner-approved reviewers. Do not place release credentials in recipe repos, PR workflows, build/test jobs or this rehearsal. For GHCR only give the eventual reviewed publisher job packages:write and explicit package access; grant no repository administration permissions. For Docker Hub store an owner-issued narrow write/no-delete credential exclusively in that environment (or use service-supported federation once verified). No classic broad PAT. Do not create or print any credential.
- Independently demonstrate **registry-enforced immutable release tags** or atomic create-if-absent semantics for both destinations; ordinary GET then PUT is not atomic. If the registry cannot enforce no-overwrite, leave publication disabled. Hold unknown 404 or auth scope, inspect owner namespace, and verify access via disposable approved names before enabling. Never assume Docker Hub and GHCR have the same immutability capabilities. Do not purchase a plan to acquire immutability without owner approval.
- Implement the live adapter only after the owner has approved exact registry/account scope and the no-overwrite proof. Must copy tested OCI content with manifest/digest preservation, perform authenticated and unauthenticated manifest/index/blob readback and compare exact expected digests; fail closed if either registry rewrites content. No build during publication. Retain old immutable tags and old stable aliases until both registries verify. Cross-registry alias failure requires conditional compensation and explicit manual reconciliation if restoration is uncertain.
- Add a separate trusted signing job with id-token:write only in protected promotion. Pin the approved cosign binary/action by immutable SHA/digest and independently verify certificate issuer `https://token.actions.githubusercontent.com`, certificate identity `https://github.com/hhftechnology/hhf-image-factory/.github/workflows/promote.yml@refs/heads/main`, repository, workflow path/ref, environment and exact central commit; verify signed provenance binds recipe SHA and all platform/index digests. Acquire OIDC only after protected environment approval and successful independent scan. Verify cryptographically and against transparency log, including exact subject digest. Do not treat the mock receipt's policy fields as proof of signature or identity. Attest SPDX/CycloneDX SBOM and authenticated build provenance after final digest readback. Fail closed on an unavailable attestation registry or identity mismatch; no aliases until both signed/readback verified.

## Scope and proof

The local tests simulate authentic service metadata/ZIP streams, valid existing synthetic evidence and fresh scanner responses; they exercise the same verification and mock state machine, not the live GitHub transport, actual native hosted jobs, real registry or real signatures. The hosted workflow uses real GitHub REST and pinned scanners once a target is enabled. A production publication, IAM grant, secret, GitHub protected environment change, or keyless signing requires owner approval at that point. All workflow permissions remain read-only. Test the actual on-platform artifact metadata and storage redirect shape before calling hosted verification operationally proven; on disagreement fail closed. No runtime 11notes dependencies or new language packages were added.

### Independent archive binding and mock alias ownership

The independent verifier reconstructs canonical OCI descriptors from the
checksum-bound original Docker archives and compares the resulting receipt
and index against the provided layout. Matching rehashed compressed blobs
alone is insufficient: every layer is also checked against the tested
config's uncompressed rootfs diffID during OCI dependency/readback checks.
Temporary canonical conversion may require additional disk; insufficient
space is a HOLD, never a bypass.

Local mock immutable readback includes tag kind. A prior alias must contain
a nonempty exact index platform set and belong to the same target. Failed
CAS after observing changed state is ambiguous, so the mock leaves that
actor's state and reports manual reconciliation; only confirmed writes from
the locked attempt can be compensated. Production requires a real atomic
CAS/ownership or generation receipt, signature verification and an
independent registry readback. Digest equality alone is not write ownership.
