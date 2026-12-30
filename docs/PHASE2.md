# Phase 2: secretless promotion and foundation bootstrap rehearsal

Status: locally demonstrated; production release remains disabled.

## Factory changes

- Candidate readiness is a prerequisite-only gate. A pending downstream consumer no longer blocks an approved foundation candidate. Change-impact planning still fails closed on incomplete downstream readiness.
- Candidate CI now checks all checksums, exact target/source/recipe pins, tested image identity, nonempty SBOM, scanner version and matching image, scan severity cutoff, valid fresh scanner database, scan age, absence of unapproved ignored matches, and high/critical/unknown severity refusal before uploading success evidence.
- Offline assembly verifies Docker archive config and compressed/uncompressed layer identities (including each rootfs diffID), architecture, recipe labels and scan evidence. It emits an OCI layout and deterministic architecture index without rebuilding the image, tagged with a receipt whose publishable field is always false.
- Local dependencies may be resolved from the verified predecessor layout by expected index digest, recipe revision, native platform, manifest, config and layer digests. BuildKit named contexts support this without a published base image. Hosted runner artifact retrieval, authenticated workflow provenance and release promotion are not implemented by this rehearsal. Never treat a self-created receipt as trusted release authorization.
- No publication credential, IAM change, registry writer or tag mutation is included.

## Actual native AMD64 evidence

The initial Distroless archive was built once, saved, removed/reloaded and verified by its exact Docker config ID. Functional rootless/read-only smoke passed. Syft v1.58.0 found zero package records; Grype v0.124.0 reported zero matches. This was a false-confidence gap, not a security acceptance.

A local Distroless recipe revision 0242c1eead867e99f0523538a7cfa33aeb829bd9 retains only the three relevant package database records and Alpine OS identity, not the APK package manager. A fresh build, archive reload, enhanced runtime smoke and actual scan succeeded:

| Field | Observed result |
| --- | --- |
| Config digest | sha256:a66b6156c3ec5ec8d36abf0d4b9b644e206e8fa32b1e67395f6e94f10b7c9dd9 |
| Tested Docker archive | sha256:f6bd32c4f6f0112f622406f86b8b5b4251eff058a0315cda92b8a9aa1aafcaec |
| Syft components | ca-certificates 20261020-r0; ca-certificates-bundle 20261020-r0; tzdata 2026f-r0 |
| Grype database | valid; built 2026-12-30 06:20:26 UTC |
| Grype matches | 0 across the three catalogued components |
| Offline OCI manifest | sha256:71b0fb1edce354362affcbdc67c527bc36bfa0440ae91f306ea0650c2f692652 |
| Offline OCI index | sha256:3c5f34343e1984b496be1038cdb84c0f17f6abec9b5b4f003972beec27e32902 |

The actual zero-component report was refused by the tightened checker. The fixed archive produced a non-publishable local OCI layout. A real child container built via a local OCI named context inherited exactly the tested foundation diffID, sha256:5a2a6d9096fef3323c84008322f1f57e3f67fb006a0c751a20d6eda749d01285, and added one application layer. Its live runtime probe passed, including rootless identity, CA roots, timezone, package inventory, no shell/package manager and read-only enforcement. No external registry was involved. The local recipe archive hash used in the bench is not a claim of official upstream binary distribution clearance.

## Tests and remaining gates

Go vet/race/build, catalog and actionlint pass. System exercises real AMD64 runtime+scanner+OCI dependency stages. The multiarchitecture OCI tests are synthetic fixtures, not actual ARM64 runtime runs. The local promotion receipt is deliberately non-publishable. A protected runner must independently obtain authentic successful build-run artifacts, verify artifact identity and workflow provenance, rescan current images, verify runtime platforms, verify full upstream license/notice closure and registry collision checks, then use a separately authorized narrowly scoped publisher. Verify OCI registry readback, immutable tag no-overwrite and signing/attestation before releasing.

## Independent sourcing

The 135 catalog names remain. Current catalog sources are verified official project URLs only; unverified official upstream sources are not assigned. Candidate-source discovery is deliberately separate from readiness. All third-party legal notices remain preserved in the notices directory; no imported upstream Git history was used.

The separate catalog/source-discovery.json queue contains 126 unresolved entries, 57 with candidate URLs. Of 53 distinct GitHub candidate URLs, 51 repositories were verified to exist. This does not establish official ownership or license clearance. No entry is promoted by this file.
