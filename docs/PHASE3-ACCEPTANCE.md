# Phase 3 local acceptance — 2026-12-31

**No release authorization.** The authoritative catalog accounts for 135 images,
28 defined targets and zero ready targets (22 blocked, 113 pending images).
The central factory can plan, poll reviewed source metadata, validate candidate
receipts and rehearse promotion without credentials. It cannot publish a release.

## Delivered central automation
- Namespace preflight separately checks authenticated repository and package
  inventories, with a bounded creation proposal and fail-closed collision policy.
- Daily official-source polling uses immutable, reviewed baselines; only Caddy
  is enabled for now. Source hints are not redistribution authorization.
- Hosted promotion independently binds the actual tested archive to canonical OCI
  bytes, rootfs diff IDs and a fresh independent scan. Mock promotion verifies
  immutable tag kind, exact prior target/platform and ownership-safe CAS rollback.
- Released-digest CVE maintenance is review-only and requires trusted release
  evidence; no released digest is enrolled yet.
- The new central-main manual workflow uses native AMD64/ARM64 runners for the
  exact four reviewed foundation/app recipes. No registry writes, QEMU,
  credentials, or publishable artifact are allowed. Hosted execution is NOT
  performed until the workflow is reviewed and merged.

## Independently staged recipe evidence
The catalog receipt is descriptive, not a readiness claim. Recipe source and
test artifacts are staged separately; hashes identify the exact local material.

| Batch | Native AMD64 result | Remaining gates |
|---|---|---|
| Alpine, Debian, Ubuntu, Python, Rust, PHP, PHP-FPM, ash, chown, apk, apk-build, alpine-build | 12 smoke tests passed on pinned official base-derived candidates | Full corresponding source, licenses/trademarks, native ARM64, scan and signature |
| Redis | Core-only AGPL source build; authenticated state, cold backup, upgrade, rollback, replication, TLS passed | Complete source delivery, license review, ARM64, scan |
| Beszel, Prometheus, Syncthing, AdGuard | Four actual application-specific native test runs passed | Complete distribution and native ARM64 gates; further feature coverage |
| Pocket ID | OIDC discovery, SQLite migration, restart passed | Full passkey/token, PostgreSQL, multi-replica acceptance HOLD |
| Rclone, LEGO | Not built | FUSE/native mount and ACME renewal lifecycle test HOLD |
| Newt, Gerbil | Two exact-source native builds, Go checks, restricted smoke and partial real Pangolin compatibility passed | Full private traffic, CLI, group lifecycle, ARM64, licensing and scan |
| Pangolin CE, Pangolin CLI | Not built | File-level commercial closure, pnpm equivalence and complete group acceptance HOLD |

Alpine signed package refresh reduced strict scanner findings from 14 High
matches across five CVEs to five High across two CVEs. The independent high
severity gate returned exit 2; CVE-2026-157324 and CVE-2026-120664 remain.
No waiver or security downgrade is approved. The old GHCR Alpine package
still exists; Distroless has no old package overlap on either registry.
The newly merged Distroless recipe remains intact.

## Integrated verification
- Go vet, race tests (81.3% statement coverage) and Go build passed.
- Catalog validation: 135 images / 28 targets / 0 ready.
- Workflow-plan validation and 69 Python tests passed.
- Pinned Actionlint passed all six workflows; checksum-verified golangci-lint 2.16.0 reported zero issues.
- Hosted native ARM64/AMD64 workflow, production registry immutability/CAS,
  cryptographic real-release signer, protected environments and scoped
  app credentials remain unverified or not activated.

## Next action
Review the central draft before owner merge. Native hosted tests are a separate
acceptance gate. Re-check authenticated collisions and obtain approval for
the exact new repository batch; never overwrite any existing HHF name. Keep
all release secrets in the central protected environment. Resolve license
holds and verify actual registry immutability behavior before activation.
No package publication, new repo creation, secrets, IAM or production writes
were performed by this phase.
