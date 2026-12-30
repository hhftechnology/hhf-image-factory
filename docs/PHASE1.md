# Phase 1 implementation and validation

Snapshot: 2026-12-30 (IST). 135 prospective entries, 126 pending, 9 blocked, 5 explicitly inventoried default targets, 0 ready, 0 published images.

## Pilot repository evidence

| Pilot | Source recipe baseline | Independent HHF commit | Native AMD64 smoke |
| --- | --- | --- | --- |
| [Distroless](https://github.com/hhftechnology/hhf-image-distroless) | 10f46b29bda414da20e5aecfad0f47d62ebb656f | e7048527ff8243018e8f0103852d8320b5fc2520 | PASS: UID/GID, CA, timezone, no shell, read-only and temporary storage |
| [Go](https://github.com/hhftechnology/hhf-image-go) | 679927a883bfdbfc8bcb052b271875d3ab832c56 | 3fc13f2e2ed1dd4909dfdee475e127c2949d070f | PASS: Go 1.27.5, Git 2.56.1, offline static build and execution, read-only non-root |
| [Caddy](https://github.com/hhftechnology/hhf-image-caddy) | 021fe42eb25489b9611627f189d553831d99bd92 | 5fabe5be5f8ed22a918dae5c59b9ae8a4f3db866 | PASS: source build 2.11.9, config validation, both HTTP endpoints, rootless read-only |
| [Node](https://github.com/hhftechnology/hhf-image-node) | 2edded04908f5b5ad9fc8a265df32503e205aa2d | facb7cc29b26438b612e36e88fe8f121db715ac9 | PASS: Node 24.24.0, pnpm 10.30.3, real main.js and frozen-lockfile startup, crypto, missing-app refusal |
| Redis | 50e6f7960a83a42c25cb00d1c7abde6cffae7882 | Not created | HOLD: original integration retained separately; Redis 8.12.2 AGPL/other licenses and module corresponding-source obligations unresolved |

All five baseline recipe root LICENSE files were verified as MIT. Copyright and license notices remain intact in the four new repositories, and original workflows are inert reference snapshots, not executable CI. The exact runtime upstream/component licensing and corresponding source/notice closure remain release gates. The four recipe repositories were confirmed public, non-forks, independently rooted at their stated commits; no existing repository was overwritten. No ARM64 runtime test was performed on the current AMD64-only lab. Distroless specialized variants and other reference workflows are deferred, not claimed complete.

GitHub repository names were checked through the owner account immediately before creation. The signed-in GitHub Packages view (all visibilities) showed no pilot package collision. Anonymous Docker Hub lookups returned 404 for all five proposed slugs, but this does **not** establish private namespace clearance. Verify signed-in Docker Hub before publishing. No package even attempted creation; every target is pending/blocked.

## Factory gates

- Go 1.27.5: gofmt, vet, race-enabled tests, build (86.3% statement coverage); SHA-verified golangci-lint v2.16.0 with zero issues.
- Strict JSON catalog test: malformed fields, duplicates, cycles, unreviewed or colliding destinations, missing immutable pins; planner rejects unready targets and dependencies.
- Python workflow tests: 12 cases including manifest authority, immutable foundation references, action pin/fail-closed policy and exact build/save/reload/test sequencing with tamper refusal.
- Workflow syntax: pinned Actionlint v1.7.12 passed. Actual candidate build on a hosted runner, Syft and Grype scan acceptance, and registry promotion not executed. Local smoke is not registry acceptance.

## Explicitly deferred

- Publisher credentials/application installation and CI IAM; package creation, promotion, signing and release provenance attestation.
- Authenticated/private Docker Hub namespace clearance, and final repeated registry/tag checks before publishing.
- Upstream polling, version comparisons, automatic update PRs, dependency rebuild dispatch, dependency artifact handling for initial foundation bootstrap without published base images, native multiarchitecture candidate integration and full production scanner/promotion failure tests.
- All nonpilot imports and Pangolin-family entries; Redis upstream distribution source and variant completeness review.
- Existing HHF repository or image migration, deletion, overwrite, or production service change.

This is the initial foundation and four locally demonstrated recipe repositories, not the completed 135-image publishing system.
