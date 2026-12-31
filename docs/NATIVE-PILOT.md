# Native four-pilot acceptance, not release readiness

The separate manual **Native four-pilot acceptance (non-publishable)** workflow runs on GitHub's standard native ubuntu-24.04 (AMD64) and ubuntu-24.04-arm (ARM64) runners. It does not change any target state in catalog.json, workflow-targets.json or promotion policy. It does not run for unrelated pull requests, accept caller-selected input, or upload any ordinary candidate archive. The only artifacts are pilot-evidence-<arch>-<run>-<attempt> logs and a receipt whose publishable field is always false.

## Immutable public recipe pins

| Pilot | Exact Git commit |
| --- | --- |
| Distroless | 5cf3bdbfd0ecafbcaca005214c7de0779f352128 |
| Go | 3fc13f2e2ed1dd4909dfdee475e127c2949d070f |
| Caddy | 5fabe5be5f8ed22a918dae5c59b9ae8a4f3db866 |
| Node | facb7cc29b26438b612e36e88fe8f121db715ac9 |

Distroless merged main pinned above has Git tree 836370a453706712ec56164d9f5daec1b742804c, byte-identical to the previously tested PR head e631262fe072871842bdd509dce16351faa590cb. All four public commits were fetched and verified locally. No mutable branch/tag fallback is permitted. The fixed allowlist lives in scripts/native-pilot.py and requires a reviewed code change to update.

## Exact dependency chain and native proof

1. Dispatch manually from central main; the workflow restricts repository/ref and contains only contents:read, no signing identity, no release credentials, no registry publication.
2. Before any build, the harness requires the requested platform, host CPU, GitHub runner architecture, local default Unix Docker socket, and daemon architecture to agree. It accepts only the configured single local running BuildKit worker; no emulated architecture or remote builder, no QEMU setup. A mislabeled runner fails rather than producing an emulated result.
3. Fetch each fixed public recipe with anonymous Git, verify the exact reviewed commit and clean worktree; check required Dockerfile and tests/smoke.sh are regular in-tree files. Each build runs once, with the selected native platform and a random local-only tag, preserving the exact recipe Dockerfile and smoke script. OCI recipe revision and repository labels are attached to bind identities.
4. Build and smoke Distroless then Go. Verify Docker config IDs, architecture, labels and exact rootfs diffIDs before/after successful smoke, even when smoke output is empty. Save the *tested* foundation once, use the existing verified OCI converter to validate config/layer bytes and create local named contexts with exact manifest digest. No dependency image is pushed/pulled under an HHF registry tag; these contexts are local exact bytes.
5. Build Caddy and Node from the two named local OCI contexts, with fixed BASE_IMAGE and GO_IMAGE arguments mapping directly to the context manifest digests. Compare final runtime diffID prefix against the tested Distroless image; check foundation archive SHA256 before recording each app test. Run each checked-in tests/smoke.sh without rewriting it, recheck identical tested image config afterward and record exact foundation manifest hashes. Caddy and Node use the approved Go context for compilation and approved Distroless context for runtime. Other official pinned upstream dependencies remain the ones declared in the reviewed recipe.
6. Remove only tags created and identity-verified by this run. The temporary recipes, OCI layouts and Docker archive copies are deleted; no archive is exposed as a candidate artifact. Any build, dependency, smoke, architecture or cleanup error prevents native-pilot-pass.

## Proof and limitations

Local verification covered all four exact public smoke shell scripts with bash -n, the merged Distroless tree identity, the real CLI refusing ARM64 on the AMD64 workstation before any Docker build, and unit tests covering fixed pins, native runner/daemon/builder proof, one build each, dependency context binding, exact Distroless prefix, false success and archive mutation refusal, cleanup and no publication. The build sequence unit tests mock Docker; no hosted native ARM64 run occurred here. Pinned Actionlint validates the workflow. The real hosted workflow must be run and observed on both native architectures before reporting cross-architecture acceptance. This gate is functional only: full licensing, fresh independent CVE scans, actual authenticated registry collision checks, protected owner approval, immutable release tags, trusted provenance/signatures and promotion remain mandatory. A pilot receipt is not acceptable promotion input.
