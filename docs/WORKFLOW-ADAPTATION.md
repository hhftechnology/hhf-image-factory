# Reviewed build workflow — Phase 1, without publication

This factory uses a centrally reviewed architecture-specific build, integration-test and vulnerability scan workflow. Retained licensed material and exact provenance are recorded in [third-party notices](../LICENSES/README.md).

## Why the stages differ

| Upstream behavior | HHF candidate equivalent |
| --- | --- |
| Native matrix amd64 + arm64; arm/v7 on ARM runner | Same architecture mapping; ARMv7 compatibility QEMU image pinned by OCI digest. Each reviewed target declares its own platforms. |
| .json metadata generates APP_VERSION, APP_ROOT, APP_UID/GID, APP_<dependency>_VERSION, major/minor, etc. | Every required APP_* value must be explicitly recorded in an immutable, reviewed target build plan; no fetch of an upstream mutable latest.json. |
| Buildx, private temporary CI registry for test staging | Buildx once then archive the loaded local image; reload exact image, compare configuration ID, run recipe test against this artifact. |
| Compose integration with readiness checks | Mandatory recipe-specific reviewed test, including original Compose stages when applicable. Missing test fails. No silent skip, no build during recipe smoke, no pull of candidate tag. |
| Grype scan with CPE matching | Syft JSON from tested archive, then Grype SBOM scan with high/critical threshold and CPE matching. Vulnerability DB remains current; scan failure prevents candidate evidence completion. |
| Merge architectures, tag, upload, release, README updates and direct master pushes | Deliberately disabled until a dedicated promotion design is approved and tested. |

The upstream workflow's MIT notice is distributed here. No executable upstream workflow, third-party recipe-provider action or image dependency is imported. A dependency graph must be reviewed separately; rewriting namespace strings alone is insufficient.

## Invocation / catalog integration

The central catalog's target/dependency graph and pinned reviewed source revisions are authoritative. Generate `catalog/workflow-targets.json` as the reviewed build-plan derivative from that graph and the exact HHF recipe commit after dependency readiness, pinned base digests, build-argument resolution and recipe test review. Do not list unreviewed or unbuildable targets. No runtime network fetch may alter the reviewed plan. The generated file is intentionally empty in Phase 1: no pilot's dependency closure or exact build has yet been verified. A dispatch to any unconfigured target is refused, not treated as a successful no-op.

Record the target ID (`slug/variant`), repository (`hhftechnology/hhf-image-<slug>`), immutable 40-lowercase-hex `sha`, upstream `source_commit`, `source_sha256` (`sha256:` + 64 hex), relative `context`, `dockerfile`, explicit string `build_args` (names `APP_*` plus `BASE_IMAGE`, `GO_IMAGE`, `NODE_IMAGE` restricted to exact allowed HHF or official Docker library OCI digest references), nonempty `platforms` subset of linux/amd64, linux/arm64, linux/arm/v7, and relative `test` path. No additional fields are accepted. The repository must contain every required recipe file. The smoke test is a reviewed Bash script that accepts the local image tag as its sole argument and through IMAGE environment. A test's Compose configuration must use this local candidate without pull or build (e.g., `docker compose up --no-build --pull never --wait`, then specific functional checks and teardown). Record all variant-specific args, not just APP_VERSION. The Go catalog planner must approve every enabled target and its dependency closure, and the derived workflow entry's recipe commit, source lock, repository, platforms and APP_VERSION must match exactly. Both the dispatch resolver and native build runner rerun the Go check; the empty allowlist cannot activate pending targets. No secret values in the plan.

Dispatch the candidate workflow manually from central main with the target ID and its exact allowlisted recipe SHA. The protected main workflow code, explicit reviewed SHA and isolated secretless job constitute the trust boundary. Avoid unreviewed recipe tests even if a developer claims they are safe. Candidate workflow checks Git commit, working tree and local test paths. A native-architecture job builds one local image, saves a Docker archive, removes test tag, reloads archive, verifies configuration ID, tests, checks archive hash again, scans SBOM and uploads success evidence. It does not claim the Docker archive has a publishable OCI registry manifest digest. No GitHub artifact should be regarded as a signed image, verified registry image or complete build provenance.

Evidence includes archive hash, loaded image config ID, recipe SHA, architecture, build arguments, test log, SBOM, CVE scan and SHA256SUMS. Candidate artifacts are created only after successful test/scan/evidence. Failed reports are separately marked not promotable. Artifact retention is limited to 30 days.

## Dependencies

- Existing upstream stages already used Buildx and Grype. Docker CLI, buildx and standard-library Python implement the resolution/build logic without JS or Node package installation. Pinned official checkout, buildx, QEMU and upload-artifact actions supply GitHub-hosted build/evidence mechanics.
- Syft SBOM action provides a standard inventory of exact artifact contents; this replaces ad hoc package enumeration. The standard library cannot inventory arbitrary image package ecosystems securely. Both scanner and SBOM action references and tool versions are pinned; BuildKit and binfmt images use verified OCI index digests.
- Actionlint is a pinned CI validation tool only; generic YAML parsing cannot validate GitHub expression contexts, runner matrix semantics, or shell snippets.

## Protected production promotion design (not enabled)

Separate promotion from builds entirely. After user authorization, require a protected central environment with designated reviewers, branch protection for main and narrowly scoped registry credentials exposed only to an authorized promotion job. Consume an exact successful run ID, commit, target, architecture set and individually verified SHA256SUMS. Independently reconstruct/verify exact OCI manifest/config/layer identities from already-tested archives without rebuilding; rescan if evidence expires, require policy compliance on every platform, reject missing/extra artifacts. Establish native OCI digest evidence and verify the registry's eventual manifest/index digest matches the approved candidate identities before enabling tags. Require immutable version tags and collision protection. Sign and attest only after these checks and promote only proven digests. Secretless build jobs and PR jobs must never have access to registry publishing credentials, signing keys or broad API credentials. The local Phase 2 rehearsal validates exact archives and prepares verified OCI layouts and dependency contexts; see [Phase 2](PHASE2.md). No registry login or package write is enabled.

## Verification and limitations

Run `python3 scripts/workflow-plan.py validate`, `python3 -m unittest discover -s tests/workflows -v` and `go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 -color=false .github/workflows/build-candidate.yml .github/workflows/validate-workflows.yml`. Unit tests cover authoritative catalog lock matching, duplicate JSON keys, target admission, exact SHA, malicious paths, invalid platforms, bad build-arg keys, duplicate target, mandatory recipe path, pinned actions and prohibited write/publication keywords. The action and tool pins were checked against their official public Git refs, and scanner action input names were checked at the pinned commits. No real GitHub runner, image build, scanner run, image publication, signing or promotion was performed under the Phase 1 approval. Actual runner infrastructure, artifact size, and pilot runtime acceptance remain open until the recipe dependency closure and builds are authorized.
