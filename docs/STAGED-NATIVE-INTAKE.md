# Hosted native intake before recipe repository creation

This preflight is for reviewed **source-only** recipes that do not yet have a public recipe repository. It eliminates heavy local Docker/Kiri builds. Existing four-pilot and publishable-candidate workflows remain unchanged; intake is not promotion.

## Trust boundary

- Use original HHF packaging with independently verified exact official source/artifact signature evidence and reviewed legal notices. Verify source-only redistribution before placing candidate bytes on GitHub. The factory is public: intake PR source is public even though an individual recipe repository is not yet created.
- Use an owner-authored, same-repository central branch named intake/<batch>. A reviewed central PR may add at most five candidates, only new intake/<canonical-slug>/ files. No workflow, script outside intake, existing file, policy, catalogue or registration change is allowed. The exact PR head is the test subject.
- Owner-authorized dispatch is explicit **test-only review** of the exact staged source. Never dispatch externally supplied or unreviewed Dockerfiles/smoke scripts. The runner binds reviewed signature evidence files, hashes and notices, not a generic independent signature/legal certification. It never approves a repo name or release.
- Only self-contained canonical default recipes supporting both linux/amd64 and linux/arm64 with immutable digest-pinned foundations (or scratch / previous local build stage) and one-argument smoke are admitted. Build RUN networking is disabled. Source-built/artifact-derived recipes must use executable literal BuildKit ADD --checksum with the exact approved official archive URL/digest; base-derived recipes must use their reviewed digest in executable FROM. Alternative frontend directives, unknown/external COPY or mount stages, numeric FROM/mount sources (only COPY accepts a numeric earlier stage index), dynamic FROM, remote ADD without exact checksum, fixture images, extra smoke arguments and networked package assembly are unsupported HOLD. DNS Sync currently needs a separately reviewed pinned ARG-stage and fixture adapter; it is not admitted by this gate. Vendor-CDN source metadata outside the existing approved generator contract remains HOLD. HHF foundation dependencies, other platforms, mutable external base tags, binary files or more elaborate setup remain HOLD for a separately reviewed preflight. The authoritative canonical/explicit neutral distribution alias must match and cannot be blocked/already registered.

## Stage exact source-only files

Use raw Git blob bytes from the clean reviewed original local repository rather than a working-tree export that may rewrite line endings.

    intake/<canonical-slug>/
      manifest.json
      metadata.json
      review.json
      evidence/
        signature-verification.json
      recipe/
        Dockerfile (or arch.dockerfile)
        tests/smoke.sh
        LICENSE
        PROVENANCE.md
        README.md
        .gitignore
        .gitattributes
        .dockerignore
        ... other reviewed original tracked source files ...

metadata.json is the exact central recipe-scaffold metadata for this candidate, including official source identity and variant definitions. Initially untested metadata must mark every evidence status pending or hold, with Compose null; passing evidence is refused. The existing generator requires passing runtime evidence before producing a Compose example; omit Compose if not yet applicable. After hosted testing, reconcile evidence centrally and generate appropriate Compose/README, preserving the tested runtime source bytes. Do not claim a later documentation-only commit was built without verifying its source delta.

review.json binds the independently verified upstream proof to exact source metadata:

    {
      "schema": 1,
      "source": "<exact object copied from metadata.json source>",
      "verification_method": "signed-git-commit",
      "signature_evidence": [{"path": "evidence/signature-verification.json", "sha256": "<64 lowercase hex digest of actual reviewed public evidence file>"}],
      "notice_paths": ["LICENSE", "PROVENANCE.md", "LICENSES/<required upstream notice>"]
    }

Replace the example string with the actual metadata source object. Supported review methods: signed-git-commit, gpg-release-signature, signed-checksum, sigstore-attestation. Every evidence file must be a named, redacted, regular tracked UTF-8 text file with exact digest; all such files must be referenced, and must contain real independent verification records; never invent a signature result or copy credentials into the stage. Include all protected license paths specified by metadata and any other required notices. The runner binds these records and verifies exact protected notice bytes, not legal completeness or signature identity assertions themselves.

manifest.json binds the staged recipe to reviewed original clean recipe commit and all tracked files:

    {
      "schema": 1,
      "slug": "<canonical slug>",
      "distribution_name": "<exact catalog alias or canonical name>",
      "original_recipe_commit": "<40 lowercase hex source baseline equal to metadata recipe_commit>",
      "staged_tree_commit": "<40 lowercase hex final original local clean tree commit>",
      "fixture_images": [],
      "metadata_sha256": "<64 lowercase hex of metadata.json bytes>",
      "review_sha256": "<64 lowercase hex of review.json bytes>",
      "files": {
        "Dockerfile": {"mode": "100644", "sha256": "<64 lowercase hex>"},
        "tests/smoke.sh": {"mode": "100755", "sha256": "<64 lowercase hex>"}
      }
    }

List every recipe file (not just the two illustrated), exact Git blob mode 100644/100755 and SHA-256. Bind all staged source bytes to the original clean commit using the original repo's Git tree and manifest. The original recipe commit must equal metadata recipe_commit; staged_tree_commit separately records the final clean local tree (including generated docs). These are reviewed source records, not independently certified ancestry; native evidence independently binds the actual central PR commit and full staged byte inventory. Staging must not alter licensed notices or source recipe to make intake green.

Do not include images, compiled archives, keys, binary files, .git, symlinks/submodules, external workflow changes or secrets. Candidate limit: 100 recipe files, 512 KiB/file, 8 MiB selected source; central archive limit 16 MiB compressed/64 MiB expanded. Loaded local image limit 2 GiB before smoke/scan; scanner archive limit 2 GiB + 128 MiB and each retained scanner report 32 MiB. Exceeding bounds is HOLD, not permission to raise gate limits silently.

## Run only after this workflow is reviewed and merged

Open the central intake source-only PR, verify exact head and dispatch from **central main**, one candidate at a time:

    gh workflow run staged-native-intake.yml --repo hhftechnology/hhf-image-factory --ref main \
      -f slug=REVIEWED_CANONICAL_SLUG \
      -f intake_pr=EXACT_PR_NUMBER \
      -f intake_sha=EXACT_40_HEX_PR_HEAD

This workflow has no pull_request or schedule trigger. It rejects forks, non-owner actors, non-main workflows, wrong/stale PR SHA, non-intake additions, changed catalog/control files, archive replacements, mismatched Git blob identity, misleading generated docs and missing provenance/license records. A lightweight read-only resolve job runs before allocating native runners. Each native job repeats exact source validation rather than consuming a mutable artifact. Anonymous public GitHub JSON and fixed codeload archive reads are bounded; no Git credentials or registry credentials are supplied.

For each candidate, GitHub ubuntu-24.04 and ubuntu-24.04-arm runners execute concurrently (maximum two native jobs, 60 minutes each). Reuses existing pinned native architecture/local socket/buildx proof, exact image labels and identity checks, and checksum-pinned Syft 1.58.0 / Grype 0.124.0 scanner verification, including archive and executable identity recheck after the candidate runtime test. Only a local unique image tag is built and loaded. Image identity must remain unchanged through exact runtime smoke and scan. A scan cannot pass unless both bounded evidence reports are retained and their exact digests match the scanner receipt. No QEMU, remote Docker, privileged build entitlements, registry login, registry pushes, candidate image artifacts or release assets.

## Evidence and follow-through

Read the two exact GitHub run/attempt receipt artifacts; verify run head, architecture proof, tested image config, staged manifest/file hashes, build and smoke logs and strict scan results with evidence hashes. Only intake receipt, build/smoke logs, SBOM and vulnerability report are uploaded, only after exclusive regular-file creation, bounded UTF-8/JSON and SHA-256 verification, and clean trusted checkout recheck. Candidate smoke runs as a trusted owner-reviewed host script on a disposable runner with Docker socket access: this is not a hostile-code sandbox. No secret/token env is passed to candidate commands. Observed evidence or checkout tampering holds the result and blocks upload; never dispatch untrusted scripts. Temporary local scan archive is never uploaded or published. Ephemeral runner teardown and exact inspected image tag cleanup apply.

- Both native receipts must demonstrate actual runtime pass for source-only admission; failed readiness or one missing architecture holds that candidate.
- Strict security scan HOLD is distinct from runtime pass. Source-only review may proceed only under existing owner-approved security-held source policy; no security waiver or publishable receipt is produced.
- Before individual source repository creation, independently recheck exact candidate name across authenticated GitHub/Docker Hub/GHCR, source integrity, signed-source review/legal notices and owner constraints. This preflight never claims name availability, licensing closure or rollout readiness.
- Later image publication still requires authoritative catalog/recipe commits, exact final native/build/scan/signing/licensing/registry checks and separately approved promotion. Central-intake images identify the factory staging commit, not an eventual individual recipe commit; they are intentionally **non-publishable**.

The workflow itself is local/test-fixture validated only until owner merge and an explicit reviewed candidate dispatch. No candidate source was uploaded or tested on a real runner by adding this workflow, and no local Docker/Kiri workload is needed.
