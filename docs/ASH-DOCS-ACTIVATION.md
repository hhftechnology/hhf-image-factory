# One Ash README-only pilot (not authorized or activated)

The factory and target are distinct authority boundaries. This PR supplies the
secretless validation path only; all live enrollment and publication switches
remain unchanged and disabled. No recipe workflow is installed by this PR.

## Verified baseline

- Factory repo ID 1518475798, merged main ded1cdf13ca2c5ac8ce6599e571f3a066dbd1d06. The full
  Validate factory gate (App 15368, workflow 474718464) succeeded on that exact main.
- Ash is canonical ash/default, repo hhftechnology/hhf-image-ash (ID 1519239698).
  Owner PR #1 contains one modified README only, exact base da7a76462a2f7d0e2417d03036e634905f089e6d,
  head c389d18109c3f7969f57577c9a6ecea4c97af506. The merged central renderer independently generated
  the exact 4,730-byte README (Git blob 67aac870fcc13941ac9bb3f7e65f0fc9267337ab).
  The complete public digest observation is in ash-docs-pilot.json. Native runtime
  passed, but four High findings on both architectures and source/notices obligations
  remain held. This is documentation maintenance, not image release readiness.
- Both mains were unprotected, no rulesets. The existing main-only production-promotion
  environment has the existing private App key and App ID variable; values of secrets
  were not accessed. Actual non-secret App ID 6478069, bot ID 375892830/login
  hhf-image-factory[bot]. The private app was registered but not installed. Its settings
  require owner reauthentication (GitHub sudo/passkey); current requested permissions
  could not be verified. No permission or repository setting has changed.
- Existing Ash CodeRabbit reviewer coderabbitai[bot] (ID 136622811, App 347564)
  submitted COMMENTED, not APPROVED. Socket checks App 156372 succeeded; Devin legacy
  status succeeded. The old PR is owner-authored, so cannot be auto-merged.

## One-time coordinated bootstrap, only after owner approval

1. Review and merge this central bootstrap PR. The fleet Validate job runs on every
   central pull request and main push, with a separate exact manifest/asset-only
   owner-merged push selection guard before any plan. Existing full writer authorization
   and centrally scoped proof token remain unchanged. Required checks must run on
   all PRs before adoption as mandatory protection; do not count neutral/skipped.
2. Reauthenticate GitHub only to inspect the private App's current settings. Approve
   deployment solely on the two numeric repositories above. Request **Contents read/write,
   Pull requests read/write, Administration read, Actions read, Checks read,
   Commit statuses read, Metadata read**; no Workflows write, package/registry,
   administration write, secrets, or organization access. Verify exact accepted
   scopes and installation repository list after owner consent. Current one central
   production-promotion main-only environment is reused. No per-repo secrets.
   Central proof token scopes read-only to central; recipe writer token scopes
   to exactly Ash; no credential is passed to the target CI.
3. Before installing a target bootstrap workflow, require owner-reviewed separate
   bootstrap PR and independent approving review. Render scripts/ash-docs-proof.yml.template
   by replacing its two @@FACTORY_VERIFIER_SHA@@ occurrences with the full immutable,
   reviewed factory commit containing this verifier, then lint the exact result.
   Destination .github/workflows/ash-docs-proof.yml. Target CI must never use a
   floating factory branch, checkout recipe PR code, execute recipe scripts, or
   receive App/registry secrets. The code requires the target workflow blob unchanged
   on protected base and PR head, exact protected central main and both latest
   validation jobs, exact centrally reviewed fleet manifest/assets, one registered
   target, exact PR author/repo/base/head/tree, canonical metadata, and reproducible
   README bytes. The existing ephemeral GITHUB_TOKEN is read-only. Hosted cross-repo
   public API evidence is not yet tested; refusal means HOLD, never a broader token.
4. Protect **central main** with exact unique app-bound checks:
   Validate factory gate (15368, workflow 474718464/path validate-workflows.yml)
   and Validate fleet rollout (15368, workflow 475690227/path fleet-rollout.yml). The auto-merge central guard independently verifies both exact push workflow IDs, current-head run, latest attempt, unique hosted validation job and GitHub check-run identity; missing/downgraded fleet protection or proof holds.
   First verify actual current-main and PR checks succeed, then enforce branch
   requirements: strict up-to-date, at least one independent approving review,
   dismiss stale reviews, require approval after latest push by another reviewer,
   resolve conversations, enforce administrators, no bypass apps/users/teams,
   no force pushes/deletions. No rulesets with unverified bypass semantics.
   Central policy/configuration changes are **not** eligible for automatic docs
   approval; keep one independent central review and owner decision for activation.
5. On **Ash main**, first bootstrap under independently reviewed branch protection
   with existing applicable checks; do not require a workflow check that has never
   existed. After its actual hosted success, require exactly app-bound
   HHF Ash deterministic docs gate (GitHub Actions 15368, read back numeric
   workflow ID .github/workflows/ash-docs-proof.yml), CodeRabbit (347564),
   Socket Security: Project Report and Socket Security: Pull Request Alerts
   (both 156372). Verify these names/App IDs actually succeed on the new exact
   PR, then enforce the same strict review/no-bypass controls. The verifier check
   is a CI role, independent review is CodeRabbit's actual APPROVED state, Socket
   is security evidence. The Ash profile enforces these exact four contexts/App/role identities, exact CodeRabbit reviewer ID, fixed docs-only lane and actual CI workflow registration, canonical workflow blob and verifier SHA, PR run/job/step provenance. Before minting any target token and again before merge, the independently scoped central read token proves the verifier SHA is an ancestor of (or equal to) the exact protected factory main and every trusted verifier/template/renderer dependency has the same regular Git blob and verified bytes as that current main. A syntactically valid pin and matching rendered workflow are not self-authorizing. Record workflow_id, workflow_path, verifier_sha, workflow_blob_sha, exact runtime_steps and the CI receipt workflow_run_id/job_id. Never relabel CodeRabbit as CI or rely on a legacy
   success status. If a check is absent, neutral, skipped, stale or unsuccessful,
   stop. The dedicated gate only admits factory-authored README-only rollout
   PRs; other changes require separately reviewed bootstrap and cannot bypass
   this protection.
6. Independent review without a per-recipe manual click: CodeRabbit's documented
   automatic approvals are off by default. With owner approval on **Ash only**,
   verify the existing subscription/feature supports minimal-risk approvals,
   enable automatic approvals with max_merge_risk=minimal, approve_on_skipped_review=false,
   allow_author_approval=false, leave blocking severity at default, review bot PRs
   (no ignored bot skip). Deny automatic approval for changed paths other than
   README.md; validate that policy on a safe test. Do not globally enable approvals
   or request an approval from the PR author's identity. Actual GitHub REST review
   must show APPROVED by allowlisted numeric reviewer ID and exact head, no unresolved
   threads, and branch protection must recognize the approval. A COMMENTED or green
   check alone is not approval. Review service risk/plan uncertainty or rate limits
   remain HOLD. Official reference:
   https://docs.coderabbit.ai/reference/configuration#automatic-approvals
   If the existing provider cannot approve independently, use a separately approved
   central-only reviewer App, with a separate private key in a protected central
   environment (no recipe secrets), only one target installation, Contents read and
   Pull requests write; no Contents write, workflow, administration, registry, or
   author/merger token. It must independently reproduce the full reviewed central
   intent/README bytes, exact immutable head and complete regular-file tree, verify
   all pinned checks, and issue APPROVED with that exact commit ID and no skipped
   result. The author/merger cannot mint that reviewer token. This is a separate
   reviewed implementation, not provisioned by this PR. No bypass or broad grants.
7. Bootstrap workflow merge changes Ash main SHA. Re-read the exact new main,
   verify Dockerfile/source/fixtures unchanged (except the specifically reviewed
   bootstrap workflow/config), repin catalog recipe_commit, metadata recipe_commit
   and managed base through a reviewed central PR. Prior native evidence remains
   labeled with its **actual** original tested SHA; no new runtime pass is claimed.
   Regenerate README and exact SHA-256 pre/post hashes. Old PR #1 remains open;
   its old base and historical digest are not a live merge authorization.
8. Build one centrally reviewed manifest/assets-only Ash docs change with one
   README path, exact new base and pre/post SHA-256, generated UTF-8 asset, target
   scope single. Enroll only Ash with actual approved app IDs and check identities;
   keep central proposal and publication flags false. Do not enable broad fleet
   auto_on_merge on the initial enrollment merge. Use one owner-authorized manual
   central dispatch to create the exact App PR, after dry-run and protected main
   proof. Check actual resulting PR has one regular README change, valid exact
   base/head, successful unique hosted docs CI check and actual independent review.
9. Populate a separate owner-reviewed central merge-intent entry with exact
   new PR number/base/head/blob, checked-run IDs, current approval timestamp, lane
   docs and publication_denied=true. The docs lane never authorizes source
   vulnerabilities or registry writes. Rehearse first with reviewed policy enabled solely for the one Ash intent, but repository variable FACTORY_AUTO_MERGE_ENABLED=false. Dispatch auto-merge with rehearsal=true (default): separate central and Ash read-only tokens, exact current protection and intent, no --execute. Require eligible-no-write; only then activate
   for this one enrolled repo/one intent. Require actual merge read-back and
   no unexpected file/registry mutation. Retire the used intent, disable the pilot
   flag, preserve original owner PR until any separate supersede authorization.
   Do not enable source/upstream/publication/workflow fan-out or another repo.

This is a staged approval list, not live permission. If any gate cannot be fully
verified, report the concrete blocker and leave automatic merge disabled.
