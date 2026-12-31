# Central managed recipe auto-merge (disabled by default)

The factory can merge reviewed routine PRs centrally instead of requiring the owner to click merge in every image repository. This workflow is **not** a publisher, not a branch-protection installer, not a credential-provisioning workflow, and not a way to merge the central factory's own changes. The committed policy and intent ledger are empty and disabled.

## How it works

1. A trusted factory rollout opens a same-repository PR using its installed App bot, with branch name beginning `factory/` and base `main`. The rollout's self-reported receipt is not a review. An independent review of the exact PR head and exact diff is still required.
2. The centrally reviewed policy enrolls only canonical catalog entries and explicit recipe repositories. An approved `distribution_name` alias maps a canonical slug to its exact catalog target repository; aliases cannot collide with another canonical/effective name. Numeric repository ID, App ID, bot login/user ID, reviewer IDs and check App IDs pin the resolved identities.
3. One centrally reviewed intent ledger can contain up to 100 independent PRs. It binds exact repository, PR number, current base/head SHA, changed paths/statuses/blob SHA, and latest required check-run IDs. The central review must independently examine the exact native runtime and security policy evidence for source changes. Do not manufacture intent records from a rollout's self-assertions. The ledger is reviewed in the central repository, not by manually merging all recipe PRs.
4. The secretless planner enumerates only repositories with reviewed intents. The scheduled job runs every four hours, or the owner can dispatch it centrally on main. It does nothing until both the committed policy is enabled and the central variable `FACTORY_AUTO_MERGE_ENABLED=true` has been separately authorized.
5. For each approved repository, the protected central merge environment mints a single-repository App installation token. No PR source or scripts are executed in the privileged job. GitHub API responses, file paths, app/reviewer IDs, exact check-run receipts, explicit approval states and unresolved review threads are re-read. Source diffs are conservatively screened for sensitive paths/content. Before any write the current central main commit, target base/head, branch protection, latest required checks and exact independent approval are revalidated.
6. Only an eligible PR is merged with GitHub's exact-head `sha` compare-and-swap argument and squash merge method. No force push, branch rebase, auto-approval, review dismissal, conflict resolution or bypass. GitHub itself must enforce strict branch-up-to-date required checks, stale review dismissal and last-push approval; the API head precondition prevents a stale head merge. No atomic API can freeze all mutable review/settings state, so protected-main enforcement and immediate rechecks are both required. If an API operation refuses or times out, do not retry the ambiguous write; the next run must reconcile the observed PR state.
7. A source vulnerability HOLD can be merged only as source-only maintenance when the trusted security *policy* check succeeds, the exact intent records the HOLD and no publication approval is present for the canonical target. A failing/neutral/skipped scanner or check never becomes a green merge. Registry promotion remains completely separate.

### Merge lanes

- `docs`: only a generated README change, byte-for-byte reproduced by the reviewed central scaffold renderer; no arbitrary documentation text or build-affecting files. Compose, .dockerignore and .gitattributes are not docs-only changes. They require the source lane's exact native evidence or explicit bootstrap review.
- `source`: narrow approved paths (Dockerfile, arch.dockerfile, build/, rootfs/, tests/, docs/, generated configuration files) and exact blob set. Independent approved review, CI, security-policy result and both native AMD64 and ARM64 real runtime checks must be present, fresh, and enforced by target branch protection. The workflow refuses workflow/configuration enabling, secrets, credentials, authorization, IAM, publishing/security-policy changes, sensitive added or removed diff content, renames/deletions, incomplete patches and unknown paths. It does not infer that a version bump is safe from a title or label. These intentionally conservative rules are a separate gate from independent code review.

## Explicit activation checklist (owner approval required; none performed here)

- Protect **central** main, and the enrolled target main branches: classic branch protection, required check contexts bound to exact GitHub App IDs, strict up-to-date, admin enforcement, required conversation resolution, stale approval dismissal, require approval of last push, at least one independent approved review, no bypass allowances, no force pushes or deletions. Rulesets are currently held until equivalent bypass semantics can be reviewed; unknown/404 protection always holds.
- Verify the existing private GitHub App's identity and install it only on enrolled new HHF recipe repositories. Do not grant it broad repository or organization administration. Needed installation permissions: `contents:write`, `pull-requests:write`, `checks:read`, `statuses:read`, `administration:read` (read branch protection and inherited rulesets). Never grant administration write or workflows write for this merge job. The pinned create-github-app-token action requests only those permissions and only one repository.
- Configure a **central-only** protected environment `recipe-auto-merge` with main-only deployment branch policy and its approved App private key secret `FACTORY_APP_PRIVATE_KEY`. The App identifier is central variable `FACTORY_APP_ID`. Existing `production-promotion` credentials are deliberately not used by this workflow, and Docker Hub credentials must not be available in the merge environment. One central repository holds all credentials; no image repo receives a credential. Whether the owner provisions a separate App private key into this central environment or changes existing credential architecture is an explicit separately approved operation.
- Enroll policy rows in `catalog/auto-merge-policy.json` with exact managed identities and check App IDs. The required check names must represent reviewed trusted CI, independent review/security checks, and real native runtime jobs (not merely cross-compile). Verify the check provider and current workflow definitions in the protected base. This code does not grant trust to arbitrary check names. A branch with additional enforced checks must also have exact approved check-run receipts and pass them all.
- Record in `catalog/merge-intents.json` reviewed exact intents. Check/review receipts must be completed before the intent review (five-minute allowed clock skew) and less than two days old. A rerun with a different check-run ID, changed head/base, updated branch protection, neutral rate-limited review, dismissed/unknown review or unresolved thread is a HOLD. Re-review the latest evidence centrally and update the exact ledger, not by overriding checks.
- Only after those one-time protections and policy review, explicitly approve enabling the committed policy and setting the central variable true. The default branch guard additionally verifies that central main is protected and matches the workflow's reviewed commit. There is no automatic branch-settings alteration.
- For immediate stop, disable the central variable and/or policy through an authorized protected-main change. Keep merge and image publication separate.

The current observed pilot state illustrates why enrollment matters: Batch 5 Coturn and rsyslog PRs and the Caddy docs PR were authored by the owner rather than the factory App; their main branches were unprotected. The rsyslog and Caddy CodeRabbit statuses were neutral. They are not eligible for retroactive automatic merge. Bootstrap those repositories and any workflow installation separately, or recreate authorized App-authored PRs.

## Policy/receipt example structure

Use the following **schema shape only**; numbers, names and SHAs must come from real GitHub evidence and an independently reviewed candidate, never copy placeholders into a live policy:
```json
{
  "schema": 1,
  "enabled": false,
  "repositories": []
}
```
Each enrolled row requires `slug, repository, repository_id, factory_app_id, factory_bot_login, factory_bot_id, reviewer_ids, lanes, checks`. Each check requires `name, app_id, role`, where roles are `ci, review, security, native-amd64, native-arm64`. Source lane requires both native roles. Review and security App IDs cannot equal the factory App ID.

Intent ledger is `{"schema":1,"intents":[]}` when disabled. Each reviewed intent requires `repository, number, base_sha, head_sha, lane, reviewed_at, files, checked_runs, vulnerability_hold, publication_denied`. Files specify `path, status, blob_sha` (added or modified only). Check receipts specify `name, app_id, run_id`. `publication_denied` must be true. GitHub's combined status legacy contexts cannot substitute for app-bound checks. Neutral, failure, skipped, pending or unknown evidence holds.

## Local verification

```sh
python3 scripts/auto-merge.py plan
python3 -m unittest discover -s tests/workflows -p test_auto_merge.py -v
```
Offline fake API tests exercise allowed and denied branches, author/branch/repository identity, stale exact heads/base, protection bypass, latest checks and exact-run IDs, freshness, review identity and unresolved threads, reproducible docs, sensitive source diffs, publication separation, replay and compare-and-swap. No live merge API request is needed for these tests. A live dry run uses a scoped token only after owner-authorized provisioning; `apply` without `--execute` never writes. The committed workflow is disabled until explicitly enabled and all guards pass.

GitHub API references: [merge a pull request](https://docs.github.com/en/rest/pulls/pulls#merge-a-pull-request), [branch protection](https://docs.github.com/en/rest/branches/branch-protection), [check runs](https://docs.github.com/en/rest/checks/runs), [pull request reviews](https://docs.github.com/en/rest/pulls/reviews), [App installation access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app).
