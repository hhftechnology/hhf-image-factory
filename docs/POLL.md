# Official source polling and update proposals

The daily secretless main-only workflow runs the independent factory CLI.
It creates a reviewable JSON artifact, neither a pull request nor an image. The workflow summary identifies HOLD/no-op/proposal states; HOLD fails the schedule only after the artifact is uploaded.
No action runs on a new version without owner review.

    go build -o factory .
    ./factory poll --catalog catalog/catalog.json --policy catalog/poll-policy.json --validate-only
    ./factory poll --catalog catalog/catalog.json --policy catalog/poll-policy.json

`catalog/poll-policy.json` is an explicit allowlist of at most five existing
targets: it binds target, canonical HTTPS GitHub repository URL, approved
version adapter and exact tag prefix. The repository must equal the catalog's
official source, cannot be a reference recipe, and must already have a
baseline source commit, archive SHA-256 and version. Blocked targets are
ineligible. Pending targets may be observed, but only as metadata proposals.
No catalog readiness, license acceptance or recipe lock changes here.

Supported adapters: stable SemVer (strict X.Y.Z, no prereleases or build
metadata, no leading zeroes) and explicit CalVer YYYY.MM.DD (valid dates).
Only fixed GitHub API and immutable codeload archive endpoints are used.
The latest stable release tag is resolved through Git ref/annotated tag
objects and re-resolved after hashing the full archive. Releases missing
state metadata, invalid tag, moved ref, unsupported object, redirect,
HTTPS/request error, size violation or rate limit produce HOLD. One retry
for transient 502/503/504 or transport errors, 2-minute overall timeout,
15-second request timeout, 45-request cap, 1 MiB metadata and 32 MiB source
archive cap. On rate limit the rest of the batch is held without further
requests. Release metadata ETag is captured for evidence, not trusted as
an authorization token or as proof that a ref/archive is unchanged.
No downloaded code is extracted or executed.

Results:
- `no-op`: observed version, immutable commit and archive hash exactly
  match the existing source lock. No build or downstream change.
- `proposal`: newer verified metadata; includes observed source lock,
  major/minor/patch (or calendar-release), deterministic downstream impact
  and approval-required. This is not an executable build plan.
- `hold`: downtime, invalid metadata, downgrade or same-version checksum
  or ref drift. Investigate before changing any lock.

Initial allowlist is Caddy only, because its exact immutable source archive
convention and pinned checksum already exist in the pilot recipe. Go and
Node pilot source locks currently lack comparable commit/archive hashes;
distroless uses package sources instead of a single GitHub release archive.
All remaining entries need origin, adapter, source lock and redistribution
review. Polling cannot certify upstream ownership, licence closure or
archive authenticity beyond the stated HTTPS source and computed digest.
Explicit reviewed per-platform binary asset/checksum feed adapters and
other providers are not yet enabled. A new release version never
automatically changes the existing Caddy recipe or its catalogue state.
No credentials, signing, registry reads/writes or PR creation are required.
