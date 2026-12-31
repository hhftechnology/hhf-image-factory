# Publication activation and immutable-tag policy

This is an activation runbook, not a live publisher. No registry write,
signing identity, GitHub App, protected environment or credential has been
enabled by the rehearsal. Do not activate until the separately reviewed
native pilot, complete corresponding source/license audit, independent
fresh scan and authenticated artifact identity gates pass.

## Registry differences verified on December 31, 2026

Docker Hub documents [immutable tag settings](https://docs.docker.com/docker-hub/repos/manage/hub-images/immutable-tags/)
and an [administrator-only API](https://docs.docker.com/reference/api/hub/latest/operations/UpdateRepositoryImmutableTags/).
Specific version-revision tags can use immutability rules while leaving
separately approved aliases mutable. Verify that a real disposable,
owner-approved package refuses the same immutable tag for a different
digest; a configuration field alone is insufficient.

GitHub's [Container Registry documentation](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)
supports digest addressing, linked source repositories and scoped workflow
tokens. A registry-enforced immutable-tag or atomic create-if-absent
operation has not been verified for this account. Do not assume a GET then
PUT sequence is race-safe. Until proof is available, keep the existing
strict two-registry release gate closed. A different design (for example
strict immutable tags on Docker Hub plus digest-addressed GHCR only,
after testing registry support) changes the approved proposal and would
require owner approval. Do not silently weaken the promise.

For initial review, use owner-authenticated namespace checks, verify
there is no existing unrelated package, protect central main, and restrict
release credentials and signing identity to the central main-only protected
environment. Use [GitHub's official package publishing guidance](https://docs.github.com/en/actions/tutorials/publish-packages/publish-docker-images)
for digest-preserving copy/readback and attestation identity, not a second
build. Live publication and signing require an explicit action-time
approval of the specific registry destination and permission scope.

The owner maintains secrets in one central repository/environment, never
per recipe. Recipe CI and all current factory workflow runs remain read-only,
do not receive package-write or signing permissions, and cannot publish.
