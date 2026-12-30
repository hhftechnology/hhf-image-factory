# HHF Image Factory: catalog validator and dry-run planner

This Go CLI reads a bounded, strict JSON manifest and calculates the targets
affected by explicit changes. It does not fetch code, execute a recipe, mutate
catalog files, contact registries, or publish images. A successful validation
is a structural check of assertions in the manifest, not independent proof of
the source license, checksum, or name clearance.

Requires Go 1.27.5, using only its standard library:

    go vet ./...
    go test -race -count=1 ./...
    go build -o factory .
    ./factory validate --catalog catalog.json
    ./factory plan --catalog catalog.json --changed distroless/static,util/bootstrap

A catalog is a JSON object with integer schema 1 and an images array. Its
records have:

| Field | Meaning |
|---|---|
| slug | lowercase alphanumeric words separated by hyphens (max 63 chars) |
| source | canonical verified official HTTPS GitHub or Codeberg repository URL, without credentials, query, fragment or .git suffix; omitted only for pending or blocked entries |
| license_signal | bounded inventory description; this is not an approval |
| state | pending, blocked, or ready |
| reason | required for blocked state |
| targets | optional target array |

Each target has variant (same slug format), state, optional reason (required
if blocked), and dependency IDs in the form slug/variant. Only reviewed and
cleared targets can be ready. A ready target must be part of a ready image
and include:

* platforms: explicit supported Linux platforms, no duplicates.
* dependencies: optional list of other target IDs (not repository names).
* source_commit: full 40-character lowercase Git commit SHA.
* source_sha256: sha256: followed by 64 lowercase hex characters.
* recipe_commit: full 40-character lowercase Git commit SHA.
* recipe_repository: hhftechnology/hhf-image-<slug>.
* version: exact numeric dotted release version, optional release suffix;
  no rolling tags or shell metacharacters.
* licenses: nonempty, unique reviewed SPDX-style license identifiers.
* license_review: true only after actual review.
* collisions: repo, ghcr, and dockerhub must each be explicitly false;
  omitted, null, or true is not clearance.

An image may be pending without targets. A pending or blocked target can
record partial information; it never becomes buildable through validation.
Unknown fields, duplicate JSON keys, invalid immutable pins, unsafe names,
unknown dependency IDs, and target-level DAG cycles are rejected.

The planner takes explicit changed target IDs. It computes their full
downstream closure, rejects the whole request if any affected target or
transitive prerequisite isn't ready, and emits deterministic topological
order. An unchanged ready prerequisite is not included in the build list
unless itself affected. Output includes source and recipe pins, downstream
targets, and dry_run:true. The output is a proposal, not authorization to
build or publish. Promotion and registry verification must be separate
security gates before any actual release.

For a manifest containing only pending inventory, validate succeeds while
every plan attempt fails closed. No repository or image is created.

Use factory candidate --catalog catalog/catalog.json --changed slug/variant for an approved candidate and its prerequisites only. Unlike the change-impact plan, this excludes downstream consumers. No pending dependency or missing official source can become ready via this command.
