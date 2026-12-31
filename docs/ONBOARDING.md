# Namespace onboarding review

The onboarding planner is read-only. It does not create or adopt repositories,
grant access, copy secrets, create packages, or publish. It needs a dated
owner namespace snapshot with all catalog slugs, not anonymous HTTP 404 alone.

    python3 scripts/onboarding-plan.py --catalog catalog/catalog.json \
      --namespace-evidence /path/to/private-snapshot.json --slug caddy

Omit --slug to list the entire catalog. A selected batch is bounded to 15
distinct names. The report cannot authorize creation or publication, even
when every namespace shows clear. Re-check live authenticated ownership and
name availability at action time, verify source/license and actual recipe
test evidence, then obtain owner approval for the exact batch.

Evidence schema:
- owner: exact HHF account; catalog_count: exact catalog image count;
  checked_utc: UTC ISO timestamp at most 24 hours old.
- ghcr_authenticated_owner_package_count: nonnegative integer only after
  successful authenticated inventory, otherwise null.
- docker_hub_public_inventory_complete and
  docker_hub_private_inventory_verified: booleans; private verification must
  come from an authorized owner account, not a public request.
- records: one per canonical catalog slug, with slug, github_repo (exact
  `hhf-image-<effective distribution name>`), github_repo_exists boolean,
  ghcr_name_status (free/exists/unknown), docker_hub_public_name_exists
  (true/false/null), and docker_hub_private_name_status (free/exists/unknown).
  The effective distribution name is the reviewed explicit `distribution_name`
  if present, otherwise the canonical slug. Each alias row must include
  `distribution_name` matching that reviewed catalog value exactly. Registry
  status fields describe that effective name; verify both canonical and alias
  bare/prefixed names in all three namespaces again before any creation.
  Every alias row is required even when `--slug` selects a different entry.

A snapshot is not an independent proof of its own assertions. Keep private
inventory data out of the public repository. A successful dry-run makes
only a review proposal, never a release authorization. Any existing name
is a hold, not an adoption or overwrite request. The four already approved
pilot repositories are maintained as separate known resources, not recreated.

## December 31, 2026 preflight

All 135 names were read against the authenticated GitHub owner repository
inventory. Only four existing approved pilot recipe names matched:
distroless, go, caddy, node. Their existing repositories are not overwritten.
A public Docker Hub enumeration initially returned an existing alpine name. After the owner removed it, the signed-in Docker Hub listing (all 70 remaining unique repository names, all pages) showed zero catalog-name overlaps and direct public Alpine returned 404. The signed-in GitHub Packages listing (visibility All, both pages, 41 unique container package links) still contains the separate GHCR alpine package; it is the only catalog collision there. The old GitHub repo was deleted but that did not remove its associated package. Do not overwrite or adopt it. Read-only GitHub CLI read:packages scope was unavailable; the signed-in owner UI provided the name inventory without expanding credential grants. Recheck all names, permissions, exact tags and owner identity at action time; all snapshots remain review-only.
