# HHF Image Factory

Independent HHF Technology container build and release infrastructure. Public source, reviewable recipes, immutable inputs, exact-candidate evidence, and one central future promotion authority.

**Development foundation. No container images have been published by this factory.** The catalog inventories 131 prospective image names and four additional Pangolin-family projects. A catalog entry is not an availability, license, security, or compatibility claim. Pending and blocked targets cannot be selected for builds.

## Run the catalog gate locally

Requires Go 1.27.5 and its standard library.

```sh
go vet ./...
go test -race -count=1 ./...
go build -o factory .
./factory validate --catalog catalog/catalog.json
./factory plan --catalog catalog/catalog.json --changed distroless/default
```

The last example is intentionally refused while the target is not ready. See [catalog schema and planner](docs/CATALOG.md).

## Architecture

- A centrally reviewed, target-level dependency graph; a source or dependency change produces an ordered dry-run plan.
- Each eligible recipe lives in a fresh independent HHF repository. Each immutable source and recipe pin, license review, namespace clearance, platform and dependency must pass the catalog gate before use.
- Our review-only candidate workflow builds one archive per supported architecture, tests the exact archive, creates a software bill of materials, scans it and records its hash. Candidate artifacts are not releases.
- Candidate and validation jobs have read-only repository access, no publisher secrets and no package or OIDC write permissions. New publisher credentials, cross-repository application grants, registry creation, release promotion and scheduling remain outside Phase 1.
- Future promotion will be isolated in this repository only. No registry tokens in recipe repositories, no automatic execution of arbitrary upstream workflow code, no movement of immutable release tags, and no overwrite of existing HHF projects.
- A successfully parsed manifest is not independent proof of its claims. Actual source, license, test, collision and security evidence is required to change readiness.

[Security policy](SECURITY.md) · [Build policy](docs/WORKFLOW-ADAPTATION.md) · [Pilot acceptance](docs/PHASE1.md) · [Phase 2 rehearsal](docs/PHASE2.md)

## Recipe documentation

[Generated repository metadata, README, Compose and ignore-file workflow](docs/REPOSITORY-DOCS.md). Review-only artifacts are regenerated on main; no image, registry package or release is published by documentation generation.

## Attribution

Independent ownership of repository history, CI, branding and publishing does not transfer third-party copyrights. Licensed reference recipes and workflow excerpts retain their original MIT notices and exact source provenance. See [third-party notices](LICENSES/README.md) and the relevant recipe repository for its component licenses. Unlicensed upstream automation has not been copied. Third-party applications remain governed by their own terms. Pangolin-family references are not affiliated with or endorsed by their upstream developers.

No production registry or VPS is modified by the current factory.
