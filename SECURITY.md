# Security policy

Report suspected vulnerabilities privately to HHF Technology through GitHub security reporting (where enabled) or the HHF project contact at https://forum.hhf.technology/. Do not post credentials, exploit details or personal data in public issues.

## Trust boundaries

- Validate externally supplied URLs, names, immutable pins, versions, paths and target inputs; reject unknown fields, conflicts and cycles.
- Do not run upstream GitHub Actions. Only reviewed HHF recipe commits are eligible for the candidate workflow.
- Candidate jobs use disposable hosted runners, read-only contents access and no promotion credentials.
- Public fork validation does not grant access to registry credentials or OIDC signing.
- No direct registry publication is enabled. A separate owner-approved promotion phase must bind the exact tested artifact, SBOM, scan freshness, immutable digest and approved provenance to the release, fail closed on missing evidence, and check every namespace and immutable tag immediately before publication.
- No new credential, registry package, secret environment, IAM grant, branch protection or production write is authorized by Phase 1 code.
- Copyright and redistribution checks are a gate, not a best-effort warning; mixed or missing licenses remain blocked until established.

Until the promotion implementation and registry integration tests are accepted, do not rely on this repository as an actively publishing production service.
