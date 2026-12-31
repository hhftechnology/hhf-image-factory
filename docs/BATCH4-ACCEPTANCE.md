# HHF Image Factory Batch 4: source-only native candidate evidence

2026-12-31. Three public independent source-only repositories created. No released image, package, GitHub release, registry push, IAM change or policy enablement.

## Collision inventory (authenticated owner, all visibility)

- Docker Hub 70 unique entries, 11:03:16Z; no exact bare or hhf-image-prefixed collision.
- GitHub Packages 41 unique entries including private, 11:03:35Z; no exact bare or prefixed collision.
- GitHub owner repo inventory 439 unique, 284 private, 11:03:51Z; existing public fork hhftechnology/gerbil is an exact bare-name collision, untouched. Newt, registry, PgBouncer exact bare and prefixed names returned 404 and were rechecked immediately before creation. No forced quota.
- Other held: nginx/debian names; unvalidated rclone/lego. No new repository for these names.
- Last creation 11:05:23Z, next full five-repo window no earlier than 12:05:23Z.

## Exact outcomes

| Source-only repo | Created UTC | exact main | native run | linux/amd64 | linux/arm64 | status |
|---|---|---|---|---|---|---|
| hhf-image-newt | 11:05:04 | 895d75869791e2f6b34f9ca91d09034d88a0913d | 52953280447 | smoke PASS, 1 Critical + 55 High | smoke PASS, 1 Critical + 55 High | HOLD |
| hhf-image-registry | 11:05:13 | db2dc5f9e9396e72c246ebfe7554b8ae06adf081 | 52953290160 | smoke PASS, 14 High | smoke PASS, 14 High | HOLD |
| hhf-image-pgbouncer | 11:05:23 | 5e559fefd1cd655ba244f2309113eaf4eda3d9b8 | 52953299497 | smoke PASS, 14 High | smoke PASS, 14 High | HOLD |

All six native smoke checks passed. All six normal strict security scanner receipts exit 2, no ignored matches, no waivers. SBOM image identity matches Grype image identity and exact receipt image config. Syft 1.58.0 and Grype 0.124.0, fresh database built 06:20:45Z. Every artifact ZIP byte SHA256 and size matched API; only native receipt and scanner JSON present; no image saved or uploaded.

Newt: 28 distinct High/Critical CVEs, including Critical zlib CVE-2026-4738 (1.3.2-r1, scanner reports fix 1.4-r0), Go1.26.10 standard library (scanner reports fixes 1.26.11/1.26.12 or 1.27.4/1.27.5), golang.org/x/net 0.63.0 (fix 0.64.0), Alpine BusyBox and OpenSSL. 51 high/critical package/advisory rows indicate fix versions, 5 absent or unknown. Exact upstream source corresponding/source offer and full live Pangolin group acceptance remain held.

Registry and PgBouncer: each has 5 distinct High CVEs: CVE-2026-120664, CVE-2026-124747, CVE-2026-157324, CVE-2026-38753, CVE-2026-38755. BusyBox related packages 1.38.0-r9 scanner fix rows target r10/r12/r13; 5 high rows lack fixed version or unknown, including 2 separate CVEs. No Critical or Unknown match. TLS under operator configuration, full source/notice/SBOM closure, signing and collision promotion still held.

Separate local per-candidate evidence for scoped real application tests; hosted smoke is not a complete Newt group, production TLS or deployment acceptance. No promoted digest or release-ready claim.


Newt historical staged source archive is a Git archive SHA256 757a57d93ecd677fb00bece06185f1560a7cd854730cb7af8fc139dc8e1a9b9c, not official Codeload byte SHA256 1b613ff98b7f396a14a08d30ca27bc798a4ad23f4038ecffea16ae68d0083e55 used by exact new recipe. Same official commit ae14b88b87b9be0dcde5520f8a68bf3caaf009fa, 221 files checked, no source differences beyond CRLF normalization. Historical stage evidence preserved; exact native evidence is separate. Gerbil remains entirely held at previous pin; newly prepared local Codeload candidate not registered or hosted.

## Exact non-publishable artifacts

| Recipe | AMD64 | ARM64 |
|---|---|---|
| newt | [18324849079](https://github.com/hhftechnology/hhf-image-newt/actions/runs/52953280447/artifacts/18324849079) | [18323918931](https://github.com/hhftechnology/hhf-image-newt/actions/runs/52953280447/artifacts/18323918931) |
| registry | [18325775041](https://github.com/hhftechnology/hhf-image-registry/actions/runs/52953290160/artifacts/18325775041) | [18325342152](https://github.com/hhftechnology/hhf-image-registry/actions/runs/52953290160/artifacts/18325342152) |
| pgbouncer | [18324614421](https://github.com/hhftechnology/hhf-image-pgbouncer/actions/runs/52953299497/artifacts/18324614421) | [18325317200](https://github.com/hhftechnology/hhf-image-pgbouncer/actions/runs/52953299497/artifacts/18325317200) |

See [exact report hashes and image bindings](batch4-native-evidence.json). Policy remains disabled.

## Verified remediation candidates (not yet rebuilt)

Official Alpine v3.23 [security database](https://secdb.alpinelinux.org/v3.23/main.json) confirms the critical zlib CVE-2026-4738 fix at 1.4-r0. Newt's exact runtime is Alpine 3.23.8 and the current official 3.23 base index is still the same pinned 469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2; repulling alone cannot be claimed to fix it. The same official database confirms BusyBox fixes through 1.37.0-r34 and OpenSSL fixes at 3.5.9-r1 and 3.5.10-r0. Review signed, exact patched packages and their immutable artifact identities before changing the runtime recipe.

Official Go [download catalog](https://go.dev/dl/) lists 1.27.5 and 1.26.12 stable; current official golang:1.27.5-alpine multiarch OCI index is sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa (Alpine 3.25, linux/amd64 and arm64 present). Official Go [module proxy](https://proxy.golang.org/golang.org/x/net/@v/v0.64.0.info) identifies x/net v0.64.0 at 65c284c7f939c05cc59a39ffb1ce2d420c74c273. Review and pin changed Go builder and explicit upstream module dependency patch, rerun upstream Go tests/vet, native runtime and full exact-image security/closure checks on both architectures. Do not assume that these changes clear remaining 28 CVEs. No dependency, package, builder or runtime change is performed in this evidence-only registration.
