# Batch 2 — source-only rollout and native acceptance

Checked 31 December 2026, 09:02 UTC. Five independent public source-only repositories created (08:56:02–42 UTC), no forks, no preexisting repository or package overwritten. All ten native build/smoke tests passed; all ten security gates refused. No image/package/release pushed, signed, or published.

Central scaffold source: fixed owner-merged factory commit `538034e82b3e8ef486140c2fd46c5cf7c486e347`. Verified all 26 catalogued build payload hashes, five original metadata hashes; normalized metadata CRLF→LF with original/final SHA256 recorded (no runtime/test bytes modified). All 20 generated files passed exact generator check, all 30 local native guard tests, five shell syntax, five pinned actionlint and clean docs diffs. Compose omitted for the four bases/tools and FPM because there is no verified standalone web gateway/shared Unix socket configuration. Initial generic OCI digest label used the then-merged generator. Updated metadata and generated docs identify the exact tested recipe revision and distinguish base OCI from source archive digests. No misleading released availability.

| Recipe | Exact main | Workflow run | Runtime amd64 / arm64 | Gate AMD64 / ARM64 |
|---|---|---|---|---|
| Rust | `01ecb917e4056606cb456ab92b0a1b6c6ef0f6a1` | [52935357599](https://github.com/hhftechnology/hhf-image-rust/actions/runs/52935357599) | PASS/PASS | HOLD: invalid exact-image vulnerability evidence, ignoredMatches nonempty; active 101 High+2 Critical / 99 High+2 Critical |
| PHP CLI | `fc51161cd9377b643de4078e9779ca90e29a5154` | [52935376531](https://github.com/hhftechnology/hhf-image-php/actions/runs/52935376531) | PASS/PASS | HOLD 17 High / 18 High |
| PHP FPM | `ecdc16fd5904d26fca2ebb8ef83af3c8d67c0bcb` | [52935395488](https://github.com/hhftechnology/hhf-image-php-fpm/actions/runs/52935395488) | PASS/PASS: real Unix-socket FastCGI and clean shutdown | HOLD 17 High / 18 High |
| ash | `da7a76462a2f7d0e2417d03036e634905f089e6d` | [52935412453](https://github.com/hhftechnology/hhf-image-ash/actions/runs/52935412453) | PASS/PASS | HOLD 4 High / 4 High |
| chown | `96a8029436f73915098b093bcfba03a41133cbad` | [52935429537](https://github.com/hhftechnology/hhf-image-chown/actions/runs/52935429537) | PASS/PASS: unprivileged denial and explicit CHOWN-only disposable volume | HOLD 4 High / 4 High |

All 10 artifact ZIPs downloaded through authenticated GitHub API and independently SHA256/size-matched metadata. Each holds only native-receipt.json, sbom.syft.json and grype.json; all have exact recipe SHA, image identity and native proof. Eight well-formed scan receipts bind both report hashes and scanner exit 2. Rust correctly fails before a scan evidence receipt can be emitted; its raw SBOM/Grype files are verified by the authenticated exact-run ZIP digests, not represented as valid security receipts. The exact scanner database built 2026-12-31 06:20:45 UTC. No suppressed gate.

## Distinct high/critical issues and remediation

Rust (Debian 13 trixie) active matches aggregate 25 distinct high/critical CVEs across architectures, 23 High and two Critical; two additional Unknown findings each. 104 unique advisory/component high/critical rows report wont-fix, three not-fixed, none with fixed versions in scan database. Both Critical CVE-2026-151128 and CVE-2026-151129 affect Perl-base 5.40.1-6+deb13u1; Debian security tracker confirms Trixie vulnerable and unstable only fixed at 5.44.0-4 (do not mix unstable into stable). The separate ignoredMatches arrays contain 1,034 rows each (138 High, 15 Critical, other severities), Grype built-in exact-indirect-match rule for Debian linux-libc-dev. This is the first exact validator rejection despite identity/DB/threshold checks matching; do not loosen the no-ignore rule. The active High/Critical results independently prohibit release. Links: [151128](https://security-tracker.debian.org/tracker/CVE-2026-151128), [151129](https://security-tracker.debian.org/tracker/CVE-2026-151129).

PHP/PHP-FPM (Alpine 3.25) aggregate eight distinct high CVEs across native archs, no Critical. Six official Alpine secdb entries corroborated: SQLite CVE-2026-119586/154739/154740 fixed at 3.54.1-r1/r2/r2; BusyBox CVE-2026-38753/124747/38755 fixed at 1.38.0-r10/r12/r13. Remaining CVE-2026-157324 (BusyBox) and CVE-2026-120664 (OpenSSL) have no listed stable fixes in the current v3.25 main secdb relevant entries, and scan reports no fixed versions. Any later update needs reviewed official signed packages for both architectures, exact new immutable pins, real runtime tests/scan. The initial pinned OCI bases remain quarantined.

ash/chown same four distinct High BusyBox CVEs: CVE-2026-157324, CVE-2026-38753, CVE-2026-38754, CVE-2026-38755. Scratch SBOM contains only BusyBox binary 1.38.0, no Alpine package revision or musl detection, report gives no fix versions. Official Alpine secdb says 38753 at r10, 38755 at r13, and 38754 at r2 (already lower than staged r9; this binary-only scanner finding requires evidence/coverage investigation, no waiver). CVE-2026-157324 has no official stable fix entry; gate stays closed, independent of partial scanner coverage and exact GPLv2 corresponding-source/musl notices. Official evidence: [Alpine v3.25 main secdb](https://secdb.alpinelinux.org/v3.25/main.json).

Exact native artifact identities, receipt/report hashes, scanner counts and deduplicated High/Critical identifiers are in [batch2-native-evidence.json](batch2-native-evidence.json). No release clearance.

## Native receipt artifact links

| Recipe | AMD64 artifact | ARM64 artifact |
|---|---|---|
| Rust | [18316967296](https://github.com/hhftechnology/hhf-image-rust/actions/runs/52935357599/artifacts/18316967296) | [18317213566](https://github.com/hhftechnology/hhf-image-rust/actions/runs/52935357599/artifacts/18317213566) |
| PHP CLI | [18317566921](https://github.com/hhftechnology/hhf-image-php/actions/runs/52935376531/artifacts/18317566921) | [18317383632](https://github.com/hhftechnology/hhf-image-php/actions/runs/52935376531/artifacts/18317383632) |
| PHP FPM | [18316254419](https://github.com/hhftechnology/hhf-image-php-fpm/actions/runs/52935395488/artifacts/18316254419) | [18318150326](https://github.com/hhftechnology/hhf-image-php-fpm/actions/runs/52935395488/artifacts/18318150326) |
| ash | [18316543916](https://github.com/hhftechnology/hhf-image-ash/actions/runs/52935412453/artifacts/18316543916) | [18318300104](https://github.com/hhftechnology/hhf-image-ash/actions/runs/52935412453/artifacts/18318300104) |
| chown | [18317990712](https://github.com/hhftechnology/hhf-image-chown/actions/runs/52935429537/artifacts/18317990712) | [18316219775](https://github.com/hhftechnology/hhf-image-chown/actions/runs/52935429537/artifacts/18316219775) |

## Remaining holds

Complete package-specific license/notice/corresponding-source and trademark checks; strict fresh scans; actual registry immutable tag/digest and signing acceptance; source-only recipe licensing choice; never use the locally tested image as publishable. No standalone PHP FPM Compose until exact fixture verified. The latest registry name collision checks (08:54:24–08:55:18 UTC) are not a replacement for future authenticated action-time checks. Next new repositories only after 09:56:42 UTC (15:26:42 IST) at earliest.
