# Security and trust evidence

This page is an evidence index, not a certification. The evidence does not prove the
project is vulnerability-free, does not establish a SLSA level, and does not imply
OpenSSF affiliation or endorsement. Tool output describes observed posture; it is not
proof of compromise or absence of compromise.

- [Security policy](../SECURITY.md), [security model](SECURITY_MODEL.md) and [authorized-use boundary](../AUTHORIZED_USE.md)
- [Contribution process](../CONTRIBUTING.md), [governance](../GOVERNANCE.md), [maintainers](../MAINTAINERS.md) and [support](../SUPPORT.md)
- CI runs lint, format, compile, `mypy` type checking, tests with a branch-coverage floor, dependency checks and exact-wheel smoke checks.
- Every dependency installed from an index is version-pinned and hash-pinned; CI installs run under `--require-hashes` ([dependency pinning](DEPENDENCY_PINNING.md)).
- Snapshot parsing and report serialization are fuzzed with Atheris via ClusterFuzzLite, and covered by Hypothesis property tests ([fuzzing](FUZZING.md)).
- GitHub default CodeQL setup is active; dependency review, Dependabot, secret scanning and OpenSSF Scorecard supplement it.
- Third-party actions are pinned to immutable commit SHAs with version comments.

## OpenSSF Scorecard

Scorecard is an automated assessment of selected repository practices at a point in
time, for one commit, under the permissions the analysis had. It is not a
certification and not an audit.

**Point-in-time recorded baseline (see live badge and API for latest `main`)**

| Field | Value |
|---|---|
| Score | **8.5 / 10** |
| Measured | 2026-12-18T11:52:33Z |
| Commit | `87ab9d6b55a1d6ffa4326df07a87ed0d246d335d` |
| Tool | Scorecard v5.7.0 (`d7552fb3cdc05e9f6426177d3328887304fce554`) |
| Source | [api.scorecard.dev](https://api.scorecard.dev/projects/github.com/SKOPION-Intelligence/versionsec) · [viewer](https://scorecard.dev/viewer/?uri=github.com/SKOPION-Intelligence/versionsec) |

Published by the official OpenSSF Scorecard API after workflow run 50289579109 succeeded on `87ab9d6b` (post-PR #104 sync on `main`).

## Measurement history

| Score | Date | Commit | Context |
|---|---|---|---|
| 6.5 | 2026-09-04T13:39:26Z | `fa48e281` | before the ForgeGuard -> VersionSec rename |
| 7.3 | 2026-09-12T09:01:29Z | `7fff4d6d` | after 0.7.2, before dependency hash-pinning and fuzzing |
| 7.9 | 2026-09-12T18:29:10Z | `8373303c` | prior baseline before SKOPION Intelligence transfer and dependency refresh |
| 8.0 | 2026-12-06T21:08:18Z | `e454e5ba` | prior v0.7.3 release candidate measurement |
| 8.0 | 2026-12-07T00:44:57Z | `e365ecc3` | baseline on `v0.7.3` prior to OpenSSF Passing completion |
| 8.1 | 2026-12-07T01:56:06Z | `c159cb7f` | OpenSSF Best Practices Passing (#14605) reflected (`CII-Best-Practices: 5`) |
| 8.2 | 2026-12-07T10:00:53Z | `ae5d4acf` | post-PR #83 hardening baseline (`Pinned-Dependencies: 9`) |
| 8.2 | 2026-12-07T11:13:28Z | `c6016baf` | `v0.7.4` release commit (`Signed-Releases: 1`, `CII-Best-Practices: 5`, `Pinned-Dependencies: 9`) |
| 8.3 | 2026-12-07T11:55:41Z | `0ad4c7ff` | post-PR #92 docs sync; both `v0.7.3` and `v0.7.4` `.sigstore.json` assets scored (`Signed-Releases: 3`) |
| 8.3 | 2026-12-18T09:18:49Z | `79ad1807` | `v0.7.5` release commit; blocking `mypy` CI gate, universal lockfiles, `v0.7.5` `.sigstore.json` assets scored (`Signed-Releases: 3`) |
| 8.3 | 2026-12-18T11:31:10Z | `9f32af8f` | `v0.7.6` release commit; runtime/CLI/runner hardening, packaging checks, and docs UX updates |
| 8.5 | 2026-12-18T11:52:33Z | `87ab9d6b` | post-PR #104 sync; 4 of last 5 releases (`v0.7.3`-`v0.7.6`) scored with detached `.sigstore.json` bundles (`Signed-Releases: 6`) |

The 7.3 -> 7.9 movement came from two specific changes, not from tuning: `Fuzzing`
went 0 -> 10 when a real ClusterFuzzLite integration landed, and
`Pinned-Dependencies` went 7 -> 9 when every index install moved to
`--require-hashes`. Scores from different commits, tool versions or permission sets
are not directly comparable, and a higher number is not by itself evidence of
improved security.

### Checks that do not score full marks, and why

These are reported as measured. None of them is removed from this page.

| Check | Score | What it actually means here |
|---|---|---|
| Branch-Protection | -1 | Not a finding. The analysis token could not read the protection settings. Verified directly: `main` requires 5 status checks with strict mode, blocks force pushes and deletions, requires conversation resolution, and **enforces the rules on administrators**. |
| Code-Review | 0 | Accurate. 0 of 25 changesets carried an approving review. This is a single-maintainer project with no second human reviewer; PRs and green CI are not a substitute, and no reviewer is going to be invented to raise the number. |
| Contributors | 0 | Accurate. Scorecard v5.7.0 detects 0 contributing companies or organizations for a single independent human maintainer, so organizational diversity remains limited. |
| Signed-Releases | 6 | Scores detached `.sigstore.json` bundles across 4 of the last 5 releases (`v0.7.3`, `v0.7.4`, `v0.7.5`, and `v0.7.6`, `gh attestation verify` passes); earlier PyPI releases (`0.7.2`-`0.5.0`) retain PEP 740 / CI provenance, `0.2.0`-`0.2.2` are tag-only, and git release tags remain annotated and unsigned. |
| CII-Best-Practices | 5 | Accurate for Passing badge (`100%`, `#14605`); OpenSSF Silver/Gold completion (`7`/`10`) remains in progress. |
| Pinned-Dependencies | 9 | Accurate, and the remainder is a detection limit. Every third-party Action is pinned by commit SHA, every index install runs under `--require-hashes`, and the fuzzing base image is pinned by digest. The one remaining deduction is `pip3 install --no-deps .` in the fuzzing build, which installs the checked-out source rather than a downloaded artifact; there is nothing to hash. |

`Vulnerabilities: 10` means no advisory was matched at scan time against the sources
the check consults. It is not a statement that the software has no vulnerabilities.

## OpenSSF Best Practices Badge and OSPS Baseline

**Status: Passing (`100%`, 67/67), Silver (`89%`), Gold (`61%`), and OSPS Baseline Level 1 (`100%`, `24/24`: `23 Met`, `1 N/A`), self-certified on 2026-12-07.**

| Field | Value |
|---|---|
| Project | [14605](https://www.bestpractices.dev/en/projects/14605) |
| Series / Tiered Progress | Metal Passing (`100%`, 67/67) · Silver `89%` · Gold `61%` (`189` tiered) |
| OSPS Baseline Level 1 | `100%` (`24/24`: `23 Met`, `1 N/A`, achieved `2026-12-07T11:27:00Z`) |
| Badge level | `passing` (self-certified) |
| Registered | 2026-09-12 |
| Updated | 2026-12-07T11:28:08Z |

Entry `14605` points to `https://github.com/SKOPION-Intelligence/versionsec` and `https://versionsec.com` with current project description metadata. On `2026-12-07`, organization-wide MFA enforcement (`two_factor_requirement_enabled: true`, secure methods only) and `--cov-branch` CI gating brought `#14605` to `Passing 100%`, `Silver 89%`, `Gold 61%`, and `OSPS Baseline Level 1 100%`. `two_person_review` remains unset because the project currently has one maintainer.

[OpenSSF entry `#14605`](https://www.bestpractices.dev/en/projects/14605) holds the live self-certified OSPS Baseline Level 1 submission (`100%`); `.bestpractices.json` in this repository mirrors those evidence-backed criteria in-repo. Neither constitutes an independent third-party audit.

## Release provenance

What exists, and what it proves:

- Each published wheel and sdist carries a Sigstore attestation produced by this
  repository's own CI. Verify with
  `gh attestation verify <file> --repo SKOPION-Intelligence/versionsec`.
- Detached `.sigstore.json` bundles are attached directly as GitHub Release assets for `v0.7.6` (`#83413212`: `versionsec-0.7.6-py3-none-any.whl.sigstore.json` and `versionsec-0.7.6.tar.gz.sigstore.json`), `v0.7.5` (`#83363358`), `v0.7.4` (`#77450980`), and `v0.7.3` (`#77220424`), and can be verified offline via `gh attestation verify <file> --bundle <file>.sigstore.json --repo SKOPION-Intelligence/versionsec`.
- See also [ROADMAP.md](../ROADMAP.md), [ARCHITECTURE.md](ARCHITECTURE.md), [ASSURANCE_CASE.md](ASSURANCE_CASE.md), and [PILOTS.md](PILOTS.md).
- PyPI records PEP 740 provenance naming the Trusted Publisher that uploaded each
  file: `release.yml` for `versionsec`, `release-bridge.yml` for the `forgeguard`
  compatibility bridge.
- Publishing uses Trusted Publishing (OIDC). No long-lived PyPI API token exists.

What this does **not** establish: it is not a SLSA level claim, not an audit, and not
evidence that the code is free of vulnerabilities. It binds specific bytes to the
workflow and commit that produced them.

Release tags are annotated and **unsigned**. A signed merge commit is a different
object from a signed tag, and neither is the same as an artifact attestation. No
signing identity exists for this project, and none was improvised.

## Known limitations

- Single maintainer: no independent human code review, no organizational diversity.
  This is the largest remaining gap; [REVIEW.md](REVIEW.md) states what the automated
  gates do and do not compensate for.
- Fuzzing runs on changed code per pull request and nightly, but the corpus is not
  persisted between runs, so coverage per run is bounded.
- Release tags are unsigned; provenance lives in artifact attestations instead.
- OpenSSF Best Practices Passing badge (#14605) is earned via maintainer self-certification; Silver/Gold badges and independent third-party audits are not yet completed.
- Scans and tests are bounded by their scope, tool version, date and advisory data.
