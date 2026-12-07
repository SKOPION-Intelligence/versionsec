# Roadmap

## Active Horizon (2026–2030)

### 2026 Q4 Baseline — v0.7.4 (Shipped, builds on v0.7.3)
- Shipped PR `#83` (`ae5d4acf`) and `v0.7.4` (PR `#90`, `c6016baf`) security hardening across HTTP DNS pinning, expanded SSRF ranges, bounded decompression, exporter escaping, ReDoS-safe semver parsing, and offline hash-pinned `--no-build-isolation` CI (`487` tests, `93.17%` combined Python 3.12 CI coverage under `--cov-branch`, Sigstore `#77450980`, org-level 2FA enforced with secure methods required, OpenSSF Scorecard `8.2/10`, Best Practices `#14605` Passing `100%` / Silver `89%` / Gold `61%` / OSPS Baseline L1 `100%` [`24/24`: `23 Met`, `1 N/A`]).

### Prior 2026 Q4 Stewardship Milestone — v0.7.3
- Transferred repository stewardship to SKOPION Intelligence (`versionsec.com`), shipping the `versionsec` canonical CLI, `forgeguard==0.7.3` compatibility shim, `--deny-private` DNS/IP SSRF enforcement, `O_NOFOLLOW` descriptor checks, SARIF logical target/runner isolation, and `FG-CVE-60004`.
- Attained OpenSSF Best Practices Passing (`#14605`, 67/67 criteria), OpenSSF Scorecard `8.1/10`, Sigstore Rekor `#77220424`, and attached `.sigstore.json` verification bundles to `v0.7.3` GitHub Releases.
- Disclosed remaining structural deficits explicitly: 1 human maintainer (`Code-Review: 0`), unmeasured branch coverage, org-level 2FA enforcement disabled, unsigned git release tags, and no third-party security audit yet.

### Phase 1 (2026 H2 – 2027 H1, v0.8.x): Governance, Second Maintainer, Pilots & Silver Completion
- **Governance & Repo Hygiene:** Org-level 2FA (`OSPS-AC-01.01` / `require_2FA` / `secure_2FA`) and initial `good-first-issue` starter tasks (`#84`, `#85`, `#86`) are active as of `v0.7.4`; adopt commit Developer Certificate of Origin (`dco`) checks and maintain contributor documentation (`ARCHITECTURE.md`, `ASSURANCE_CASE.md`, `PILOTS.md`, `CODEOWNERS`).
- **Grant-Funded Co-Maintainer (`bus_factor >= 2`):** Allocate public-interest OSS grant support to onboard an independent second reviewer/co-maintainer (`contributors_unassociated >= 2`) and enforce two-person approval on `main` (100% required on `client.py`, `safety.py`, `schemas/`, `release.yml`).
- **Coverage & Fuzz Persistence:** Maintain `--cov-branch --cov-fail-under=91.28` in `.github/workflows/ci.yml` (`93.17%` combined Python 3.12 CI coverage in `v0.7.4`, `87.71%` local pure branch coverage measured on `99660d3`); persist ClusterFuzzLite corpora across batch runs.
- **Self-Hosted Pilot Cohort 1 & Matrix Expansion:** Onboard 5–10 university, NGO, and OSS foundation pilots via `docs/PILOTS.md`; evaluate offline `[migrations]` mirror SSRF snapshot keys (`ALLOWED_DOMAINS`, `BLOCKED_DOMAINS`, `ALLOW_LOCALNETWORKS`) and upstream-frozen catalog additions.

### Phase 2 (2027 H2 – 2028 H1, v0.9.x – v1.0.0): External Security Audit, SLSA & OpenSSF Gold
- **Independent Security Review:** Commission and publish findings from an external security review covering HTTP transport boundaries, Pydantic snapshot parsers, and CI promotion gates (`security_review`).
- **Signed Tags, Automated Release Bundles & Determinism:** Sign release git tags (`version_tags_signed`), publish `.sigstore.json` / SLSA v1.x provenance bundles directly during release promotion (`signed_releases`), and verify bit-for-bit reproducible builds (`build_reproducible`).
- **OpenSSF Silver -> Gold & OSPS Baseline L1–L3:** With OSPS Baseline Level 1 (`100%`) and `test_branch_coverage80` completed in `v0.7.4`, close the remaining Silver/Gold governance and testing criteria (`two_person_review`, SPDX headers, independent security review) and document full OSPS Baseline Level 2–3 parity.
- **v1.0.0 Stability:** Freeze `versionsec` JSON/SARIF contracts and publish multi-release deprecation schedule for the `forgeguard` shim.

### Phase 3 (2028 H2 – 2029, v1.x): EU CRA Readiness & Forge Federation Posture
- **EU CRA Operational Evidence Mapping:** Publish deterministic audit mappings connecting `FG-*` identifiers, OASIS SARIF 2.1.0 outputs, and frozen catalog SHA-256 receipts to self-hosted forge secure-default and vulnerability-handling workflows (non-certification technical evidence only).
- **Forgejo / Gitea Federation Posture Controls:** Add read-only, allowlisted single-instance federation exposure checks (`[federation]`, ActivityPub/NodeInfo alignment against `public`/`private` policy) without remote instance discovery.
- **Offline Signed Advisory Catalogs:** Support cryptographic verification of standalone offline advisory catalog snapshots for air-gapped university and civic environments.

### Phase 4 (2030 Horizon, v2.x): Institutional Continuity
- **Multi-Organization Co-Stewardship:** Formalize shared repository, PyPI, and signing governance between SKOPION Intelligence and at least one independent academic or public-interest OSS foundation (`access_continuity` < 7 days).
- **Localization & Accessibility Refinements:** Maintain screen-reader-safe CLI reports and evaluate optional localization catalogs if requested by public-sector operators.

### Permanent Scope Exclusions (2026–2030)
No hosted SaaS control plane, commercial tiers, user telemetry, active exploitation, or internet-wide discovery will ever be added to VersionSec.

---

## 0.6.0 Control Plane Hardening

Adds offline runner posture review (`versionsec runner review`): execution engine isolation,
privileged mode, host volume mounts, Docker socket exposure, job network mode, ephemeral
registration, and the experimental Forgejo plugin engine. Closes the "explicitly scoped
runner/token controls" item named as future work in 0.5's own entry below. See
[docs/RUNNER_REVIEW.md](docs/RUNNER_REVIEW.md) and [CHANGELOG.md](CHANGELOG.md).

Under consideration, not committed: widening the runner qualification matrix to additional
point releases once each can be fully qualified; SSRF/outbound mirror-hardening config posture
(`[migrations]` ALLOWED_DOMAINS/BLOCKED_DOMAINS/ALLOW_LOCALNETWORKS); additional advisory catalog
records with authoritative, reproducibly-frozen sources. No SaaS, hosted control plane, or
general compliance certification is planned.

## 0.5.0 implementation

Separate Gitea and Forgejo providers, bounded profiles, exposure policy, offline configuration snapshots, finite advisory catalogs and versioned JSON/SARIF exports are implemented in the candidate. Qualification and delivery gates remain tracked in the PR and candidate notes.

Future work: additional qualified releases, reviewed advisory coverage, explicitly scoped runner/token controls. No SaaS, automatic remediation, customer-code scanning or additional forge provider is part of this milestone.

## Historical 0.2.2 roadmap

# Roadmap

Items below are planned and are not implemented in VersionSec 0.2.2 unless stated otherwise.

## Truth-correct current scope

VersionSec 0.2.2 supports one authorized, operator-confirmed self-hosted Gitea target with version/advisory posture, explicit completeness, and limited read-only HTTP observations.

A compatible version endpoint is not product detection. The operator supplies `--product gitea` from trusted inventory. Without that confirmation, Gitea-specific advisory posture remains indeterminate and the assessment is ungraded.

## Future product targets

### Forgejo support

Forgejo requires a separate implementation milestone with:

- product-specific detection or trusted Forgejo declaration;
- Forgejo version semantics;
- an authoritative Forgejo advisory source;
- Forgejo-specific regression tests.

Until those gates exist, Forgejo receives no Gitea version or advisory conclusion.

### Registration posture

A future registration check requires a separately reviewed safe evidence model. Registration posture is not implemented in 0.2.2.

## Later controls

- Runner posture.
- Token-configuration posture.
- TLS posture.
- Optional operator-reviewed remediation notes.
- Supply-chain, SBOM, and OSV enrichment.

Monitoring, alerting, and issue emission require separate product and authorization decisions and are not part of 0.2.2.
