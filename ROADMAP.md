# Roadmap

## Active Horizon (2026-2030)

### 2026 Q4 Maintenance Release - v0.7.6 (Shipped, builds on v0.7.5)
- Shipped PR `#102` (`439ad1bf`) runtime, CLI UX, packaging, and documentation fixes: async DNS timeout handling under `--deny-private`, runner review `v`-prefix/plugin `INDETERMINATE` accuracy, `forgeguard/__main__.py` module parity, consolidated reparse/RFC 3339 guards, Markdown `References:` URL preservation, hardened `--require-hashes` wheel validation, plain-English CLI help and documentation guides, and `495` tests at `93.41%` local branch coverage.

### 2026 Q4 Maintenance Release - v0.7.5 (Shipped, builds on v0.7.4)
- Landed PR `#99` (`d684f022`) audit fixes: 12 strict `mypy` fixes, helper decomposition in `runner_review.py`, DNS timeout propagation, invisible BiDi/zero-width sanitization (`U+200B..U+200F`, `U+FEFF`), Windows `.EXE` / UTF-8 fixes, LF `.gitattributes`, Ruff `RUF001..RUF003`, and an orphaned lockfile-hash regression test.
- Enabled blocking `mypy==2.5.0` in CI and regenerated `--universal` hash-pinned `requirements/*.txt` locks across Linux and Windows, reaching `492` tests with `93.72%` combined Python 3.12 branch coverage (`Sigstore #83363358`, Scorecard `8.3/10` on `79ad1807`). The frozen `v0.7.4` schemas, advisory catalogs, and 2027-2030 grant milestones stay unchanged.

### 2026 Q4 Baseline - v0.7.4 (Shipped, builds on v0.7.3)
- Shipped PR `#83` (`ae5d4acf`) and `v0.7.4` (PR `#90`, `c6016baf`) security hardening across HTTP DNS pinning, expanded SSRF ranges, bounded decompression, exporter escaping, ReDoS-safe semver parsing, and offline hash-pinned `--no-build-isolation` CI (`487` tests, `93.17%` Python 3.12 `--cov-branch` coverage, Sigstore `#77450980`).
- Enforced org-level 2FA with secure methods on `SKOPION-Intelligence`, reaching OpenSSF Scorecard `8.2/10` and Best Practices `#14605` Passing `100%`, Silver `89%`, Gold `61%`, and OSPS Baseline Level 1 `100%` (`24/24`: `23 Met`, `1 N/A`).

### Prior 2026 Q4 Stewardship Milestone - v0.7.3
- Transferred repository stewardship to SKOPION Intelligence (`versionsec.com`), shipping the `versionsec` canonical CLI, `forgeguard==0.7.3` compatibility shim, `--deny-private` DNS/IP SSRF enforcement, `O_NOFOLLOW` descriptor checks, SARIF logical target/runner isolation, and `FG-CVE-60004`.
- Attained OpenSSF Best Practices Passing (`#14605`, 67/67 criteria), OpenSSF Scorecard `8.1/10`, Sigstore Rekor `#77220424`, and attached `.sigstore.json` verification bundles to `v0.7.3` GitHub Releases.
- Disclosed remaining structural deficits explicitly: 1 human maintainer (`Code-Review: 0`), unmeasured branch coverage, org-level 2FA enforcement disabled, unsigned git release tags, and no third-party security audit yet.

### Phase 1 (2027 Q2-Q3, v0.8.x, subject to public-interest grant support): Redacted Extractors, Signed Feeds, Pilots & Co-Maintainer Onboarding
- **Secret-Redacting Offline Extractors & Signed Advisory Feeds:** Conduct intake interviews with 6-8 volunteer self-hosting teams and security clinics (`docs/PILOTS.md`). Ship `v0.8.0` with local secret-redacting snapshot extractors for Forgejo and Gitea so operators do not author snapshot JSON by hand, alongside signed, fork-isolated upstream and OSV advisory feeds.
- **Signed Release Tags & Supply-Chain Integrity:** Sign release git tags (`version_tags_signed`), evaluate `[migrations]` mirror SSRF snapshot keys (`ALLOWED_DOMAINS`, `BLOCKED_DOMAINS`, `ALLOW_LOCALNETWORKS`), maintain `--cov-branch --cov-fail-under=91.28`, and persist ClusterFuzzLite corpora across batch runs.
- **Governance & Co-Maintainer Onboarding (`bus_factor >= 2`):** Follow `v0.7.4` Org 2FA (`OSPS-AC-01.01`) and starter issues `#84-#86` by adopting Developer Certificate of Origin (`dco`) checks, keeping contributor docs (`ARCHITECTURE.md`, `ASSURANCE_CASE.md`, `PILOTS.md`, `CODEOWNERS`) current, and onboarding 1-2 independent co-maintainers (`contributors_unassociated >= 2`) from hoster and clinic communities.

### Phase 2 (2027 Q4 - 2028 Q2, v0.9.x - v1.0.0): Nextcloud Core Provider, Pilot Clinics, External Review & OpenSSF Silver
- **Nextcloud Core Provider (`v0.9.0`):** Add read-only live posture checks, a non-executing offline config snapshot extractor, and a Nextcloud server advisory catalog verified across pilot clinic rounds.
- **Remediation Guides & SAFETAG Checklists:** Publish plain-language remediation guides (`EN`, `DE`, `PL`) plus optional checklists mapping findings to SAFETAG workflows and EU baseline hygiene rules.
- **Independent Security Review & OpenSSF Silver Completion:** Commission and publish findings from a focused external security review covering transport boundaries, secret-redaction extractors, and CI promotion gates (`security_review`). Enforce two-person co-maintainer review on `main` (`two_person_review`) to complete **OpenSSF Silver** (`v1.0.0`) toward OpenSSF Gold, reproducible builds (`build_reproducible`), and OSPS Baseline Level 2-3 parity.
- **v1.0.0 Stability & Clinic Artifacts:** Freeze `versionsec` JSON/SARIF contracts, publish a multi-release deprecation schedule for the `forgeguard` shim, release an exploratory aggregate pilot misconfiguration report, and publish an open clinic facilitator handbook.

### Phase 3 (2028 H2 - 2029, v1.x): EU CRA Readiness & Forge Federation Posture
- **EU CRA Operational Evidence Mapping:** Publish deterministic audit mappings connecting `FG-*` identifiers, OASIS SARIF 2.1.0 outputs, and frozen catalog SHA-256 receipts to self-hosted forge secure-default and vulnerability-handling workflows for non-certification technical evidence.
- **Forgejo / Gitea Federation Posture Controls:** Add read-only, allowlisted single-instance federation exposure checks (`[federation]`, ActivityPub/NodeInfo alignment against `public`/`private` policy) without remote instance discovery.
- **Offline Signed Advisory Catalogs:** Support cryptographic verification of standalone offline advisory catalog snapshots for air-gapped university and civic environments.

### Phase 4 (2030 Horizon, v2.x): Institutional Continuity
- **Community / Nonprofit Governance Transition:** Transition repository, PyPI publishing, and advisory signing governance toward an independent community maintainer team or nonprofit fiscal host so no single person or sole proprietor keeps exclusive control (`access_continuity` < 7 days).
- **Localization & Accessibility Refinements:** Maintain screen-reader-safe CLI reports and evaluate optional localization catalogs if requested by public-sector operators.

### Permanent Scope Exclusions (2026-2030)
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
