# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to semantic versioning.

## [Unreleased]

## [0.7.6] - 2026-12-18

### Fixed

- Caught DNS `TimeoutError` under `--deny-private` in `versionsec/client.py` (`ForgeClient.get()`) as a deterministic transport error instead of crashing the CLI run.
- Stripped surrounding whitespace around provider compatibility suffixes in `engine.py`, `providers/base.py`, and `providers/forgejo.py` to avoid false `product_conflict` states.
- Restricted `ALLOWED_SYMBOLS` / `ALLOWED_HOSTS` / runner review edge cases in `runner_review.py`: removed `.lstrip("v")` so non-qualified `v`-prefixed versions are not treated as exact qualified targets, gated `version_complete` on `runner_qualified`, added host-engine `FG-RUNNER-DOCKER` reason text, and mapped `plugin_usage="unknown"` to `INDETERMINATE` / `undetermined`.
- Consolidated symlink and Windows reparse-point checks (`is_reparse_or_symlink`) and strict RFC 3339 timestamp validation (`validate_rfc3339_timestamp`) in `versionsec/safety.py`, extended URL BiDi/ZWSP blocking in `urls.py`, preserved underscores in HTTP/HTTPS `References:` URLs in `exporters/markdown.py`, and changed empty catalog fallback metadata version from `"2026-12-06.1"` to `"none"` in `advisories/evaluator.py`.
- Added `forgeguard/__main__.py`, enabled `no_args_is_help=True`, documented all CLI options and exit codes (`0/2/3/4/5`) in `cli.py`, and separated file/I/O errors from Pydantic `ValidationError`.
- Hardened `tools/validate_dist.py` (`--require-hashes`, `--no-deps --no-index`, wheel contents), fixed `FG_EVIDENCE_DIR` path-containment and nested wheel validation in `tools/release_preflight.py`, and updated workflow examples.

### Changed

- Rewrote `README.md`, `ROADMAP.md`, `docs/USAGE.md`, `docs/ARCHITECTURE.md`, `docs/ASSURANCE_CASE.md`, `docs/SECURITY-TRUST.md`, and guides with plain-English overviews, exit-code tables, report previews, accurate baseline evidence, and updated PyPI classifiers/URLs.
- Replaced tautological checks, expanded Hypothesis snapshot generation, and added `test_v076_bugfix_regressions` and `test_forgeguard_module_entrypoint` (`495 passed`, `93.41%` branch coverage).
- Regenerated `v0.7.6` social/OG artwork (`assets/versionsec_social_1280x640.png`) and bumped the `forgeguard==0.7.6` compatibility bridge (`versionsec==0.7.6`).

## [0.7.5] - 2026-12-18

### Fixed

- Resolved `12` strict `mypy` typing errors across `versionsec/providers/` (`base.py`, `gitea.py`, `forgejo.py`), `versionsec/advisories/models.py`, `versionsec/checks.py`, `versionsec/assessment.py`, `versionsec/engine.py`, and `versionsec/cli.py`.
- Fixed missing `--hash=sha256:` continuation backslashes in `requirements/dev.txt` and `requirements/fuzz.txt` (`hypothesis==6.170.22`) with an orphaned-hash regression test in `tests/test_dependency_pinning.py`.
- Fixed Windows uppercase `.EXE` suffix ordering and `--product` normalization in `versionsec/cli.py`, false `version_conflict` handling on `identify(None, ...)` in `versionsec/engine.py`, and DNS deadline/timeout budget propagation and `httpcore.ConnectTimeout` handling in `versionsec/client.py`.
- Extended `versionsec/safety.py` sanitization for `U+200B..U+200F` and `U+FEFF`, refactored `versionsec/runner_review.py:review()` into focused helpers, and hardened UTF-8 encoding and Windows symlink handling across `tests/` and `tools/`.

### Changed

- Added hash-pinned `mypy==2.5.0` to `requirements/dev.{in,txt}` and `pyproject.toml` (`[project.optional-dependencies].dev`), and added a blocking `mypy versionsec forgeguard` check to `.github/workflows/ci.yml`.
- Regenerated all `requirements/*.txt` lockfiles with `uv pip compile --generate-hashes --universal --python-version 3.11` so `--require-hashes` installs cleanly across Linux and Windows, enforced LF line endings via `.gitattributes`, enabled Ruff `RUF001..RUF003` confusable-character rules in `pyproject.toml`, and replaced Markdown em-dashes with ASCII punctuation.
- Bumped the `forgeguard==0.7.5` compatibility bridge (`versionsec==0.7.5`).

## [0.7.4] - 2026-12-07

### Security

- Pinned validated public IP addresses across `httpx`/`httpcore` connects in `versionsec/client.py` to prevent DNS rebinding TOCTOU races, and expanded non-public CIDR rejection to 6to4, Teredo, NAT64, CGNAT, and reserved IPv4/IPv6 ranges.
- Enforced bounded streamed decompression (`zlib.decompressobj` with `max_length`, `Accept-Encoding: identity`), JSON nesting caps (`> 16` + `RecursionError` guard), strict RFC 3339 snapshot timestamps, C0/C1/BiDi and port-`0` URL rejection, `O_NONBLOCK|O_CLOEXEC` FIFO-safe descriptor reads, disabled Typer exception locals, Windows reserved device/junction guards, and multi-format atomic write rollback.
- Bounded `_semver` regex execution against ReDoS (`len <= 128`, explicit caps), disambiguated `+gitea-*` version markers from Forgejo, froze advisory `Interval` and digest formats, prevented `NaN` emission in JSON exports, deduplicated SARIF rules, and hardened Markdown control/format escaping.

### Changed

- Widened `pydantic>=2.4,<3` alongside hash-pinned locks, hash-pinned `setuptools==84.2.1` and `wheel==0.48.0` in `requirements/{build,dev}.{in,txt}`, enforced `--no-build-isolation --no-index`, `--cov-branch`, and `SOURCE_DATE_EPOCH` in CI, hardened `release-bridge.yml` validation, added scoped `.gitleaks.toml` allowlist for synthetic test fixtures, and bumped the `forgeguard==0.7.4` compatibility bridge (`versionsec==0.7.4`).

### Added

- Regression suite `tests/test_security_hardening_audit_2026_12.py` bringing CI verification to 487 automated tests with Hypothesis property checks across Python 3.11 and 3.12.

## [0.7.3] - 2026-12-06

### Changed

- Repository ownership and stewardship transferred from `gexiro-global` to `SKOPION-Intelligence` (`SKOPION Intelligence`, Mönchengladbach, Germany).
- Updated brand, contact (`contact@versionsec.com`, `security@versionsec.com`), and canonical repository URLs and JSON Schema `$id` URLs across metadata, code, and documentation while preserving all `forgeguard` compatibility aliases, schema identifiers, and `FG-*` finding IDs.
- Removed accidentally tracked `.coverage` artifact.
- `forgeguard` compatibility bridge moves to `0.7.3` and pins `versionsec==0.7.3`.

### Added

- Frozen single-record Gitea advisory `FG-CVE-60004` (`CVE-2026-60004` / `GHSA-rcr6-4jqh-j84m`, critical / CISA KEV, fixed in Gitea `1.27.1`) in `catalog/gitea.json` (`2026-12-06.1`).
- Opt-in `--deny-private` flag on `versionsec scan` (`ForgeClient(..., deny_private=True)`) refusing private, loopback, link-local, multicast, reserved, and unspecified addresses across literal IPs and DNS resolution.
- SARIF `locations[].logicalLocations[]` target resource entries and `runner_alias` separation in `partialFingerprints["versionsec/v1"]`, plus `ensure_ascii=True` on SARIF file output.

### Fixed

- Separated host execution (`not_applicable`) from non-contained or stale snapshots (`undetermined` / `INDETERMINATE`) in offline runner review.
- Replaced positional `provider.settings[-1].key` MFA lookup with explicit `provider.mfa_setting_key` on `ForgeProvider`, `GiteaProvider`, and `ForgejoProvider`.
- Stripped Unicode format characters (`Cf`) alongside control/separator characters in sanitized Markdown output, and rejected relative path-traversal segments in mounted volume checks.

### Security

- Upgraded `urllib3` to `2.8.0`, `setuptools` build requirement to `84.2.1`, and pinned workflow actions (`actions/download-artifact`, `actions/upload-artifact`, `ossf/scorecard-action`, `pypa/gh-action-pypi-publish`, `github/codeql-action/upload-sarif`) plus `pydantic`, `typer`, `ruff`, `twine`, and `hypothesis`.
- Enforced symlink-free regular-file reads with `O_NOFOLLOW` and bounded byte reads for snapshots and `--ca-bundle`, control-character / whitespace-only token rejection, and explicit stderr warning when a token is ignored on plain `http://` targets.
- Hardened GitHub Actions workflows (`ci.yml`, `release.yml`, `release-bridge.yml`, `scorecard.yml`, `dependency-review.yml`, `cflite_*.yml`) and `tools/release_preflight.py` (`persist-credentials: false`, numeric run ID validation, minimal `contents: read` Scorecard permissions, and strict release branch scoping).

## [0.7.2] - 2026-09-12

A metadata and documentation patch. No scanning, configuration-review,
runner-review, scoring, schema, finding-ID or compatibility behaviour changed.
0.7.1 remains functionally valid; 0.7.2 is the preferred current release because
its distribution metadata and public documentation are fully corrected.

### Fixed

- Documentation links in the PyPI long description. The README is published as the
  long description, and PyPI renders it on its own domain, so a relative link such
  as `[MIGRATION.md](MIGRATION.md)` resolved to
  `https://pypi.org/project/versionsec/MIGRATION.md` and returned 404. Fifteen
  links were affected, including `MIGRATION.md`, `LICENSE`, `AUTHORIZED_USE.md`
  and every document under `docs/`. They are now absolute canonical GitHub URLs,
  which render correctly on both surfaces. The 0.7.1 distribution metadata is
  immutable and keeps the relative links; that is why this release exists.
- `docs/INTEGRATION_TESTING.md` named a wheel filename from before the rebrand, so
  the documented command asked the lab for a file no build produces.

### Added

- `tests/test_long_description_links.py`: the README is checked for relative links,
  for repository documents linked through anything other than the canonical blob
  URL, and for links that point at paths which no longer exist. The check is
  structural and needs no network access, so this class of defect cannot return
  unnoticed.

### Changed

- `forgeguard` compatibility bridge moves to 0.7.2 and pins `versionsec==0.7.2`.
  It remains metadata-only: no code of its own, and the `forgeguard` command and
  `import forgeguard` continue to resolve to the same implementation.
- Release checklist records that the repository social preview carries the version
  number and can only be refreshed through the GitHub web UI, since no API exposes
  it.

## [0.7.1] - 2026-09-11

### Fixed

- `versionsec --version` and `forgeguard --version` exited with code 2 and
  `Error: No such option: --version` in 0.7.0. Both now exit 0 and print a deterministic
  version line. **0.7.0 is superseded**; only the version flag was affected, scanning,
  configuration review and runner review behaved correctly in 0.7.0.

### Added

- `--version` on the canonical and the compatibility entrypoint. Canonical output is
  `VersionSec <version>`; the legacy entrypoint appends `(forgeguard compatibility CLI)` so
  it identifies itself without presenting ForgeGuard as the current brand.
- `tests/test_release_contract.py`: the documented release-contract commands are now executed
  as real subprocesses against installed console scripts, in the source environment and in
  clean virtual environments built from the wheel and from the sdist. The 0.7.0 defect existed
  because the suite asserted `__version__` and used in-process runners, which cannot observe a
  missing CLI option.

## [0.7.0] - 2026-09-11

**ForgeGuard is now VersionSec.** Releases up to and including 0.6.0 were published as
`forgeguard` and are unchanged; the entries below them in this file are historical and
deliberately still say ForgeGuard.

- Rename the product to VersionSec: canonical distribution `versionsec`, canonical import
  `versionsec`, canonical CLI `versionsec`, canonical site <https://versionsec.com>,
  canonical repository `gexiro-global/versionsec`.
- Keep every existing capability: Gitea and Forgejo providers, read-only bounded live
  assessment, offline configuration review, offline runner review with the eight
  `FG-RUNNER-*` checks, Markdown/JSON/SARIF exports, deterministic completeness semantics
  and the existing qualification targets.
- Compatibility, all covered by `tests/test_migration_0_7.py`: `import forgeguard` and
  `import forgeguard.cli` resolve to the same module objects as `versionsec.*`; the
  `forgeguard` console script remains installed and runs the canonical CLI; the legacy
  import path is silent so automation does not break; `forgeguard==0.7.0` is published as a
  thin bridge depending on `versionsec==0.7.0` with no duplicated implementation.
- Environment variables: canonical `VERSIONSEC_TOKEN`, legacy `FORGEGUARD_TOKEN` still
  accepted, canonical wins deterministically when both are set.
- Deliberately unchanged for consumer compatibility: all `FG-*` finding identifiers and the
  machine-readable schema identifiers `forgeguard.assessment.v1`,
  `forgeguard.config-snapshot.v1`, `forgeguard.runner-snapshot.v1`,
  `forgeguard.scan-result.v0.3`. Human-facing branding (report title, Markdown header and
  footer, SARIF driver name, User-Agent) now reads VersionSec.
- Add `MIGRATION.md`.

## [0.6.0] - 2026-09-11

Control Plane Hardening.

- Add `forgeguard runner review`: an offline, zero-network assessment of one
  operator-declared Gitea or Forgejo Actions runner's security posture, validated
  against a new closed schema `forgeguard.runner-snapshot.v1`
  (`forgeguard/schemas/runner-snapshot-v1.json`). It never reads runner credentials,
  `.runner` files, Docker/registry secrets, or repository secrets, and refuses any
  field outside the closed schema without echoing the rejected input.
- Add eight provider-aware checks: `FG-RUNNER-VERSION`, `FG-RUNNER-EXECUTION`,
  `FG-RUNNER-PRIVILEGED`, `FG-RUNNER-VOLUMES`, `FG-RUNNER-DOCKER`, `FG-RUNNER-NETWORK`,
  `FG-RUNNER-EPHEMERAL`, `FG-RUNNER-PLUGIN`. Severity depends on the declared
  `workload_trust` (trusted-only vs mixed-untrusted), never on runner version alone.
  When `execution_engine=host`, the four container-specific checks correctly report
  `not_applicable` instead of re-penalizing one root cause five times.
- Runner qualification targets: Gitea Runner 3.4.2 and Forgejo Runner 13.0.0 / 13.1.0,
  each independently verified via the exact, checksum-verified official release binary's
  own `--version` and `generate-config` output; see [docs/UPSTREAM.md](docs/UPSTREAM.md).
- `forgeguard.config-snapshot.v1` is unchanged; 0.5.0 config-review snapshots remain valid.
- Add `docs/RUNNER_REVIEW.md`; update README, CHECKS.md, PROVIDERS.md, UPSTREAM.md.

## [0.5.0] - 2026-09-11

- Complete the R01 qualification contract: the manifest must carry all of G01-G15 (each PASS) and a closed set of hash-bound evidence categories; the preflight compares the exact source ref and run attempt, requires the manifest hash, enforces an exact two-file set, and shares a no-network publisher-stub handoff (`promote_handoff`) used by both the workflow and tests.
- Extract an importable R05 config-qualification contract (`tools/config_contract.py`) that asserts finding statuses against an independent oracle, completeness/assessed, request_count, and the exit code of every export format; the lab and tests share it.
- Enforce and verify lab cleanup: `tools/lab_cleanup.py` removes run-owned resources and confirms absence (distinguishing an unreachable daemon), `tools/tls_lab.py` writes `cleanup/tls-cleanup.json` and fails on any lingering resource.
- README/version updated to the candidate; regenerate goldens (version-only diff).

## [0.5.0rc3] - Unreleased

- Release promotion no longer rebuilds: `release.yml` downloads the exact frozen artifacts of a referenced completed+successful trusted push run, and the preflight binds them to a qualification manifest (run/attempt/ref/SHA/version/digests) before any upload (R01-C).
- Separate `prepared` from `publish_allowed`: a correct `publish=false` dispatch is a successful prepare-only (exit 0, no upload); only real validation failures refuse (R01-A).
- The preflight actually runs `gh attestation verify` on the exact wheel and sdist and enforces repo/signer-workflow/source-digest/subject; the manual `attestation_verified` boolean is removed as a sufficient condition (R01-B).
- Restore two independent lab findings invariants: public variants reject any unexpected warn/fail (only Gitea 1.26.4 `FG-CVE-78433=fail` excepted), and all four Gitea 1.26.4 variants require that finding while private stays incomplete with exit 4 (R02-A/B).
- Add a real per-container configuration read-back to the lab: read the closed key list from each container's written `app.ini`, compare to the declared fixture, snapshot the measured data, and run `config review` on the installed wheel with per-finding assertions (R05).
- Add a set-based dependency inventory/audit reconciliation helper and test (missing/unexpected/version-mismatch), so audit completeness is verified by set rather than count (E-FINAL).
- Bump candidate to 0.5.0rc3.

## [0.5.0rc2] - Unreleased

- Separate release preparation from PyPI publication: `release.yml` now prepares and qualifies candidates on every trigger but uploads only on an explicit manual `workflow_dispatch` with `publish=true`, an approved data-validated preflight, and independently verified attestations; `id-token: write` is scoped to the publish job and the `release` trigger can no longer reach publishing (R01).
- Assert real CLI exit codes against a pre-declared oracle in the integration lab and add a Docker-free unit test of the qualification helper (R02).
- Add real-engine golden regression across both providers, including material-change and snapshot-provenance guards (R03).
- Add numeric `assess_score` oracle tests with permutation invariance and incomplete-dominates-confirmed behaviour (R04).
- Bind each advisory catalog record to exact frozen single-record source bytes via a structured provenance manifest, correcting the prior collection-listing hash ambiguity, and verify it offline (R06).
- Derive packaging version expectations from the trusted manifest instead of hardcoding; bump candidate to 0.5.0rc2.

## [0.5.0rc1] - Unreleased

- Add separate Gitea and Forgejo providers with explicit identity/version provenance.
- Add closed offline configuration snapshots, including provider-specific MFA settings.
- Add minimal/standard/extended scopes, dry-run and public/private/unspecified policy.
- Add finite, hashed advisory catalogs and explicit unknown future/backport handling.
- Add assessment JSON Schema and offline SARIF 2.1.0 export/validation.
- Enforce response streaming limits, deadlines, cookie separation and no token over HTTP.
- Use scoring algorithm 2 with grouped penalties and partial-evidence completeness; scores are not comparable with 0.2.2.
- Add atomic no-clobber output and documented exit codes 0/2/3/4/5.

## [Unreleased maintenance before 0.5]

- Link the official ForgeGuard product page and authorized commercial-intake path.
- Link private vulnerability reporting directly from the security policy.
- Add complete project metadata links for documentation, issues, and the changelog.
- Refresh the pinned GitHub Actions and build-backend maintenance dependencies.
- Enable GitHub private vulnerability reporting and CodeQL default setup, and strengthen `main` branch protection without imposing a single-maintainer review deadlock.

## [0.2.2] - 2026-08-20

- Narrow the implemented product scope to self-hosted Gitea and require explicit trusted `--product gitea` confirmation before Gitea-specific advisory conclusions.
- Fail safe when a Forgejo marker conflicts with a Gitea declaration.
- Correct CVE-2026-27771 to an affected/fixed/unknown Gitea version-advisory check, independent of registry and sign-in responses, using authoritative `CWE-862`.
- Make `FG-VER` informational and score the affected-version root fact only once through `FG-CVE-27771`.
- Add explicit assessment completeness: indeterminate core evidence emits `value: null`, `grade: "N/A"`, and `assessed: false`.
- Classify only explicit HTTP 401/403 access-control responses as PASS; 404, redirects, 429, 5xx, unclassified statuses and network failures remain INFO/UNDETERMINED.
- Align distribution, runtime, JSON, and User-Agent versions through installed package metadata.
- Reject credential-bearing, query-bearing, fragment-bearing, dot-segment, non-HTTP(S), and hostless target URLs.
- Prefer `FORGEGUARD_TOKEN`, warn on legacy `--token`, and retain token non-disclosure regression tests.
- Expand CI with Ruff, format, dependency, build, Twine, exact-wheel install, and built-wheel CLI gates.
- Restore the Apache-2.0 SPDX license expression and mechanically regenerate synthetic examples under schema `forgeguard.scan-result.v0.3`.
- Give `FG-SIGNIN` and `FG-ANON` disjoint browser/API evidence ownership so no request or score penalty is duplicated.
- Treat only an explicit non-empty remote version string as anonymous disclosure evidence.
- Harden Markdown rendering, dual-output collision refusal, and bounded iterative URL decoding against report and path ambiguity.
- Make the release workflow fail closed on the Python 3.11/3.12 quality matrix and the exact wheel that would be published.

## [0.2.1] - 2026-08-10

- Pin CI actions, restrict CI permissions, and ship explicit typing/license metadata.
- Bound every runtime, build, and development dependency to a tested next-major ceiling and
  add complete license, audience, Python, security-topic, and typed-package classifiers.

## [0.2.0] - 2026-06-12

### Added

- Initial public-prep package for ForgeGuard by Gexiro.
- Read-only checks for forge version and patch currency.
- Initial CVE-2026-27771 posture inference; its overbroad semantics are corrected and
  superseded by 0.2.2.
- Anonymous registry, sign-in, and anonymous surface posture checks.
- Deterministic scoring with severity weights and `WARN_FACTOR = 0.35`.
- Synthetic before/after example reports.
