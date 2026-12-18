# Security Assurance Case

This assurance case maps VersionSec (`v0.7.5`, Apache-2.0, `SKOPION-Intelligence/versionsec`) security claims to enforcing mechanisms and verifiable repository evidence. It complements [SECURITY_MODEL.md](SECURITY_MODEL.md), [REVIEW.md](REVIEW.md), and [SECURITY-TRUST.md](SECURITY-TRUST.md).

## Scope, Threat Model, and Explicit Non-Claims

**System under claim:** Read-only Python `>=3.11` posture CLI (`versionsec` / `forgeguard` shim), offline snapshot auditors, and the GitHub Actions CI/promotion pipeline.

**Threats addressed:**
- **T1 (Hostile target forge or proxy):** SSRF into loopback/RFC1918/metadata IPs, DNS rebinding, redirect traps, oversized/compressed HTTP bombs, socket stalls, token echo, and Unicode/Markdown injection in `/api/v1/version`.
- **T2 (Hostile local inputs or output targets):** Symlink traversal via snapshots or `--ca-bundle`, file clobbering, secret leakage through `ValidationError` dumps, and stale snapshot replay.
- **T3 (Epistemic overclaiming):** Treating generic HTTP `200` responses as authorization proof, cross-applying Gitea CVEs to Forgejo, or letting warnings mask incomplete checks.
- **T4 (Supply-chain and CI compromise):** Unpinned PyPI dependencies, mutable Action tags, untrusted PR access to release OIDC tokens, and rebuild drift between qualification and upload.

**Explicit non-claims:**
- Single human maintainer (`@dzeusking-dev`; `Code-Review: 0/10` in Scorecard); no second-person approval gate.
- No independent external third-party security audit completed yet.
- CI runs `--cov=versionsec --cov-branch --cov-fail-under=91.28` (`93.72%` combined Python 3.12 coverage across `492` tests in run `50263429719`; `87.71%` local pure branch coverage measured on `99660d3`, `#14605` `test_branch_coverage80` attested `Met`).
- Org-wide `two_factor_requirement_enabled` on `SKOPION-Intelligence` is enforced (`true`, secure 2FA methods required; `#14605` `require_2FA`, `secure_2FA`, and `OSPS-AC-01.01` attested `Met` on `2026-12-07`).
- ClusterFuzzLite runs (`300s` PR, `600s` nightly) do not persist fuzzing corpora between runs.
- Release git tags are annotated and unsigned; provenance lives in Sigstore artifact attestations (`v0.7.5` `#83363358`, `v0.7.4` `#77450980`, `v0.7.3` `#77220424`) and PyPI PEP 740 records. (`qualification/evidence/attestation.json` archives the `v0.6.0` candidate attestation; `v0.7.3`, `v0.7.4`, and `v0.7.5` release integrity is proven by their GitHub attestations and attached `.sigstore.json` release bundles.)

## Trust Boundaries

| Boundary | Untrusted Input | Primary Enforcing Controls |
|---|---|---|
| B1: CLI Args & FS | `--url`, `--token`, `--ca-bundle`, `--snapshot`, `--out` | `urls.normalize_target_url`, `cli._read_safe_file` (`O_NOFOLLOW`, size caps), `output.prepare_outputs`, `write_atomic` (`os.link`) |
| B2: HTTP Transport | Target DNS/IPs, TLS certs, HTTP status/headers/version JSON | `safety.SAFE_GET_PATHS`, `ForgeClient` (`trust_env=False`, `_assert_public_target`, `follow_redirects=False`, 256 KiB / 10s / 60s / 12-req bounds) |
| B3: Offline Snapshots | Server config & runner JSON snapshots | Strict `ConfigDict(extra="forbid", strict=True)` schemas (`Snapshot`, `RunnerSnapshot`), 30-day freshness window, suppressed exception echo |
| B4: Catalog & Exports | Bundled advisories, Markdown/JSON/SARIF consumers | Single-record `source_sha256` manifest (`tests/test_sources.py`), `_markdown_text()` control-char escaping, OASIS `sarif-2.1.0.json` schema validation |
| B5: Build & Promotion | PR changes, dependencies, PyPI publication | `ci.yml` (`persist-credentials: false`), `--require-hashes` / `--no-deps`, `release.yml` + `tools/release_preflight.py` |

## Claims, Arguments, and Evidence

| Claim | Argument | Verifiable Evidence |
|---|---|---|
| **C1: Fail-safe authorization and network isolation** | Default deny (`--authorized`); non-bypassable 6-path GET allowlist; dual-check DNS/IP `--deny-private`; `verify=False` forbidden; no ambient proxies/CAs; no tokens over HTTP; `_anon`/`_auth` isolation and cookie clearing. | `versionsec/safety.py`, `versionsec/urls.py`, `versionsec/client.py`, `tests/test_versionsec.py`, `tests/test_multiforge.py`, `tests/test_security_hardening_0_7_3.py`, `qualification/evidence/{http_matrix,tls}.json` |
| **C2: Epistemic honesty and deterministic scoring** | Operator declares product separately from evidence; offline snapshots preserve `product_confirmed=False`; conflicts, stale inputs, and errors force `INDETERMINATE` (`N/A`, exit `4`); zero runtime advisory network calls. | `versionsec/engine.py`, `versionsec/advisories/evaluator.py`, `versionsec/policy.py`, `versionsec/scoring.py`, `tests/test_sources.py`, `tests/test_config_contract.py`, `tests/test_runner_review.py`, `qualification/evidence/r05_contract.json` |
| **C3: Implementation resistance to parser, FS, and injection bugs** | Strict Pydantic v2 validation covered by Hypothesis (150 examples/invariant) + Atheris/libFuzzer ASan fuzzers; `O_NOFOLLOW` + atomic no-clobber writes; full Unicode/Markdown escaping; CodeQL Python/Actions + Ruff + `mypy` + `492` Linux CI tests (`91.28%` `--cov-branch` floor). | `.github/workflows/{ci,cflite_pr,cflite_batch}.yml`, `fuzz/fuzz_*.py`, `versionsec/{output,report}.py`, `tests/test_property_snapshots.py`, `tests/test_security_hardening_0_7_3.py`, `tests/test_security_hardening_audit_2026_12.py` |
| **C4: Supply-chain and artifact integrity** | All PyPI build/runtime/dev/fuzz deps hash-locked (`--require-hashes`); all Actions pinned to 40-char commit SHAs; Dependabot + PR Dependency Review enforced; `release.yml` promotes pre-attested artifacts without rebuild via `tools/release_preflight.py` (`G01..G15`), OIDC Trusted Publishing (PEP 740), and `v0.7.3`/`v0.7.4`/`v0.7.5` `.sigstore.json` release bundles. | `requirements/*.txt`, `tests/test_dependency_pinning.py`, `.github/workflows/release.yml`, `tools/release_preflight.py`, `tests/test_release_{workflow,contract}.py`, GitHub Releases `v0.7.3` / `v0.7.4` / `v0.7.5` `.sigstore.json` assets, attestations `#77220424` / `#77450980` / `#83363358` |
| **C5: Transparent governance and external posture verification** | Single-maintainer limits disclosed; private reporting (`SECURITY.md`, `security-insights.yml`); org 2FA enforced (`two_factor_requirement_enabled: true`); strict `main` branch protection (`enforce_admins: true`, 5 required checks); public site (`versionsec.com`) with DNSSEC, TLS 1.3, HSTS preload, and zero-inline CSP; OpenSSF Best Practices `#14605` (Passing `100%`, Silver `89%`, Gold `61%`, Baseline L1 `100%`) and Scorecard `8.3/10` (measured on `v0.7.5` commit `79ad1807` at `2026-12-18T09:18:49Z`). | `GOVERNANCE.md`, `MAINTAINERS.md`, `SECURITY.md`, `docs/REVIEW.md`, `docs/SECURITY-TRUST.md`, `.github/workflows/scorecard.yml`, OpenSSF `#14605` |
