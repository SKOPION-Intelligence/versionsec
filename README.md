<p align="center">
  <img src="https://raw.githubusercontent.com/SKOPION-Intelligence/versionsec/main/assets/versionsec_social_1280x640.png" width="820" alt="VersionSec - Read-only security posture review for Gitea or Forgejo" />
</p>

<h1 align="center">VersionSec</h1>

<p align="center">
  <strong>Read-only security posture review for one authorized self-hosted Gitea or Forgejo instance.</strong><br />
  Standalone Apache-2.0 Python CLI with zero telemetry, zero hosted control plane, and deterministic Markdown / JSON / SARIF 2.1.0 output.
</p>

<p align="center">
  <a href="https://github.com/SKOPION-Intelligence/versionsec/actions/workflows/ci.yml"><img src="https://github.com/SKOPION-Intelligence/versionsec/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://pypi.org/project/versionsec/"><img src="https://img.shields.io/pypi/v/versionsec.svg" alt="PyPI" /></a>
  <a href="https://pypi.org/project/versionsec/"><img src="https://img.shields.io/pypi/pyversions/versionsec.svg" alt="Python" /></a>
  <a href="https://github.com/SKOPION-Intelligence/versionsec/blob/main/LICENSE"><img src="https://img.shields.io/pypi/l/versionsec.svg" alt="License: Apache-2.0" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/SKOPION-Intelligence/versionsec"><img src="https://api.scorecard.dev/projects/github.com/SKOPION-Intelligence/versionsec/badge" alt="OpenSSF Scorecard" /></a>
  <a href="https://www.bestpractices.dev/en/projects/14605"><img src="https://www.bestpractices.dev/projects/14605/badge" alt="OpenSSF Best Practices" /></a>
</p>

<p align="center">
  <a href="https://versionsec.com">Website</a> &middot;
  <a href="https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/CHECKS.md">Checks Catalog</a> &middot;
  <a href="https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/SECURITY-TRUST.md">Security &amp; Trust</a> &middot;
  <a href="https://github.com/SKOPION-Intelligence/versionsec/blob/main/CHANGELOG.md">Changelog</a> &middot;
  <a href="https://github.com/SKOPION-Intelligence/versionsec/discussions">Discussions</a>
</p>

---

- **What it checks:** Whether your self-hosted Gitea or Forgejo server has known version advisories, public registration or repo exposure, or risky server/runner settings.
- **Who uses it:** Server admins, DevSecOps engineers, and auditors who want a fast read-only security check with deterministic Markdown, JSON, and SARIF reports.
- **What it does NOT do:** It never exploits targets, logs into user accounts, changes server state, or sends telemetry.

**VersionSec** evaluates the security posture of one explicitly authorized self-hosted **Gitea** or **Forgejo** origin (`scan`) or one operator-supplied, anonymized snapshot (`config review`, `runner review`), without storing credentials or altering target infrastructure.

## Operating Modes

| Command | Network I/O | Qualified Targets | Output Formats | Coverage Scope |
| --- | --- | --- | --- | --- |
| `versionsec scan` | Bounded `GET`-only (`<= 12` serial requests) | Gitea `1.26.4`, `1.27.3`; Forgejo `15.0.8`, `16.0.4` | Markdown, JSON, SARIF 2.1.0 | Version/advisory matching, HTTP posture, OCI registry root, anonymous API/browser sign-in |
| `versionsec config review` | Zero-network (offline snapshot JSON) | Operator-declared `app.ini` closed 7-key subset | Markdown, JSON, SARIF 2.1.0 | Registration, sign-in, repository privacy, product MFA (`FG-CONFIG-*`) |
| `versionsec runner review` | Zero-network (offline snapshot JSON) | Gitea Runner `3.4.2`; Forgejo Runner `13.0.0`, `13.1.0` | Markdown, JSON, SARIF 2.1.0 | Execution isolation, privileged mode, mounts, Docker socket, network, ephemeral, plugins (`FG-RUNNER-*`) |

VersionSec evaluates `23` unique `FG-*` checks across Gitea (`22`) and Forgejo (`20`). Qualified targets are the exact tested baselines; non-qualified, vendor-patched, conflicting, or erroring inputs resolve to `INDETERMINATE` (`N/A`, exit code `4`) rather than guessing. No Gitea advisory is ever cross-applied to Forgejo.

## Install & Provenance Verification

```bash
python -m pip install versionsec
```

Or pin an exact release:

```bash
python -m pip install versionsec==0.7.5
```

Every `0.7.x` distribution is published via OIDC Trusted Publishing with PEP 740 provenance, and `0.7.3+` GitHub Releases attach detached `.sigstore.json` verification bundles and `SHA256SUMS.txt`:

```bash
gh attestation verify versionsec-0.7.5-py3-none-any.whl --repo SKOPION-Intelligence/versionsec
```

> **ForgeGuard compatibility:** Releases up to `0.6.0` shipped as `forgeguard`. Since `0.7.0`, the canonical package and CLI name is **VersionSec** (`pip install versionsec`). [`forgeguard==0.7.5`](https://pypi.org/project/forgeguard/) remains a metadata-only bridge pinning `versionsec==0.7.5`, while the `forgeguard` CLI/import shim, `FG-*` rule IDs, and schemas (`forgeguard.assessment.v1`, `forgeguard.config-snapshot.v1`, `forgeguard.runner-snapshot.v1`) remain unchanged. See [MIGRATION.md](https://github.com/SKOPION-Intelligence/versionsec/blob/main/MIGRATION.md).

## Quickstart

Inspect providers and the check catalog offline:

```bash
versionsec providers
versionsec checks
```

Preview exact request targets with zero DNS lookups or HTTP traffic (`--dry-run`):

```bash
versionsec scan --url https://git.example.com/team --authorized --product forgejo --profile standard --policy public --dry-run
```

Run a bounded live posture scan with private/RFC1918/metadata SSRF blocking enabled (`--deny-private`) and write all three output formats atomically:

```bash
versionsec scan --url https://git.example.com/team --authorized --product forgejo --profile standard --policy public --deny-private --format md,json,sarif --out reports/forgejo-posture.md
```

Run zero-network offline posture reviews against anonymized snapshots (`< 256 KiB`, strict Pydantic schema):

```bash
versionsec config review --snapshot anonymized-config-snapshot.json --policy private --format json
versionsec runner review --snapshot runner-snapshot.json --format sarif
```

## What a report looks like

Every report outputs the target URL, applied profile/policy, an explicit `Score` (`0-100` or `N/A`), and per-check findings with `Observed`, `Expected`, `Reason`, and remediation `Action` (see [BEFORE_AFTER_EXAMPLE.md](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/BEFORE_AFTER_EXAMPLE.md)):

```markdown
# VersionSec - https://git.example.com/team
Schema: forgeguard.assessment.v1 | Profile: standard | Policy: private
Score: N/A (N/A)

## FG-CVE-60004 - CVE-2026-60004 version posture
fail | assessed | applicable
Source: catalog:gitea
Observed: {"outcome": "affected", "record_version": 1, "version": "1.26.1"}
Action: Review the upstream advisory and upgrade within a supported line.
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Complete assessment with no warnings or failures, or `--dry-run` / list command succeeded |
| `2` | Invalid CLI input, missing `--authorized`, invalid snapshot/URL, or unsafe output target |
| `3` | Execution or I/O failure during assessment |
| `4` | Incomplete assessment (`N/A` / `INDETERMINATE`), even if another finding warned or failed |
| `5` | Complete assessment with one or more `WARN` or `FAIL` findings |

## Security, Transport & Evidence Boundaries

Read [AUTHORIZED_USE.md](https://github.com/SKOPION-Intelligence/versionsec/blob/main/AUTHORIZED_USE.md) and [SECURITY_MODEL.md](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/SECURITY_MODEL.md) before scanning any host. Operate strictly against infrastructure you own or have explicit authorization to assess.

| Control Area | Enforced Contract |
| --- | --- |
| Authorization & Product Declaration | `--authorized` is mandatory for live scans. The operator explicitly confirms `--product <gitea\|forgejo>` from trusted inventory; compatible endpoints never auto-promote product certainty. |
| Profiles & Exposure Policy | Profiles (`minimal` = 1 GET, `standard` = 5 bounded GETs, `extended` = + root GET) bound scope, never aggressiveness. Exposure intent (`public`, `private`, `unspecified`) evaluates posture without inventing defaults. |
| Network & SSRF Defense | Single target, `GET` only across a 6-path finite allowlist, no retries, no redirects, serial requests capped at `12` requests / `10s` per request / `60s` total / `256 KiB` decompressed stream limit. `--deny-private` pins validated public IPs across connects and blocks loopback, RFC1918, link-local, metadata, 6to4, Teredo, NAT64, CGNAT, and reserved ranges. |
| TLS, Proxies & Tokens | HTTPS verifies certificates (optional explicit `--ca-bundle` read via `O_NOFOLLOW`); ambient proxy/CA env vars are ignored (`trust_env=False`). Prefer `VERSIONSEC_TOKEN` (`--token` warns on CLI); HTTP never sends tokens, and anonymous requests never share session cookies with authenticated checks. |
| Epistemic Honesty | `HTTP 200` proves reachability only, not repository readability or auth bypass. Any incomplete, conflicting, stale (`> 30` days), or truncated evidence forces `assessed=false`, `score=null`, `grade=N/A`, even if another check warns. No score claims certification or absence of bugs. |
| Local File & Exporter Safety | Target directories for `--out` must exist; symlinks, collisions, and overwrites are refused via atomic `os.link` commits. JSON (`forgeguard.assessment.v1`) forbids `NaN`; OASIS SARIF `2.1.0` validates against frozen errata01 schemas without fabricating source locations. |

## What's New in 0.7.5

Maintenance and hygiene release improving cross-platform reliability and static verification without altering scoring contracts, frozen advisory catalogs, or report schemas:

- **Blocking `mypy` CI gate:** Resolved all `12` strict typing defects across providers, advisories, checks, assessment, engine, and CLI (`0` issues across all `30` source modules), and enabled blocking `mypy versionsec forgeguard` in CI.
- **Universal hash-pinned lockfiles:** Regenerated all four `requirements/*.txt` layers with `uv pip compile --generate-hashes --universal --python-version 3.11`, resolving `--require-hashes` across both Linux (`3.11` / `3.12`) and Windows (`3.11` / `3.12`) and adding regression checks against orphaned hash lines.
- **Hardening & portability fixes:** Decomposed `runner_review.py:review()` into focused helpers, fixed DNS-deadline/timeout budget propagation and `httpcore.ConnectTimeout` handling in `client.py`, expanded Unicode control/zero-width/BiDi stripping (`U+200B..U+200F`, `U+FEFF`), fixed Windows uppercase `.EXE` entrypoint detection, and enforced `LF` line endings plus Ruff `RUF001..RUF003` confusable checks.

See [CHANGELOG.md](https://github.com/SKOPION-Intelligence/versionsec/blob/main/CHANGELOG.md) for the complete `0.7.5` notes as well as the `0.7.4` hardening baseline, `0.7.3` SKOPION stewardship baseline, `0.6.0` runner review, and `0.5.0` multi-forge milestones.

## Documentation

| Category | Resources |
| --- | --- |
| Security & Trust | [Security Policy](https://github.com/SKOPION-Intelligence/versionsec/blob/main/SECURITY.md) &middot; [Security Model](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/SECURITY_MODEL.md) &middot; [Assurance Case](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/ASSURANCE_CASE.md) &middot; [Security & Trust Evidence (Scorecard & Best Practices #14605)](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/SECURITY-TRUST.md) |
| Architecture & Controls | [Architecture & Trust Boundaries](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/ARCHITECTURE.md) &middot; [Usage Guide](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/USAGE.md) &middot; [Checks Reference](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/CHECKS.md) &middot; [Scoring](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/SCORING.md) &middot; [Config Review](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/CONFIG_REVIEW.md) &middot; [Runner Review](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/RUNNER_REVIEW.md) |
| Providers & Provenance | [Provider Guide](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/PROVIDERS.md) &middot; [Upstream Evidence](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/UPSTREAM.md) &middot; [Migration Guide](https://github.com/SKOPION-Intelligence/versionsec/blob/main/MIGRATION.md) &middot; [0.5 Migration Notes](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/MIGRATION_0_5.md) |
| Engineering & Pilots | [Dependency Pinning](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/DEPENDENCY_PINNING.md) &middot; [Fuzzing](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/FUZZING.md) &middot; [Integration Lab](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/INTEGRATION_TESTING.md) &middot; [Review Policy](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/REVIEW.md) &middot; [Release Checklist](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/RELEASE_CHECKLIST.md) |
| Governance & Roadmap | [Governance](https://github.com/SKOPION-Intelligence/versionsec/blob/main/GOVERNANCE.md) &middot; [Maintainers](https://github.com/SKOPION-Intelligence/versionsec/blob/main/MAINTAINERS.md) &middot; [Contributing](https://github.com/SKOPION-Intelligence/versionsec/blob/main/CONTRIBUTING.md) &middot; [Operator Pilots](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/PILOTS.md) &middot; [Roadmap (2026-2030)](https://github.com/SKOPION-Intelligence/versionsec/blob/main/ROADMAP.md) |

> **Fixtures note:** Historical `0.2.2` before/after examples stay in `examples/` for migration context; synthetic `golden-*` fixtures verify deterministic exports offline and do not represent live production scans.

## Governance, Independence & License

VersionSec is a free, standalone **Apache-2.0** open-source project that runs entirely on operator infrastructure with no hosted account, control plane, telemetry, or proprietary add-ons. All rules, schemas, fuzzing harnesses, and documentation are published openly under Apache-2.0. See [LICENSE](https://github.com/SKOPION-Intelligence/versionsec/blob/main/LICENSE) and [SECURITY-TRUST.md](https://github.com/SKOPION-Intelligence/versionsec/blob/main/docs/SECURITY-TRUST.md) for automated controls and single-maintainer limits without claiming an external audit.

Maintained by [SKOPION Intelligence](https://github.com/SKOPION-Intelligence) ([versionsec.com](https://versionsec.com)).

Not affiliated with Gitea, Forgejo, Codeberg, GitHub, or GitLab.
