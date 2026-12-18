# Architecture

VersionSec (`versionsec==0.7.6`, Apache-2.0, maintained by SKOPION Intelligence) is a standalone, zero-telemetry Python >=3.11 CLI assessing either one explicitly authorized self-hosted Gitea or Forgejo origin (`scan`) or one operator-supplied offline snapshot (`config review`, `runner review`). The compatibility package `forgeguard` (`forgeguard/__init__.py` and `forgeguard` console entrypoint) resolves directly to `versionsec.cli:main` with identical rule IDs and schemas.

## Component and Data Flow

```text
CLI Entrypoint (versionsec/cli.py: app, config_app, runner_app)
  |-- [scan] ---------> urls.normalize_target_url() + _read_safe_file(ca_bundle)
  |                       |
  |                       v
  |                     client.ForgeClient (serial GETs, safety.SAFE_GET_PATHS)
  |                       | (closed-value obs dict + bounded /api/v1/version)
  |                       v
  |                     engine.assess() + providers.registry (GiteaProvider | ForgejoProvider)
  |                       |-- engine.identify() -----> advisories.evaluator.evaluate(catalog/*.json)
  |                       '-- HTTP controls (FG-SIGNIN, FG-REG, FG-ANON, FG-HTTP, FG-ROOT-HTTP)
  |
  |-- [config review] -> _read_safe_file(snapshot <= 256 KiB, O_NOFOLLOW)
  |                       '-- config_review.Snapshot (strict=True, extra=forbid) -> config_review.review()
  |
  |-- [runner review] -> _read_safe_file(snapshot <= 256 KiB, O_NOFOLLOW)
  |                       '-- runner_review.RunnerSnapshot (strict=True, extra=forbid) -> runner_review.review()
  |
  v (all paths converge to assessment.Assessment: forgeguard.assessment.v1)
policy.assess_score() + scoring.py (deterministic penalties, penalty_group max-dedup)
  |
  v
output.prepare_outputs() + write_atomic() (mkstemp + fsync + os.link)
  |-- exporters/json.py     (ASCII JSON, sort_keys=True -> schemas/assessment-v1.json)
  |-- exporters/markdown.py + report._markdown_text() (HTML/Cc/Cf/Zl/Zp neutralized)
  '-- exporters/sarif.py    (SARIF 2.1.0 -> schemas/sarif-2.1.0.json OASIS errata01)
```

## Five-Layer HTTP Defense Boundary (`scan`)

1. **Authorization and URL canonicalization (`cli.py:scan`, `urls.py:normalize_target_url`)**
   - Fails closed with exit code `2` unless `--authorized` is explicitly passed.
   - Permits `http`/`https` schemes only; refuses whitespace, invalid ports, embedded credentials (`@` or userinfo), `?query`, `#fragment`, backslashes, and dot/matrix segments (`.`, `..`, `..;param`) across up to 8 `unquote()` decode layers (`InvalidTargetURL`). Preserves valid base subpaths without trailing slash.
2. **Network destination and TLS boundary (`client.py:ForgeClient`, `_assert_public_target_async`, `_PinnedPublicBackend`)**
   - `--deny-private` checks literal IPs and resolves hostnames via `socket.getaddrinfo(..., SOCK_STREAM)` under the `asyncio.timeout` budget in `_assert_public_target_async` and inside `_PinnedPublicBackend.connect_tcp`, connecting TCP directly to validated public IPs (mitigating DNS rebinding). Dual-layer checks reject loopback, RFC1918, link-local, multicast, reserved, unspecified, site-local, non-global, `%`-scoped, and `_SPECIAL_DENY_NETS` ranges (CGNAT, benchmarking, SIIT, NAT64, Teredo, 6to4).
   - `httpx.AsyncClient(..., trust_env=False)` blocks ambient proxy (`HTTP_PROXY`/`HTTPS_PROXY`) and ambient CA (`SSL_CERT_FILE`) environment injection.
   - Certificate verification cannot be disabled (`verify=False` raises `ValueError`); `--ca-bundle` requires a non-symlink regular file `<= 1 MiB` loaded via `ssl.create_default_context(cadata=...)`.
3. **Finite allowlist and profile scope (`safety.py:SAFE_GET_PATHS`, `providers/base.py`)**
   - `ForgeClient.get()` refuses every path outside `SAFE_GET_PATHS`: `{"/api/v1/version", "/v2/", "/", "/api/v1/repos/search?limit=1", "/explore/repos", "/api/v1/users/search?limit=1"}`.
   - Method is strictly `GET`; `follow_redirects=False` disables redirects; retries are disabled.
   - Profiles slice scope within the allowlist (`minimal=1`, `standard=5`, `extended=6`) under hard ceiling `request_budget <= 12`. Providers cannot instantiate clients or run subprocesses.
4. **Credential and session isolation (`cli.py:scan`, `client.py:ForgeClient`)**
   - Token precedence prefers explicit `--token` over `VERSIONSEC_TOKEN` and `FORGEGUARD_TOKEN` environment variables (Typer `envvar=["VERSIONSEC_TOKEN", "FORGEGUARD_TOKEN"]` resolves `VERSIONSEC_TOKEN` before `FORGEGUARD_TOKEN`) and rejects ASCII control characters; `self.has_token` requires `scheme == "https"` (HTTP drops tokens with stderr warning).
   - Separate `_anon` and `_auth` clients ensure only `/api/v1/version` may authenticate; cookies are cleared before requests and in `finally:`. Any `/api/v1/version` body echoing `self._token` is rejected (`invalid_version`).
5. **Transport budgets and minimization (`client.py:ForgeClient.get`)**
   - One `asyncio.Lock` serializes all HTTP reads (`timeout <= 10s`, `total_timeout <= 60s`, streaming chunk limit `body_limit <= 262,144` bytes after decompression).
   - Non-version response bodies are measured and immediately discarded; only closed-value booleans/integers survive (`status`, `complete`, `html`, `json`, `https`, `nosniff`, `frame_policy`, `hsts_present`, `csp_present`). Raw arbitrary headers, cookies, repository names, and user objects never enter reports.

## Offline Config and Runner Snapshot Boundary

- **Zero network (`config_review.py`, `runner_review.py`)**: Never instantiates `ForgeClient` (`request_count = 0`), sets `scope = "operator-snapshot"`, `product_confirmed = False`, `product_source = "operator-declared"`, and never opens `app.ini`, `.runner`, databases, or private keys.
- **Filesystem safety (`cli._read_safe_file`)**: Rejects symlinks and Windows reparse points on targets and parent directories (`safety.is_reparse_or_symlink`), opens POSIX descriptors with `os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, validates `stat.S_ISREG`, and bounds reads (`256 KiB` snapshots, `1 MiB` CA bundles).
- **Strict schemas**: `Snapshot` (`forgeguard.config-snapshot.v1`) and `RunnerSnapshot` (`forgeguard.runner-snapshot.v1`) enforce Pydantic `ConfigDict(extra="forbid", strict=True)` and alias regex `^[a-zA-Z0-9_-]{1,64}$`. Raw validation errors are suppressed from CLI output to avoid leaking secret values from malformed inputs.
- **Freshness and runner semantics**: Both offline commands require timezone-aware `snapshot_at` within `0 <= age <= 30 days`. Host-engine runner snapshots emit `INFORMATIONAL` / `not_applicable` on container-only controls; `FG-RUNNER-PLUGIN` applies only to Forgejo Runner `>= 13.1.0` when enabled.
- **Atomic safe writes (`output.py`, `report.py`)**: Refuses existing target files, symlinks, missing parent directories, and duplicate outputs; writes via `mkstemp` + `fsync` + `os.link`. `_markdown_text()` neutralizes Markdown metacharacters, HTML characters, and Unicode control/bidirectional formatting (`Cc`, `Cf`, `Zl`, `Zp`).

## Frozen Advisory Catalog and Deterministic Completeness

- Bundled data-only catalogs (`versionsec/advisories/catalog/gitea.json`, `forgejo.json`) perform zero runtime advisory fetches and enforce disjoint inclusive semver `Interval` bounds (`advisories/models.py`). Each record carries `source_sha256` and single-document `retrieval_url`, verified offline by `tests/test_sources.py`.
- Opposing product markers (`product_conflict`), declared-vs-observed mismatches (`version_conflict`), non-semver/prerelease strings, or versions outside qualified bounds force `INDETERMINATE`.
- Any `INDETERMINATE` or `applicability="undetermined"` finding forces `score.value=None`, `grade="N/A"`, `assessed=False`, and exit code `4`. Complete runs aggregate unique `penalty_group` maximums (`policy.py`, `scoring.py`) and return `0` (clean / dry-run) or `5` (complete with `WARN`/`FAIL`). Input/auth refusals exit `2`; execution errors exit `3`.

## SARIF 2.1.0 Output Contract (`versionsec/exporters/sarif.py`)

- Validates output against bundled unmodified OASIS SARIF 2.1.0 errata01 (`versionsec/schemas/sarif-2.1.0.json`, SHA-256 `c3b4bb2d...`), serialized ASCII-safe.
- Populates `tool.driver.rules[]` for all findings, emits `results[]` exclusively for `WARN`/`FAIL`, uses `logicalLocations[]` (`kind: "resource"`, never synthetic file/line guesses), and derives stable `partialFingerprints["versionsec/v1"]` from SHA-256 over target URL, rule ID, policy, and optional runner alias.
