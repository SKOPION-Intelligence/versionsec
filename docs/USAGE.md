# Usage

VersionSec (`versionsec`, or compatibility alias `forgeguard`) inspects one authorized self-hosted Gitea or Forgejo instance (`scan`), an anonymized `app.ini` snapshot (`config review`), or a runner snapshot (`runner review`).

## Subcommands

### `versionsec providers` & `versionsec checks`
List supported providers/qualified versions and all `23` bundled `FG-*` checks offline:

```bash
versionsec providers
versionsec checks
```

### `versionsec scan`
Run bounded read-only `GET` requests against one authorized Gitea or Forgejo base URL:

```bash
versionsec scan --url https://git.example.com --authorized --product forgejo --profile standard --policy public --deny-private --format md,json,sarif --out reports/posture.md
```

Key options:
- `--url <URL>` (required): HTTP(S) base URL with optional base subpath; no embedded credentials, `?query`, `#fragment`, or dot segments.
- `--authorized` (required for `scan`): Affirm explicit operator authorization before any network request runs.
- `--product <gitea|forgejo>`: Declare product from trusted inventory; omitting leaves version advisories `INDETERMINATE` (`N/A`).
- `--profile <minimal|standard|extended>` (default `standard`): Request budget (`minimal=1`, `standard=5`, `extended=6`).
- `--policy <public|private|unspecified>` (default `unspecified`): Evaluate whether unauthenticated HTTP `200` on repos/users is expected or flagged.
- `--deny-private`: Refuse private, loopback, link-local, metadata, or non-global IPs and pin verified public DNS resolutions per connect.
- `--ca-bundle <PATH>`: Explicit trusted CA PEM bundle (`<= 1 MiB`, non-symlink regular file).
- `--token <SECRET>`: Optional read-only API token for `/api/v1/version` over HTTPS only (`--token` overrides `VERSIONSEC_TOKEN`, which overrides `FORGEGUARD_TOKEN`; prefer `VERSIONSEC_TOKEN`).
- `--known-version <VER>`: Trusted inventory version string (`<= 128` chars) to cross-check against `/api/v1/version`.
- `--scan-id <ID>` (default `fg_local`): Operator scan label (`^[A-Za-z0-9._-]{1,64}$`).
- `--format <LIST>` (default `md`): Comma-separated `md,json,sarif`. Multiple formats require `--out`.
- `--out <PATH>`: Output prefix in an existing directory; refuses symlinks and overwrites (appends `.json` and `.sarif`).
- `--dry-run`: Print request targets without DNS lookups or HTTP traffic.

### `versionsec config review`
Audit an anonymized `forgeguard.config-snapshot.v1` JSON file offline ([CONFIG_REVIEW.md](CONFIG_REVIEW.md)):

```bash
versionsec config review --snapshot anonymized-config-snapshot.json --policy private --product forgejo --format json
```

Options: `--snapshot` (required), `--policy <public|private|unspecified>`, `--product <gitea|forgejo>`, `--format`, `--out`.

### `versionsec runner review`
Audit an anonymized `forgeguard.runner-snapshot.v1` JSON file offline ([RUNNER_REVIEW.md](RUNNER_REVIEW.md)):

```bash
versionsec runner review --snapshot runner-snapshot.json --format sarif
```

Options: `--snapshot` (required), `--format`, `--out`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Complete selected assessment with no `WARN` or `FAIL`, or `--dry-run` / list command succeeded |
| `2` | Invalid CLI input, missing `--authorized`, invalid snapshot/URL, or unsafe `--out` path |
| `3` | Runtime execution or I/O failure |
| `4` | Incomplete assessment (`N/A` / `INDETERMINATE`), even when another finding warned or failed |
| `5` | Complete assessment containing one or more `WARN` or `FAIL` findings |

Registration posture is not checked through a live registration flow. Only bounded `GET` probes or explicitly supplied offline snapshot settings are evaluated. See [README](../README.md) and [migration notes](MIGRATION_0_5.md).
