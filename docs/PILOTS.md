# Public-Interest Operator Pilots

VersionSec invites self-hosted Gitea and Forgejo operators in **universities, research labs, NGOs, civic-tech organizations, and open-source foundations** to participate in structured posture assessment pilots. VersionSec runs locally under Apache-2.0 with zero cost, zero hosted control plane, and zero telemetry.

## Qualified Scope

- **Live HTTP(S) scans (`scan`):** Gitea `1.26.4`, `1.27.3` and Forgejo `15.0.8`, `16.0.4`. Non-qualified or vendor-patched versions are reported as `INDETERMINATE` (`N/A`) rather than guessed.
- **Offline posture reviews (`config review`, `runner review`):** Gitea Runner `3.4.2`, Forgejo Runner `13.0.0` / `13.1.0`, and closed 7-key server `app.ini` subsets (`forgeguard.config-snapshot.v1`, `forgeguard.runner-snapshot.v1`).

Read [AUTHORIZED_USE.md](../AUTHORIZED_USE.md) and [SECURITY_MODEL.md](SECURITY_MODEL.md) before scanning any host. Operate strictly against systems you own or have explicit authorization to assess.

## Quickstart Protocol

1. **Install verified `v0.7.5`:**
   ```bash
   python -m pip install versionsec==0.7.5
   ```
   Optional provenance verification against the attached `.sigstore.json` bundles:
   ```bash
   gh attestation verify versionsec-0.7.5-py3-none-any.whl --repo SKOPION-Intelligence/versionsec
   ```
2. **Dry-run (zero DNS, zero HTTP packets):**
   ```bash
   versionsec scan --url https://git.example.org --authorized --product <gitea|forgejo> --profile standard --policy <public|private> --dry-run
   ```
3. **Bounded live posture self-check (`<= 5-6` serial GETs, no retries or redirects):**
   ```bash
   versionsec scan --url https://git.example.org --authorized --product <gitea|forgejo> --profile standard --policy <public|private> --format md,json,sarif --out reports/pilot-scan.md
   ```
   - Use `--deny-private` for internet-facing hosts to block private/RFC1918/metadata DNS resolution; omit `--deny-private` only for authorized internal RFC1918 lab instances.
   - Use `--ca-bundle /path/to/ca.pem` for private internal CAs.
   - If `/api/v1/version` requires authentication on an HTTPS forge, export `VERSIONSEC_TOKEN` via environment variable rather than `--token`.
4. **Zero-network offline snapshot audit:**
   ```bash
   versionsec config review --snapshot anonymized-config.json --policy private --format md,json,sarif --out reports/pilot-config.md
   versionsec runner review --snapshot anonymized-runner.json --format md,json,sarif --out reports/pilot-runner.md
   ```
   Start from the synthetic snapshot templates in `examples/`: `gitea-snapshot.json`, `forgejo-snapshot.json`, `gitea-runner-snapshot.json`, and `forgejo-runner-snapshot.json`.

## Contributing Anonymized Pilot Feedback

Share anonymized findings, reverse-proxy HTTP status edge cases (e.g., subpath mounts, Nginx/Caddy responses on `/explore/repos` or `/v2/`), or version qualification requests in [GitHub Discussions](https://github.com/SKOPION-Intelligence/versionsec/discussions) or [Issues](https://github.com/SKOPION-Intelligence/versionsec/issues).

**Mandatory redaction checklist before sharing any artifact:**
- Replace `target.url` and hostnames with `https://forge.example` and synthetic `instance_alias` / `runner_alias` identifiers.
- Remove internal IPs, private CA subject names, timestamps if sensitive, and free-text paths.
- Never submit raw `app.ini`, `.runner`, `VERSIONSEC_TOKEN`, cookies, HTTP packet captures, or unredacted production logs.
- Report potential vulnerabilities in VersionSec itself privately per [SECURITY.md](../SECURITY.md).

## Support Boundary

Pilot support is provided by maintainers on a best-effort basis without commercial SLA or compliance certification. Verified operator findings directly prioritize upstream release qualification and roadmap milestones.
