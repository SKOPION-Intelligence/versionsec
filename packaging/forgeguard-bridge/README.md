<p align="center">
  <img src="https://raw.githubusercontent.com/SKOPION-Intelligence/versionsec/main/assets/versionsec_logo_300.png" width="96" alt="VersionSec" />
</p>

<h1 align="center">ForgeGuard Compatibility Bridge</h1>

<p align="center">
  <strong>ForgeGuard is now <a href="https://pypi.org/project/versionsec/">VersionSec</a>.</strong><br />
  Metadata-only compatibility package pinning <code>versionsec==0.7.5</code> with zero duplicated modules.
</p>

VersionSec checks self-hosted Gitea or Forgejo servers, `app.ini` configs, and CI runner setups for known version vulnerabilities and risky defaults without touching your source code or server state.

---

## Install

Prefer installing the canonical package directly:

```bash
python -m pip install versionsec==0.7.5
versionsec --help
```

Existing automation that depends on `forgeguard` resolves to the exact same implementation:

```bash
python -m pip install forgeguard==0.7.5   # installs versionsec==0.7.5
forgeguard --help                          # compatibility CLI entrypoint
```

Both imports resolve to identical module objects:

```python
import forgeguard
import versionsec
```

## Compatibility Guarantees

- **Zero drift:** `forgeguard` contains only distribution metadata pinning `versionsec==0.7.5`.
- **Unchanged report contracts:** All `FG-*` finding identifiers, CLI flags, `FORGEGUARD_TOKEN` fallback, and schema IDs (`forgeguard.assessment.v1`, `forgeguard.config-snapshot.v1`, `forgeguard.runner-snapshot.v1`) remain preserved so existing CI pipelines continue working without edits.
- **Standalone & read-only:** Runs locally under `Apache-2.0` against one authorized self-hosted Gitea or Forgejo instance (`scan`) or offline anonymized snapshots (`config review`, `runner review`) with Markdown, JSON, and SARIF 2.1.0 outputs.

## Links

- **Canonical package:** [pypi.org/project/versionsec](https://pypi.org/project/versionsec/)
- **Source & documentation:** [github.com/SKOPION-Intelligence/versionsec](https://github.com/SKOPION-Intelligence/versionsec)
- **Website:** [versionsec.com](https://versionsec.com)
- **Migration guide:** [MIGRATION.md](https://github.com/SKOPION-Intelligence/versionsec/blob/main/MIGRATION.md)
- **License:** [Apache-2.0](https://github.com/SKOPION-Intelligence/versionsec/blob/main/LICENSE)

Maintained by SKOPION Intelligence.
