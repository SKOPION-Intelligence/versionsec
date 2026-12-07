# Security Policy

## Supported Versions

VersionSec v0.x is experimental. Security fixes are handled on the latest v0.x release line.

## Reporting A Vulnerability

Use [GitHub private vulnerability reporting](https://github.com/SKOPION-Intelligence/versionsec/security/advisories/new) so maintainers can discuss and remediate the issue without publishing it first.

If that workflow is unavailable to you, email `security@versionsec.com`.

Please include:

- A concise description of the issue.
- A minimal reproduction against a local or synthetic target.
- The VersionSec version and Python version.

Do not submit reports based on scanning third-party instances without authorization. Do not include sensitive values in reports.

VersionSec is a defensive self-check tool for operators assessing their own authorized systems.

## Response Process and Target Timelines

- **Acknowledgement:** Maintainers target acknowledging private reports within `3` business days.
- **Triage and validation:** Confirmed reports affecting bounded network safety, file handling, or snapshot parsing target triage assessment within `14` days.
- **Coordinated disclosure:** Critical and high-severity vulnerabilities target remediation within `30` days (`<= 60` days maximum for medium+ issues) alongside a GitHub Security Advisory (`GHSA`) and PyPI patch release.
- **No silent fixes:** Security fixes are disclosed through `CHANGELOG.md` notes and repository advisories once patched packages are live.

## Reporter Credit Policy

Verifiable reporters who follow coordinated private disclosure and avoid unauthorized third-party scanning may opt in to explicit credit in the published GitHub Security Advisory and `CHANGELOG.md` release notes (or remain anonymous upon request).
