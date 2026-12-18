from __future__ import annotations

import asyncio
import json
import os
import re
import ssl
import stat
import sys
from importlib.metadata import entry_points
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError

from .advisories.evaluator import catalog
from .client import ForgeClient
from .config_review import Snapshot, review
from .engine import assess
from .models import Status
from .output import prepare_outputs, render_outputs
from .providers.registry import PROVIDERS
from .runner_review import RunnerSnapshot
from .runner_review import review as runner_review_fn
from .safety import CONTROL_OR_BIDI_RE, TOKEN_RE, is_reparse_or_symlink
from .urls import normalize_target_url
from .version import __version__

_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_EXIT_CODES_EPILOG = (
    "Exit codes: 0 clean/dry-run | 2 refused/invalid input | "
    "3 execution/output error | 4 incomplete/ungraded | 5 complete with WARN/FAIL."
)

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
    epilog=_EXIT_CODES_EPILOG,
    help="VersionSec by SKOPION Intelligence. Read-only security posture review for one authorized Gitea or Forgejo instance.",
)
config_app = typer.Typer(
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
    help="Offline review of explicitly supplied anonymized configuration snapshots.",
)
app.add_typer(config_app, name="config")
runner_app = typer.Typer(
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
    help="Offline review of an explicitly supplied Actions runner posture snapshot.",
)
app.add_typer(runner_app, name="runner")

CANONICAL_ENTRYPOINT = "versionsec"


def invocation_name() -> str:
    """Return the console-script name the user actually invoked."""
    raw = Path(sys.argv[0]).name.lower() if sys.argv and sys.argv[0] else ""
    return raw.removesuffix(".exe").removesuffix(".py")


def alias_entrypoints() -> frozenset[str]:
    """Console scripts this package installs, read from metadata rather than hardcoded."""
    try:
        scripts = entry_points(group="console_scripts")
    except (
        OSError,
        ValueError,
        KeyError,
    ):  # pragma: no cover - broken install metadata
        return frozenset()
    return frozenset(
        script.name
        for script in scripts
        if script.value.startswith(f"{CANONICAL_ENTRYPOINT}.cli")
        and script.name != CANONICAL_ENTRYPOINT
    )


def version_line() -> str:
    """Release-contract version string; canonical brand even on a compatibility alias."""
    invoked = invocation_name()
    if invoked in alias_entrypoints():
        return f"VersionSec {__version__} ({invoked} compatibility CLI)"
    return f"VersionSec {__version__}"


def _version_option(value: bool) -> None:
    if value:
        typer.echo(version_line())
        raise typer.Exit()


@app.callback()
def entrypoint(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_option,
            is_eager=True,
            help="Show the VersionSec version and exit.",
        ),
    ] = False,
) -> None:
    """VersionSec by SKOPION Intelligence. Bounded posture for one authorized forge."""


async def _run(
    url,
    token,
    known_version,
    product,
    scan_id,
    *,
    profile="standard",
    policy="unspecified",
    ca_bundle=None,
    deny_private=False,
):
    budget = {"minimal": 1, "standard": 5, "extended": 6}[profile]
    verify_opt: bool | str | ssl.SSLContext = (
        ca_bundle
        if isinstance(ca_bundle, ssl.SSLContext)
        else (str(ca_bundle) if ca_bundle else True)
    )
    client = ForgeClient(
        url,
        token=token,
        request_budget=budget,
        verify=verify_opt,
        deny_private=deny_private,
    )
    try:
        return await assess(
            client,
            product=product,
            known_version=known_version,
            profile=profile,
            policy=policy,
            scan_id=scan_id,
        )
    finally:
        await client.aclose()


def _read_safe_file(path: Path, max_bytes: int, label: str) -> bytes:
    """Read a non-symlink regular file up to max_bytes without following symlinks."""
    abs_path = path.absolute()
    if any(is_reparse_or_symlink(p) for p in (path, abs_path, *abs_path.parents)):
        raise ValueError(f"{label} must not traverse or be a symlink")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _refuse(message):
    typer.echo("REFUSED: " + message, err=True)
    raise typer.Exit(2)


def _finish(result, paths):
    try:
        rendered = render_outputs(result, paths)
    except (OSError, ValueError):
        typer.echo("EXECUTION ERROR: could not safely write report output", err=True)
        raise typer.Exit(3) from None
    if rendered is not None:
        typer.echo(rendered, nl=False)
    if not result.score.assessed:
        raise typer.Exit(4)
    if any(f.status in (Status.FAIL, Status.WARN) for f in result.findings):
        raise typer.Exit(5)


@app.command(epilog=_EXIT_CODES_EPILOG)
def scan(
    ctx: typer.Context,
    url: Annotated[str, typer.Option("--url", help="One authorized HTTP(S) base URL")],
    authorized: Annotated[
        bool,
        typer.Option(
            "--authorized/--no-authorized",
            help="Explicitly affirm written authorization before running checks",
        ),
    ] = False,
    product: Annotated[
        str | None,
        typer.Option(
            "--product",
            help="Operator-declared gitea or forgejo; omission is unconfirmed, ungraded",
        ),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            # Deterministic precedence: canonical VERSIONSEC_TOKEN wins over the
            # retained legacy FORGEGUARD_TOKEN alias when both are set.
            envvar=["VERSIONSEC_TOKEN", "FORGEGUARD_TOKEN"],
            help="Optional read-only API token (prefer VERSIONSEC_TOKEN env var; CLI flag may enter shell history)",
        ),
    ] = None,
    known_version: Annotated[
        str | None,
        typer.Option(
            "--known-version",
            help="Trusted inventory version; does not identify product",
        ),
    ] = None,
    scan_id: Annotated[
        str,
        typer.Option(
            "--scan-id",
            help="Operator scan label recorded in metadata (1-64 chars: A-Za-z0-9._-)",
        ),
    ] = "fg_local",
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            help="Output path prefix; refuses overwrites and appends .json/.sarif extensions",
        ),
    ] = None,
    fmt: Annotated[
        str, typer.Option("--format", help="Comma list: md,json,sarif")
    ] = "md",
    profile: Annotated[
        str,
        typer.Option(
            "--profile",
            help="GET request budget profile: minimal (1), standard (5), or extended (6)",
        ),
    ] = "standard",
    policy: Annotated[
        str, typer.Option("--policy", help="public, private or unspecified")
    ] = "unspecified",
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show plan without DNS or HTTP")
    ] = False,
    ca_bundle: Annotated[
        Path | None, typer.Option("--ca-bundle", help="Explicit trusted CA bundle")
    ] = None,
    deny_private: Annotated[
        bool,
        typer.Option(
            "--deny-private",
            help="Refuse private, loopback, link-local, or non-public target addresses",
        ),
    ] = False,
):
    """Assess one instance with bounded GET-only requests."""
    if not authorized:
        _refuse("pass --authorized to affirm authorization (use --dry-run to preview)")
    product = product.strip().lower() if product is not None else None
    if product is not None and product not in PROVIDERS:
        _refuse("accepts only '--product gitea' or '--product forgejo'")
    if profile not in ("minimal", "standard", "extended"):
        _refuse("Unknown --profile; choose minimal, standard, or extended")
    if policy not in ("private", "public", "unspecified"):
        _refuse("Unknown --policy; choose public, private, or unspecified")
    if token is not None:
        if not token.strip():
            _refuse("Token must not be empty or whitespace-only")
        if not TOKEN_RE.fullmatch(token):
            _refuse(
                "Token contains invalid control characters, whitespace, or non-ASCII bytes"
            )
    ca_ctx: ssl.SSLContext | None = None
    try:
        url = normalize_target_url(url)
        paths = prepare_outputs(fmt, out)
        if not _SCAN_ID_RE.fullmatch(scan_id):
            raise ValueError("Scan ID must match ^[A-Za-z0-9._-]{1,64}$")
        if known_version is not None and (
            len(known_version) > 128 or CONTROL_OR_BIDI_RE.search(known_version)
        ):
            raise ValueError(
                "Inventory version exceeds length limit or contains control characters"
            )
    except (ValueError, OSError) as exc:
        _refuse(str(exc))
    if ca_bundle:
        try:
            ca_bytes = _read_safe_file(ca_bundle, 1048576, "CA bundle")
            ca_text = ca_bytes.decode("utf-8")
            ca_ctx = ssl.create_default_context(cadata=ca_text)
        except (OSError, ValueError, UnicodeDecodeError, ssl.SSLError):
            _refuse("CA bundle could not be safely read or parsed")
    source = ctx.get_parameter_source("token")
    if token and source is not None and source.name == "COMMANDLINE":
        typer.echo(
            "SECURITY WARNING: prefer VERSIONSEC_TOKEN; --token may enter shell history",
            err=True,
        )
    if token and not url.startswith("https://"):
        typer.echo(
            "SECURITY WARNING: token ignored for non-HTTPS target",
            err=True,
        )
    plan = PROVIDERS[product or "gitea"].request_plan(profile)
    if dry_run:
        typer.echo(
            json.dumps(
                {
                    "product": product or "unknown",
                    "profile": profile,
                    "policy": policy,
                    "paths": list(plan),
                    "method": "GET",
                    "request_budget": len(plan),
                    "request_timeout_seconds": 10,
                    "total_timeout_seconds": 60,
                    "body_limit_bytes": 262144,
                    "authenticated_paths": ["/api/v1/version"]
                    if token and url.startswith("https:")
                    else [],
                },
                sort_keys=True,
            )
        )
        return
    try:
        # Preserve the existing five positional arguments for integrations.
        extra: dict[str, Any] = {}
        if profile != "standard":
            extra["profile"] = profile
        if policy != "unspecified":
            extra["policy"] = policy
        if ca_ctx is not None:
            extra["ca_bundle"] = ca_ctx
        if deny_private:
            extra["deny_private"] = True
        result = asyncio.run(_run(url, token, known_version, product, scan_id, **extra))
    except (OSError, ValueError, RuntimeError):
        typer.echo("EXECUTION ERROR: assessment could not be completed", err=True)
        raise typer.Exit(3) from None
    _finish(result, paths)


@config_app.command("review", epilog=_EXIT_CODES_EPILOG)
def config_review(
    snapshot: Annotated[
        Path,
        typer.Option(
            "--snapshot",
            help="Path to a secret-free forgeguard.config-snapshot.v1 JSON file",
        ),
    ],
    policy: Annotated[
        str,
        typer.Option(
            "--policy",
            help="Intended exposure policy: public, private, or unspecified",
        ),
    ] = "unspecified",
    product: Annotated[
        str | None,
        typer.Option(
            "--product",
            help="Optional expected product confirmation: gitea or forgejo",
        ),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            help="Output path prefix; refuses overwrites and appends .json/.sarif extensions",
        ),
    ] = None,
    fmt: Annotated[
        str, typer.Option("--format", help="Comma list: md,json,sarif")
    ] = "md",
):
    """Zero-network configuration review; no app.ini discovery or runtime claims."""
    product = product.strip().lower() if product is not None else None
    if policy not in ("public", "private", "unspecified"):
        _refuse("Unknown --policy; choose public, private, or unspecified")
    if product not in (None, "gitea", "forgejo"):
        _refuse("accepts only '--product gitea' or '--product forgejo'")
    try:
        paths = prepare_outputs(fmt, out, snapshot)
        raw = _read_safe_file(snapshot, 262144, "Snapshot")
    except (ValueError, OSError) as exc:
        _refuse(str(exc))
    try:
        parsed = Snapshot.model_validate_json(raw)
        result = review(parsed, policy=policy, product=product)
    except (ValueError, ValidationError):
        # Validation errors can contain rejected secret-bearing input.
        _refuse("Invalid snapshot; check the closed config-snapshot schema")
    _finish(result, paths)


@runner_app.command("review", epilog=_EXIT_CODES_EPILOG)
def runner_review(
    snapshot: Annotated[
        Path,
        typer.Option(
            "--snapshot",
            help="Path to a secret-free forgeguard.runner-snapshot.v1 JSON file",
        ),
    ],
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            help="Output path prefix; refuses overwrites and appends .json/.sarif extensions",
        ),
    ] = None,
    fmt: Annotated[
        str, typer.Option("--format", help="Comma list: md,json,sarif")
    ] = "md",
):
    """Zero-network review of an operator-declared runner posture snapshot."""
    try:
        paths = prepare_outputs(fmt, out, snapshot)
        raw = _read_safe_file(snapshot, 262144, "Snapshot")
    except (ValueError, OSError) as exc:
        _refuse(str(exc))
    try:
        parsed = RunnerSnapshot.model_validate_json(raw)
        result = runner_review_fn(parsed)
    except (ValueError, ValidationError):
        # Validation errors can contain rejected secret-bearing input.
        _refuse("Invalid snapshot; check the closed runner-snapshot schema")
    _finish(result, paths)


@app.command("providers")
def list_providers():
    """Show provider capabilities and exact configuration qualification targets."""
    typer.echo(
        json.dumps(
            [
                {
                    "id": p.id,
                    "revision": p.revision,
                    "qualification_targets": list(p.qualified_versions),
                    "config_keys": [s.key for s in p.settings],
                    "api_source": p.api_source,
                    "config_source": p.config_source,
                    "runner_product": p.runner.product,
                    "runner_qualification_targets": list(p.runner.qualified_versions),
                    "runner_security_source": p.runner.security_source,
                    "integration_status": "See release candidate evidence; target list is not a test result.",
                }
                for p in PROVIDERS.values()
            ],
            indent=2,
        )
    )


@app.command("checks")
def list_checks():
    """List implemented checks and their evidence scopes."""
    checks = {
        "FG-VER": "Operator product and version provenance",
        "FG-VER-DISCLOSE": "Observed anonymous version",
        "FG-SIGNIN": "Repository-browser HTTP status only",
        "FG-REG": "OCI root HTTP status only",
        "FG-ANON": "Two allowlisted API statuses only",
        "FG-HTTP": "Bounded transport/header observations",
        "FG-ROOT-HTTP": "Extended root HTTP observation",
    }
    for p in PROVIDERS:
        for r in catalog(p)[0]:
            checks[r.id] = p + ": " + r.title
    for suffix in ("REGISTRATION", "SIGNIN", "PRIVACY", "MFA"):
        checks["FG-CONFIG-" + suffix] = "Offline declared " + suffix.lower()
    for suffix, text in (
        ("VERSION", "Runner version provenance"),
        ("EXECUTION", "Execution engine isolation level"),
        ("PRIVILEGED", "Privileged container mode"),
        ("VOLUMES", "Host volume mount allowlist"),
        ("DOCKER", "Docker socket exposure to job containers"),
        ("NETWORK", "Job container network mode"),
        ("EPHEMERAL", "Runner credential/registration lifetime"),
        ("PLUGIN", "Experimental plugin execution engine usage"),
    ):
        checks["FG-RUNNER-" + suffix] = "Offline declared runner: " + text
    for id_, text in sorted(checks.items()):
        typer.echo(f"{id_:28} {text}")


def main():
    app()


if __name__ == "__main__":
    main()
