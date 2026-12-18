import json

from ..report import _markdown_text
from ..report import render_markdown as legacy_markdown
from ..safety import CONTROL_OR_BIDI_RE
from .json import report_data


def _safe_references(references) -> str:
    """Render reference URLs cleanly without breaking underscores in HTTP links."""
    out: list[str] = []
    for ref in references:
        clean = CONTROL_OR_BIDI_RE.sub("", str(ref)).strip()
        if clean.startswith(("https://", "http://")):
            for ch, enc in (
                ("\\", "%5C"),
                ("<", "%3C"),
                (">", "%3E"),
                ("[", "%5B"),
                ("]", "%5D"),
                ("`", "%60"),
                ("*", "%2A"),
                (" ", "%20"),
            ):
                clean = clean.replace(ch, enc)
            out.append(clean)
        else:
            out.append(_markdown_text(clean))
    return ", ".join(out)


def render_markdown(result):
    if not hasattr(result, "schema_id"):
        return legacy_markdown(result)
    data = report_data(result)
    esc = _markdown_text
    score_val = result.score.value if result.score.assessed else "N/A"
    out = [
        f"# VersionSec — {esc(result.target.url)}",
        "",
        f"Schema: {esc(result.schema_id)} | Profile: {esc(result.profile)} | Policy: {esc(result.policy)}",
        f"Score: {esc(score_val)} ({esc(result.score.grade)})",
        f"Requests: {result.request_count}; incomplete: {esc(', '.join(result.score.incomplete_checks) or 'none')}",
        f"Skipped by profile: {esc(', '.join(result.skipped_checks) or 'none')}",
        "",
        "Product and version provenance: "
        + esc(
            json.dumps(
                data["identity"], sort_keys=True, ensure_ascii=True, allow_nan=False
            )
        ),
        "",
        "Catalog: "
        + esc(
            json.dumps(
                data["catalog"], sort_keys=True, ensure_ascii=True, allow_nan=False
            )
        ),
        "",
    ]
    finding_dumps = data.get("findings", [])
    for f, f_dump in zip(result.findings, finding_dumps, strict=True):
        out.extend(
            [
                f"## {esc(f.id)} — {esc(f.title)}",
                f"{f.status.value} | {f.evidence_state.value} | {f.applicability}",
                f"Source: {esc(f.source)}",
                f"Observed: {esc(json.dumps(f_dump['observed'], sort_keys=True, ensure_ascii=True, allow_nan=False))}",
                f"Expected: {esc(f.expected)}",
                f"Reason: {esc(f.reason)}",
                f"Action: {esc(f.remediation)}",
                f"References: {_safe_references(f.references)}",
                "",
            ]
        )
    out.extend(["## Limits", *("- " + esc(x) for x in result.limitations)])
    return "\n".join(line.rstrip() for line in out) + "\n"
