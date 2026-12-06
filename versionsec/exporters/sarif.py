import hashlib

from ..models import Status
from .json import report_data


def to_sarif(result):
    data = report_data(result)
    findings = sorted(result.findings, key=lambda f: f.id)
    rules = [
        {
            "id": f.id,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.rationale or f.title},
            "help": {"text": f.remediation or "Review the limited evidence."},
            "properties": {"references": sorted(f.references)},
        }
        for f in findings
    ]
    results = []
    for index, f in enumerate(findings):
        if f.status not in (Status.WARN, Status.FAIL):
            continue
        catalog_meta = (
            data.get("catalog") if isinstance(data.get("catalog"), dict) else {}
        )
        extra_meta = getattr(result, "metadata", None)
        meta = extra_meta if isinstance(extra_meta, dict) else {}
        runner_alias = meta.get("runner_alias") or catalog_meta.get("runner_alias")
        fp_parts = [result.target.url, f.id, data.get("policy", "legacy")]
        if runner_alias:
            fp_parts.append(str(runner_alias))
        fingerprint = hashlib.sha256("\0".join(fp_parts).encode()).hexdigest()
        target_label = (
            f"{result.target.url}#{runner_alias}" if runner_alias else result.target.url
        )
        results.append(
            {
                "ruleId": f.id,
                "ruleIndex": index,
                "level": "error" if f.status == Status.FAIL else "warning",
                "message": {"text": f.rationale or f.title},
                "locations": [
                    {"logicalLocations": [{"name": target_label, "kind": "resource"}]}
                ],
                "partialFingerprints": {"versionsec/v1": fingerprint},
                "properties": {
                    "evidence_state": f.evidence_state.value,
                    "versionOnly": getattr(f, "scope", None) == "version",
                },
            }
        )
    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VersionSec",
                        "version": result.tool["version"],
                        "informationUri": "https://github.com/SKOPION-Intelligence/versionsec",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
                "properties": {
                    "assessmentComplete": result.score.assessed,
                    "incompleteChecks": result.score.incomplete_checks,
                    "skippedChecks": data.get("skipped_checks", []),
                    "profile": data.get("profile", "legacy"),
                    "policy": data.get("policy", "unspecified"),
                    "limitations": data.get("limitations", []),
                    "catalog": data.get("catalog", {}),
                },
            }
        ],
    }
