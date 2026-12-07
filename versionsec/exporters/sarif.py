import hashlib
import json
from urllib.parse import quote

from ..models import Status
from .json import report_data


def to_sarif(result):
    data = report_data(result)
    findings = sorted(result.findings, key=lambda f: (f.id, f.status.value, f.title))
    rules = []
    rule_index_by_id: dict[str, int] = {}
    for f in findings:
        if f.id not in rule_index_by_id:
            rule_index_by_id[f.id] = len(rules)
            rules.append(
                {
                    "id": f.id,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.rationale or f.title},
                    "help": {"text": f.remediation or "Review the limited evidence."},
                    "properties": {"references": sorted(f.references)},
                }
            )
    catalog_meta = data.get("catalog") if isinstance(data.get("catalog"), dict) else {}
    extra_meta = getattr(result, "metadata", None)
    meta = extra_meta if isinstance(extra_meta, dict) else {}
    runner_alias = meta.get("runner_alias")
    if runner_alias is None or runner_alias == "":
        runner_alias = catalog_meta.get("runner_alias")
    policy_val = str(data.get("policy") or "legacy")
    has_runner_alias = runner_alias is not None and str(runner_alias) != ""
    target_label = (
        f"{result.target.url}#{quote(str(runner_alias), safe='-._~')}"
        if has_runner_alias
        else result.target.url
    )
    results = []
    for f in findings:
        if f.status not in (Status.WARN, Status.FAIL):
            continue
        fp_parts = [result.target.url, f.id, policy_val]
        if has_runner_alias:
            fp_parts.append(str(runner_alias))
        if any("\x00" in p for p in fp_parts):
            fp_raw = json.dumps(fp_parts, ensure_ascii=True)
        else:
            fp_raw = "\0".join(fp_parts)
        fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()
        results.append(
            {
                "ruleId": f.id,
                "ruleIndex": rule_index_by_id[f.id],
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
                        "version": result.tool.get("version", "0+unknown"),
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
