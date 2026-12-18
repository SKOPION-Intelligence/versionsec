from __future__ import annotations

import asyncio
import json
import socket
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path

import jsonschema
import pytest
import yaml
from typer.testing import CliRunner

import versionsec.cli as cli_module
from versionsec.advisories.evaluator import catalog, evaluate
from versionsec.cli import _read_safe_file, app
from versionsec.client import ForgeClient
from versionsec.engine import identify
from versionsec.exporters.sarif import to_sarif
from versionsec.models import EvidenceState, Severity, Status
from versionsec.providers.forgejo import ForgejoProvider
from versionsec.providers.gitea import GiteaProvider
from versionsec.report import _markdown_text
from versionsec.runner_review import RunnerSnapshot
from versionsec.runner_review import review as runner_review
from versionsec.urls import InvalidTargetURL, normalize_target_url

NOW = datetime(2026, 9, 10, 18, tzinfo=UTC)


def test_gitea_cve_2026_60004_frozen_advisory_boundaries():
    records, meta = catalog("gitea")
    assert meta["version"] == "2026-12-06.1"
    record = records[2]
    assert record.id == "FG-CVE-60004"

    vuln = evaluate(record, identify("gitea", "1.27.0", None))
    assert vuln.status == Status.FAIL
    assert vuln.evidence_state == EvidenceState.ASSESSED
    assert vuln.severity == Severity.critical
    assert vuln.evidence == {"outcome": "affected"}

    for safe_ver in ("1.27.1", "1.27.3"):
        safe = evaluate(record, identify("gitea", safe_ver, None))
        assert safe.status == Status.PASS
        assert safe.evidence_state == EvidenceState.ASSESSED
        assert safe.evidence == {"outcome": "fixed"}

    old = evaluate(record, identify("gitea", "1.16.9", None))
    assert old.status == Status.INFO
    assert old.evidence_state == EvidenceState.INDETERMINATE
    assert old.evidence == {"outcome": "undetermined"}


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1",
        "http://10.2.3.4",
        "https://169.254.169.254",
        "https://[::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[fe80::1]",
    ],
)
def test_client_deny_private_rejects_non_public_ips(url: str):
    with pytest.raises(ValueError, match="deny-private"):
        ForgeClient(url, deny_private=True)


def test_client_deny_private_rejects_dns_to_private_and_allows_public(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.42", port))
        ],
    )
    with pytest.raises(ValueError, match="deny-private"):
        ForgeClient("https://internal.example", deny_private=True)

    def raise_gaierror(host, port, type=0):
        raise socket.gaierror("name resolution failure")

    monkeypatch.setattr(socket, "getaddrinfo", raise_gaierror)
    with pytest.raises(ValueError, match="resolved to a public address"):
        ForgeClient("https://missing.example", deny_private=True)

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    client = ForgeClient("https://public.example", deny_private=True)
    try:
        assert client.base == "https://public.example"
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, type=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))
            ],
        )
        with pytest.raises(ValueError, match="deny-private"):
            asyncio.run(client.get("/api/v1/version"))
    finally:
        asyncio.run(client.aclose())


def test_cli_missing_ca_bundle_refused(tmp_path: Path):
    missing_ca = tmp_path / "does-not-exist.pem"
    res = CliRunner().invoke(
        app,
        [
            "scan",
            "--url",
            "https://forge.example",
            "--authorized",
            "--product",
            "gitea",
            "--ca-bundle",
            str(missing_ca),
        ],
    )
    assert res.exit_code == 2
    assert "REFUSED" in res.output


def test_cli_deny_private_refuses_loopback_cleanly():
    res = CliRunner().invoke(
        app,
        [
            "scan",
            "--url",
            "https://127.0.0.1",
            "--authorized",
            "--product",
            "gitea",
            "--deny-private",
        ],
    )
    assert res.exit_code == 3
    assert "EXECUTION ERROR" in res.output


def test_cli_token_hygiene_and_http_warning(monkeypatch):
    bad_tok = "abc\ndef_secret_token"
    res_ctrl = CliRunner().invoke(
        app,
        ["scan", "--url", "https://forge.example", "--authorized", "--token", bad_tok],
    )
    assert res_ctrl.exit_code == 2
    assert "REFUSED" in res_ctrl.output
    assert "def_secret_token" not in res_ctrl.output

    res_ws = CliRunner().invoke(
        app,
        ["scan", "--url", "https://forge.example", "--authorized", "--token", "   "],
    )
    assert res_ws.exit_code == 2
    assert "REFUSED" in res_ws.output

    async def fake_run(url, token, known_version, product, scan_id):
        from tests.test_versionsec import _synthetic_result

        return _synthetic_result()

    monkeypatch.setattr(cli_module, "_run", fake_run)
    res_http = CliRunner().invoke(
        app,
        [
            "scan",
            "--url",
            "http://forge.example",
            "--authorized",
            "--product",
            "gitea",
            "--token",
            "fg_plain_test_tok",
        ],
    )
    assert res_http.exit_code == 0
    assert "token ignored for non-HTTPS target" in res_http.output


def test_read_safe_file_bounds_and_symlink_rejection(tmp_path: Path, monkeypatch):
    f = tmp_path / "snap.json"
    f.write_bytes(b"abc")
    assert _read_safe_file(f, 10, "Snapshot") == b"abc"

    big = tmp_path / "big.pem"
    big.write_bytes(b"x" * 16)
    with pytest.raises(ValueError, match="exceeds size limit"):
        _read_safe_file(big, 15, "CA bundle")

    monkeypatch.setattr(Path, "is_symlink", lambda self: self == f)
    with pytest.raises(ValueError, match="symlink"):
        _read_safe_file(f, 100, "Snapshot")


def test_urls_rejects_semicolon_matrix_dot_segments():
    with pytest.raises(InvalidTargetURL, match="dot segments"):
        normalize_target_url("https://git.example.com/a/..;v=1/b")


def test_runner_stale_non_host_checks_are_undetermined_and_traversal_volumes_flagged():
    raw = json.loads(Path("examples", "forgejo-runner-snapshot.json").read_bytes())
    raw["execution_engine"] = "docker"
    raw["plugin_usage"] = "declared-experimental"
    raw["snapshot_at"] = (NOW - timedelta(days=31)).isoformat()
    raw["valid_volumes"] = ["foo/../bar"]
    snap = RunnerSnapshot.model_validate(raw)
    result = runner_review(snap, now=NOW)
    by_id = {f.id: f for f in result.findings}
    assert by_id["FG-RUNNER-VOLUMES"].evidence["broad_patterns"] == ["foo/../bar"]
    for cid in (
        "FG-RUNNER-PRIVILEGED",
        "FG-RUNNER-VOLUMES",
        "FG-RUNNER-DOCKER",
        "FG-RUNNER-NETWORK",
        "FG-RUNNER-PLUGIN",
    ):
        assert by_id[cid].applicability == "undetermined", cid
        assert by_id[cid].evidence_state == EvidenceState.INDETERMINATE, cid


def test_provider_mfa_setting_keys_and_cf_sanitization():
    assert GiteaProvider.mfa_setting_key == "security.TWO_FACTOR_AUTH"
    assert ForgejoProvider.mfa_setting_key == "security.GLOBAL_TWO_FACTOR_REQUIREMENT"
    cleaned = _markdown_text("safe\u202eevil\u200bname")
    assert "\u202e" not in cleaned
    assert "\u200b" not in cleaned


def test_sarif_runner_alias_fingerprint_and_logical_location_separation():
    base = json.loads(Path("examples", "gitea-runner-snapshot.json").read_bytes())
    base["privileged"] = True
    s1 = RunnerSnapshot.model_validate({**base, "runner_alias": "runner-alpha"})
    s2 = RunnerSnapshot.model_validate({**base, "runner_alias": "runner-beta"})
    sarif1 = to_sarif(runner_review(s1, now=NOW))
    sarif2 = to_sarif(runner_review(s2, now=NOW))

    schema = json.loads(
        files("versionsec")
        .joinpath("schemas", "sarif-2.1.0.json")
        .read_text(encoding="utf-8")
    )
    validator = jsonschema.validators.validator_for(schema)(schema)
    validator.validate(sarif1)
    validator.validate(sarif2)

    r1 = sarif1["runs"][0]["results"][0]
    r2 = sarif2["runs"][0]["results"][0]
    assert (
        r1["partialFingerprints"]["versionsec/v1"]
        != r2["partialFingerprints"]["versionsec/v1"]
    )
    loc1 = r1["locations"][0]["logicalLocations"][0]
    loc2 = r2["locations"][0]["logicalLocations"][0]
    assert loc1["kind"] == "resource"
    assert loc1["name"] != loc2["name"]


def test_workflow_and_preflight_hardening_invariants():
    from tools.release_preflight import ALLOWED_SOURCE_REFS, _observed_run

    assert set(ALLOWED_SOURCE_REFS) == {
        "refs/heads/release/versionsec-0.7.4-audit-hardening",
    }
    obs = _observed_run("SKOPION-Intelligence/versionsec", "123;id")
    assert obs["run_id"] is None

    scorecard = yaml.safe_load(
        Path(".github/workflows/scorecard.yml").read_text(encoding="utf-8")
    )
    assert scorecard["permissions"] == {"contents": "read"}

    for wf_name in ("cflite_batch.yml", "cflite_pr.yml"):
        wf = yaml.safe_load(
            Path(".github/workflows", wf_name).read_text(encoding="utf-8")
        )
        assert "timeout-minutes" in wf["jobs"]["fuzz"]
        uses = [s.get("uses", "") for s in wf["jobs"]["fuzz"]["steps"]]
        assert any(u.startswith("actions/upload-artifact@") for u in uses)
