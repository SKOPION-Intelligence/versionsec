from __future__ import annotations

import asyncio
import gzip
import ipaddress
import json
import os
import socket
import ssl
import sys
import time
import zlib
from datetime import UTC, datetime
from pathlib import Path

import httpcore
import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from versionsec.advisories.evaluator import catalog, evaluate
from versionsec.advisories.models import Advisory, Interval
from versionsec.checks import (
    _looks_like_forgejo,
    _semver,
    check_cve_27771,
)
from versionsec.cli import _read_safe_file, app, invocation_name, version_line
from versionsec.client import (
    ForgeClient,
    _assert_public_target_async,
    _is_non_public_ip,
    _max_json_depth,
    _PinnedPublicBackend,
    _validate_verify,
)
from versionsec.config_review import Snapshot
from versionsec.config_review import review as config_review
from versionsec.engine import finding, identify
from versionsec.exporters.markdown import render_markdown
from versionsec.exporters.sarif import to_sarif
from versionsec.models import EvidenceState, Finding, Severity, Status, Target
from versionsec.output import prepare_outputs, render_outputs, write_atomic
from versionsec.policy import assess_score
from versionsec.providers.base import release_version
from versionsec.providers.registry import get_provider
from versionsec.report import _markdown_text
from versionsec.runner_review import RunnerSnapshot, _broad_volumes
from versionsec.runner_review import review as runner_review
from versionsec.scoring import score_findings
from versionsec.urls import InvalidTargetURL, normalize_target_url

NOW = datetime(2026, 9, 10, 18, tzinfo=UTC)


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self):
        for chunk in self._chunks:
            yield chunk


def test_is_non_public_ip_blocks_tunnels_and_special_ranges():
    for addr in (
        "2002:7f00:0001::1",
        "2002:0a00:0001::1",
        "2002:a9fe:a9fe::1",
        "192.88.99.1",
        "100.64.0.1",
        "198.18.0.1",
        "64:ff9b::10.0.0.1",
        "::ffff:127.0.0.1",
        "2001:0:5ef5:79fd::3f55:a0f2",
    ):
        assert _is_non_public_ip(ipaddress.ip_address(addr)) is True, addr
    assert _is_non_public_ip(ipaddress.ip_address("93.184.216.34")) is False


def test_pinned_backend_prevents_dns_rebinding_and_connects_to_pinned_ip(monkeypatch):
    connected: list[tuple[str, int]] = []

    class _FakeStream:
        pass

    class _FakeInner:
        async def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ):
            connected.append((host, port))
            return _FakeStream()

    backend = _PinnedPublicBackend()
    backend._inner = _FakeInner()

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    stream = asyncio.run(backend.connect_tcp("forge.example", 443))
    assert isinstance(stream, _FakeStream)
    assert connected == [("93.184.216.34", 443)]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ],
    )
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(backend.connect_tcp("rebind.example", 443))

    with pytest.raises(httpcore.ConnectError):
        asyncio.run(backend.connect_tcp("fe80::1%eth0", 443))
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(backend.connect_tcp("127.0.0.1", 443))
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(backend.connect_unix_socket("/var/run/docker.sock"))
    asyncio.run(backend.sleep(0))

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [],
    )
    with pytest.raises(ValueError, match="resolved no addresses"):
        asyncio.run(_assert_public_target_async("https://empty.example"))


def test_client_streaming_decompression_bomb_and_stacked_encoding_refused():
    bomb_wire = gzip.compress(b"A" * 300_000)

    async def exercise():
        client = ForgeClient("https://synthetic.invalid", token="ok-ascii-tok")
        assert client._anon.headers.get("accept-encoding") == "identity"
        await client._anon.aclose()
        await client._auth.aclose()

        # 1. Streaming gzip bomb stopped mid-stream via max_length
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    stream=_ChunkedAsyncStream([bomb_wire[:32], bomb_wire[32:]]),
                    headers={"content-encoding": "gzip"},
                )
            )
        )
        assert await client.get("/api/v1/version") is None
        assert client.observations["/api/v1/version"]["error"] == "body_limit"
        await client._anon.aclose()

        # 2. Stacked gzip, gzip rejected cleanly
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    stream=_ChunkedAsyncStream([b"abc"]),
                    headers={"content-encoding": "gzip, gzip"},
                )
            )
        )
        assert await client.get("/") is None
        assert client.observations["/"]["error"] == "body_limit"
        await client._anon.aclose()

        # 3. Valid small deflate + streaming JSON depth bomb + control chars in version
        small_deflate = zlib.compress(b'{"version": "1.27.3"}')
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    stream=_ChunkedAsyncStream([small_deflate]),
                    headers={
                        "content-encoding": "deflate",
                        "content-type": "application/json",
                    },
                )
            )
        )
        res = await client.get("/api/v1/version")
        assert res is not None and res.json() == {"version": "1.27.3"}
        await client._anon.aclose()

        nested = b"[" * 25 + b"]" * 25
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    stream=_ChunkedAsyncStream([nested]),
                )
            )
        )
        res = await client.get("/api/v1/version")
        assert (
            res is not None
            and client.observations["/api/v1/version"]["error"] == "invalid_json"
        )
        await client._anon.aclose()

        evil_ver = json.dumps({"version": "1.27.3\x1b[31m"}).encode("utf-8")
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, stream=_ChunkedAsyncStream([evil_ver]))
            )
        )
        res = await client.get("/api/v1/version")
        assert (
            res is not None
            and client.observations["/api/v1/version"]["error"] == "invalid_version"
        )
        await client._anon.aclose()

    asyncio.run(exercise())
    assert _max_json_depth(b'{"a": [1, 2]}') == 2


def test_client_token_and_verify_validation():
    for bad_tok in ("tok\u00e9n", "has space", "", "x" * 513):
        with pytest.raises(ValueError, match="Token"):
            ForgeClient("https://forge.example", token=bad_tok)

    with pytest.raises(ValueError):
        _validate_verify("")
    weak_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    weak_ctx.check_hostname = False
    weak_ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="CERT_REQUIRED"):
        _validate_verify(weak_ctx)
    strong_ctx = ssl.create_default_context()
    assert _validate_verify(strong_ctx) is strong_ctx


def test_urls_rejects_control_bidi_decoded_query_and_port_zero():
    for bad in (
        "https://forge.example/sub\x1b[31m",
        "https://forge.example/sub\u202eevil",
        "https://forge.example:0",
        "https://forge.example/%3ffoo=bar",
        "https://forge.example/%23frag",
        "https://forge.example/%2e%2e%20/etc",
    ):
        with pytest.raises(InvalidTargetURL):
            normalize_target_url(bad)


def test_semver_unicode_oversized_and_dev_rejection():
    assert _semver("1." + "1" * 4301 + ".0") is None
    assert _semver("\u0661.\u0662\u0666.\u0662") is None
    assert _semver("01.026.02") is None
    assert _semver("1.26.2+dev-1-gabcdef") is None
    assert _looks_like_forgejo("15.0.8+gitea-1.22.0") is True
    assert release_version("1\u0665.0.8") is None

    # Oversized version string on ForgeClient + unconfirmed product does not crash CVE check
    res = asyncio.run(
        check_cve_27771(
            Target(
                url="https://forge.example",
                forge="unknown",
                version="1." + "1" * 4301 + ".0",
            )
        )
    )
    assert res[0].evidence_state == EvidenceState.INDETERMINATE


def test_identify_and_policy_and_scoring_integrity():
    ident_bad = identify("forgejo", None, "15.0.0-gitea+gitea-1.22.0")
    assert ident_bad.product_conflict is True

    ident_two = identify(None, "1.27.3+gitea", "16.0.4+forgejo")
    assert ident_two.product_conflict is True

    info_only = [
        finding(
            "FG-INFO",
            "info",
            {},
            "",
            status=Status.INFO,
            state=EvidenceState.INFORMATIONAL,
            applicability="not_applicable",
        )
    ]
    s = assess_score(info_only)
    assert (
        s.assessed is False
        and s.grade == "N/A"
        and s.incomplete_checks == ["FG-COVERAGE"]
    )

    dup_findings = [
        Finding(
            id="FG-CVE-27771",
            title="a",
            severity=Severity.high,
            status=Status.FAIL,
            evidence_state=EvidenceState.ASSESSED,
        ),
        Finding(
            id="FG-CVE-27771",
            title="b",
            severity=Severity.medium,
            status=Status.INFO,
            evidence_state=EvidenceState.INDETERMINATE,
        ),
        Finding(id="FG-REG", title="r", severity=Severity.info, status=Status.PASS),
        Finding(id="FG-SIGNIN", title="s", severity=Severity.info, status=Status.PASS),
        Finding(id="FG-ANON", title="an", severity=Severity.info, status=Status.PASS),
    ]
    sc = score_findings(dup_findings)
    assert sc.assessed is False and "FG-CVE-27771" in sc.incomplete_checks


def test_broad_volumes_and_rfc3339_timestamps_and_config_conflict():
    broad = _broad_volumes(
        [
            "*",
            "/**/",
            "/./**",
            "/?*",
            "/:/host:rw",
            "\\",
            "C:\\",
            "\\\\.\\pipe\\docker_engine",
            "/var/run/docker.sock",
            "/etc",
            " / ",
            "/srv/cache",
            "data",
            "/src/*.json",
        ]
    )
    assert (
        "/srv/cache" not in broad and "data" not in broad and "/src/*.json" not in broad
    )
    for item in (
        "*",
        "/**/",
        "/./**",
        "/?*",
        "/:/host:rw",
        "\\",
        "C:\\",
        "\\\\.\\pipe\\docker_engine",
        "/var/run/docker.sock",
        "/etc",
        " / ",
    ):
        assert item in broad, item

    raw_r = json.loads(Path("examples", "gitea-runner-snapshot.json").read_bytes())
    raw_r["snapshot_at"] = "2026-09-10\x1b12:00:00Z"
    with pytest.raises(ValidationError):
        RunnerSnapshot.model_validate(raw_r)

    raw_c = json.loads(Path("examples", "gitea-snapshot.json").read_bytes())
    raw_c["snapshot_at"] = "2026-09-10\n12:00:00Z"
    with pytest.raises(ValidationError):
        Snapshot.model_validate(raw_c)

    # DISABLE_REGISTRATION=True makes confirm flags non-conflicting
    base_cfg = Snapshot.model_validate_json(
        Path("examples", "gitea-snapshot.json").read_bytes()
    )
    dis_cfg = base_cfg.model_copy(
        update={
            "settings": {
                **base_cfg.settings,
                "service.DISABLE_REGISTRATION": True,
                "service.REGISTER_EMAIL_CONFIRM": True,
                "service.REGISTER_MANUAL_CONFIRM": True,
            }
        }
    )
    assert config_review(dis_cfg, policy="private", now=NOW).score.assessed is True

    # host mode with docker_socket=unknown remains not_applicable (no exit-4 ambiguity)
    base_run = RunnerSnapshot.model_validate_json(
        Path("examples", "gitea-runner-snapshot.json").read_bytes()
    )
    host_run = base_run.model_copy(
        update={"execution_engine": "host", "docker_socket": "unknown"}
    )
    hr = runner_review(host_run, now=NOW)
    assert (
        next(f for f in hr.findings if f.id == "FG-RUNNER-DOCKER").applicability
        == "not_applicable"
    )


def test_exporters_and_output_safety_and_cli_hygiene(tmp_path: Path, monkeypatch):
    # Markdown escaping of grade and schema_id + non-BMP Unicode Cf char
    assert r"\U000e0041" in _markdown_text("x\U000e0041y")

    base_run = RunnerSnapshot.model_validate_json(
        Path("examples", "gitea-runner-snapshot.json").read_bytes()
    )
    res = runner_review(base_run, now=NOW)
    sarif = to_sarif(
        res.model_copy(
            update={
                "findings": [res.findings[0], res.findings[0]],
                "policy": "private",
                "metadata": {"runner_alias": "alias#1\x1b"},
            }
        )
    )
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == len(
        {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    )
    # Render outputs rollback on write failure
    md_out = tmp_path / "r.md"
    paths = prepare_outputs("md,json", md_out)
    calls = 0

    def flaky_write(p: Path, txt: str):
        nonlocal calls
        calls += 1
        if calls == 1:
            p.write_text(txt, encoding="utf-8")
        else:
            raise OSError("disk full")

    monkeypatch.setattr("versionsec.output.write_atomic", flaky_write)
    with pytest.raises(OSError):
        render_outputs(res, paths)
    assert not md_out.exists()

    # Non-regular file FIFO refusal when O_NONBLOCK works
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="regular file"):
            _read_safe_file(fifo, 100, "CA bundle")

    # CLI rejects invalid --scan-id and invalid PEM --ca-bundle even on --dry-run
    bad_ca = tmp_path / "bad.pem"
    bad_ca.write_text("not a pem certificate", encoding="utf-8")
    res_cli = CliRunner().invoke(
        app,
        [
            "scan",
            "--url",
            "https://forge.example",
            "--authorized",
            "--product",
            "gitea",
            "--ca-bundle",
            str(bad_ca),
            "--dry-run",
        ],
    )
    assert res_cli.exit_code == 2 and "REFUSED" in res_cli.output
    res_scanid = CliRunner().invoke(
        app,
        [
            "scan",
            "--url",
            "https://forge.example",
            "--authorized",
            "--scan-id",
            "../evil\x1b",
        ],
    )
    assert res_scanid.exit_code == 2 and "REFUSED" in res_scanid.output


def test_advisory_models_and_registry_normalization():
    with pytest.raises(ValidationError):
        Advisory(
            id="FG-TEST",
            product="gitea",
            title="t",
            sources=["https://example.org/a"],
            source_sha256=[],
            verified_at="2026-12-06",
            affected=[Interval(lower="1.0.0", upper="1.0.1")],
            fixed=[],
            severity="low",
            severity_source="test",
            limitations="lim",
            applicability="app",
        )
    assert get_provider(" Gitea ").id == "gitea"
    recs, _ = catalog("gitea")
    ident = identify("gitea", "1.26.1", None).model_copy(
        update={"declared_product": "Gitea"}
    )
    f = evaluate(recs[0], ident)
    assert f.id == recs[0].id

    # Invalid advisory SHA-256 format & unknown catalog product
    with pytest.raises(ValidationError):
        Advisory(
            id="FG-TEST",
            product="gitea",
            title="t",
            sources=["https://example.org/a"],
            source_sha256=["not-hex"],
            verified_at="2026-12-06",
            affected=[Interval(lower="1.0.0", upper="1.0.1")],
            fixed=[],
            severity="low",
            severity_source="test",
            limitations="lim",
            applicability="app",
        )
    assert catalog("unknown-forge")[0] == []
    assert get_provider("gitea").request_plan("minimal") == ("/api/v1/version",)
    with pytest.raises(ValueError):
        get_provider("gitea").request_plan("invalid-profile")


def test_additional_client_output_and_exporter_branches(tmp_path: Path, monkeypatch):
    # Scoped IPv6, invalid verify bool/type, wire overflow, corrupt gzip, unsupported br, timeout

    assert _is_non_public_ip(ipaddress.ip_address("2001:0:5ef5:79fd::1")) is True
    with pytest.raises(ValueError, match="Invalid TLS"):
        _validate_verify(123)  # type: ignore[arg-type]

    async def exercise_errors():
        client = ForgeClient("https://synthetic.invalid", body_limit=32, timeout=0.05)
        await client._anon.aclose()
        await client._auth.aclose()

        # Streaming plain wire > limit on non-version endpoint
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200, stream=_ChunkedAsyncStream([b"x" * 20, b"y" * 20])
                )
            )
        )
        assert await client.get("/") is None
        assert client.observations["/"]["error"] == "body_limit"
        await client._anon.aclose()

        # Unsupported brotli encoding
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    stream=_ChunkedAsyncStream([b"abc"]),
                    headers={"content-encoding": "br"},
                )
            )
        )
        assert await client.get("/") is None
        assert client.observations["/"]["error"] == "body_limit"
        await client._anon.aclose()

        # Corrupt gzip -> transport error
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    stream=_ChunkedAsyncStream([b"not-gzip"]),
                    headers={"content-encoding": "gzip"},
                )
            )
        )
        assert await client.get("/api/v1/version") is None
        assert client.observations["/api/v1/version"]["error"] == "transport"
        await client._anon.aclose()

        # Normal streaming identity JSON on /api/v1/version
        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200, stream=_ChunkedAsyncStream([b'{"version":"1.27.3"}'])
                )
            )
        )
        ok_res = await client.get("/api/v1/version")
        assert ok_res is not None and ok_res.json() == {"version": "1.27.3"}
        await client._anon.aclose()

        # Timeout on streaming response
        class _SlowStream(httpx.AsyncByteStream):
            async def __aiter__(self):
                await asyncio.sleep(0.2)
                yield b"late"

        client._anon = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, stream=_SlowStream())
            )
        )
        assert await client.get("/") is None
        assert client.observations["/"]["error"] == "transport"
        await client._anon.aclose()

    asyncio.run(exercise_errors())

    # Scoped % IPv6 address & deny-private client construction with public mocked DNS
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    pub_client = ForgeClient("https://public.example", deny_private=True)
    asyncio.run(pub_client.aclose())
    with pytest.raises(ValueError, match="scoped"):
        ForgeClient("https://[fe80::1%25eth0]", deny_private=True)

    # Extra output.py & sarif.py & runner_review branches
    from versionsec.exporters.sarif import to_sarif

    base_run = RunnerSnapshot.model_validate_json(
        Path("examples", "gitea-runner-snapshot.json").read_bytes()
    )
    res = runner_review(base_run, now=NOW)
    out_md = tmp_path / "direct.md"
    write_atomic(out_md, render_markdown(res))
    assert out_md.is_file()
    res_fail = runner_review(
        base_run.model_copy(update={"privileged": True}),
        now=NOW,
    )
    sarif_nul = to_sarif(
        res_fail.model_copy(
            update={"policy": None, "metadata": {"runner_alias": "a\x00b"}}
        )
    )
    assert "partialFingerprints" in str(sarif_nul)
    assert "CON.md" not in str(prepare_outputs("md", tmp_path / "ok.md"))
    assert "." in _broad_volumes([".", "/./", "   ", r"data\..\etc"])


def test_audit_remediation_regressions(tmp_path: Path, monkeypatch):
    # 1. identify() handles version comparison without false version_conflict when product is None
    assert identify(None, "1.27.3", "1.27.3").version_conflict is False
    assert identify(None, "1.26.1", "1.27.3").version_conflict is True

    # 2. CLI config review normalizes --product case-insensitively like scan
    snap_path = tmp_path / "snap.json"
    cfg_raw = json.loads(Path("examples", "gitea-snapshot.json").read_bytes())
    cfg_raw["snapshot_at"] = datetime.now(UTC).isoformat()
    snap_path.write_text(json.dumps(cfg_raw), encoding="utf-8")
    res_cfg = CliRunner().invoke(
        app,
        ["config", "review", "--snapshot", str(snap_path), "--product", " Gitea "],
    )
    assert res_cfg.exit_code == 0, res_cfg.output

    # 3. _PinnedPublicBackend falls back across validated public IPs and still refuses mixed private IPs
    attempts: list[tuple[str, int]] = []

    class _Stream:
        pass

    class _FallbackInner:
        async def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ):
            attempts.append((host, port))
            if host == "93.184.216.34":
                raise httpcore.ConnectError("first public IP unreachable")
            return _Stream()

    backend = _PinnedPublicBackend()
    backend._inner = _FallbackInner()
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", port)),
        ],
    )
    stream = asyncio.run(backend.connect_tcp("multi.example", 443))
    assert isinstance(stream, _Stream)
    assert attempts == [("93.184.216.34", 443), ("93.184.216.35", 443)]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ],
    )
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(backend.connect_tcp("mixed-private.example", 443))

    # 3b. _PinnedPublicBackend falls back on ConnectTimeout and splits timeout budget
    timeouts_seen: list[tuple[str, float | None]] = []

    class _TimeoutFallbackInner:
        async def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ):
            timeouts_seen.append((host, timeout))
            if host == "93.184.216.34":
                raise httpcore.ConnectTimeout("first IP timed out")
            return _Stream()

    t_backend = _PinnedPublicBackend()
    t_backend._inner = _TimeoutFallbackInner()
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", port)),
        ],
    )
    stream2 = asyncio.run(
        t_backend.connect_tcp("timeout-fallback.example", 443, timeout=4.0)
    )
    assert isinstance(stream2, _Stream)
    assert len(timeouts_seen) == 2
    assert timeouts_seen[0][1] is not None and timeouts_seen[0][1] <= 2.05

    class _AlwaysTimeoutInner:
        async def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ):
            raise httpcore.ConnectTimeout("all IPs timed out")

    t_backend._inner = _AlwaysTimeoutInner()
    with pytest.raises(httpcore.ConnectTimeout):
        asyncio.run(t_backend.connect_tcp("all-timeout.example", 443, timeout=2.0))

    # Slow DNS eats connect budget so remaining timeout is split / enforced accurately
    dns_timeouts: list[tuple[str, float | None]] = []

    class _RecordingInner:
        async def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ):
            dns_timeouts.append((host, timeout))
            return _Stream()

    def slow_getaddrinfo(host, port, type=0):
        time.sleep(0.15)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", port)),
        ]

    t_backend._inner = _RecordingInner()
    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
    asyncio.run(t_backend.connect_tcp("slow-dns.example", 443, timeout=0.4))
    assert dns_timeouts and dns_timeouts[0][1] is not None and dns_timeouts[0][1] < 0.2
    with pytest.raises(httpcore.ConnectTimeout):
        asyncio.run(t_backend.connect_tcp("exhausted-dns.example", 443, timeout=0.05))

    # ForgeClient.get passes capped remaining total_timeout into client.stream()
    async def exercise_remaining_timeout_cap():
        seen_timeouts: list[object] = []

        class _CaptureStreamClient(httpx.AsyncClient):
            def stream(self, method, url, **kwargs):
                seen_timeouts.append(kwargs.get("timeout"))
                return super().stream(method, url, **kwargs)

        client = ForgeClient(
            "https://synthetic.invalid", timeout=2.0, total_timeout=0.6
        )
        await client._anon.aclose()
        await client._auth.aclose()
        client._anon = _CaptureStreamClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, json={"version": "1.27.3"})
            )
        )
        res = await client.get("/api/v1/version")
        assert res is not None
        assert len(seen_timeouts) == 1
        assert isinstance(seen_timeouts[0], float) and seen_timeouts[0] <= 0.6
        await client._anon.aclose()

    asyncio.run(exercise_remaining_timeout_cap())

    # 4. Invisible format characters (ZWSP, LRM) are blocked in /api/v1/version and --known-version
    for bad_ch in ("\u200b", "\u200e"):
        res_cli = CliRunner().invoke(
            app,
            [
                "scan",
                "--url",
                "https://forge.example",
                "--authorized",
                "--known-version",
                f"1.27.3{bad_ch}",
            ],
        )
        assert res_cli.exit_code == 2 and "REFUSED" in res_cli.output

    async def exercise_invisible_version():
        for bad_ch in ("\u200b", "\u200e"):
            client = ForgeClient("https://synthetic.invalid")
            await client._anon.aclose()
            await client._auth.aclose()
            payload = json.dumps(
                {"version": f"1.27.3{bad_ch}"}, ensure_ascii=False
            ).encode("utf-8")
            client._anon = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda req, body=payload: httpx.Response(
                        200, stream=_ChunkedAsyncStream([body])
                    )
                )
            )
            res = await client.get("/api/v1/version")
            assert (
                res is not None
                and client.observations["/api/v1/version"]["error"] == "invalid_version"
            )
            await client._anon.aclose()

    asyncio.run(exercise_invisible_version())

    # 5. invocation_name() handles uppercase Windows .EXE suffix (cross-platform path)
    alias_bin = tmp_path / "forgeguard.EXE"  # compatibility alias check
    monkeypatch.setattr(sys, "argv", [str(alias_bin)])
    assert invocation_name() == "forgeguard"  # compatibility alias check
    assert "forgeguard compatibility CLI" in version_line()


def test_v076_bugfix_regressions(monkeypatch):
    # 1. --deny-private DNS TimeoutError is recorded as transport error instead of crashing
    async def slow_dns(_url):
        raise TimeoutError("slow dns")

    monkeypatch.setattr(
        "versionsec.client._assert_public_target", lambda _url: ["93.184.216.34"]
    )
    monkeypatch.setattr("versionsec.client._assert_public_target_async", slow_dns)

    async def exercise_dns_timeout():
        c = ForgeClient("https://git.example.com", deny_private=True)
        res = await c.get("/api/v1/version")
        assert res is None
        assert c.observations["/api/v1/version"] == {"error": "transport"}
        await c.aclose()

    asyncio.run(exercise_dns_timeout())

    # 2. Target URL rejects ZWSP / BOM
    for invisible in ("\u200b", "\ufeff"):
        with pytest.raises(InvalidTargetURL):
            normalize_target_url(f"https://git.example.com/team{invisible}")

    # 3. Whitespace-padded Forgejo/Gitea markers normalize without false product conflict
    ident = identify("forgejo", " 16.0.4+gitea-1.22.0 ", None)
    assert ident.product_conflict is False
    assert ident.normalized_version == "16.0.4"
    ident_g = identify("gitea", "1.27.3+gitea ", None)
    assert ident_g.product_conflict is False
    assert ident_g.normalized_version == "1.27.3"

    # 4. Runner review: unqualified version -> undetermined; host docker -> host reason;
    # plugin_usage=unknown -> undetermined; leading 'v' consistent
    base = RunnerSnapshot.model_validate_json(
        Path("examples", "forgejo-runner-snapshot.json").read_bytes()
    )
    unqual = runner_review(
        base.model_copy(update={"runner_version": "99.0.0"}), now=NOW
    )
    assert not unqual.score.assessed
    by_u = {f.id: f for f in unqual.findings}
    assert by_u["FG-RUNNER-VERSION"].applicability == "undetermined"

    lead_v = runner_review(
        base.model_copy(update={"runner_version": "v13.1.0"}), now=NOW
    )
    by_v = {f.id: f for f in lead_v.findings}
    assert by_v["FG-RUNNER-VERSION"].observed["qualified"] is False
    assert by_v["FG-RUNNER-VERSION"].applicability == "undetermined"

    unk_plug = runner_review(
        base.model_copy(update={"plugin_usage": "unknown"}), now=NOW
    )
    assert not unk_plug.score.assessed
    by_p = {f.id: f for f in unk_plug.findings}
    assert by_p["FG-RUNNER-PLUGIN"].applicability == "undetermined"
    assert by_p["FG-RUNNER-PLUGIN"].evidence_state == EvidenceState.INDETERMINATE

    host_dk = runner_review(
        base.model_copy(
            update={
                "execution_engine": "host",
                "docker_socket": "host-daemon-exposed-to-job",
            }
        ),
        now=NOW,
    )
    by_h = {f.id: f for f in host_dk.findings}
    assert "host label has no job containers" in by_h["FG-RUNNER-DOCKER"].reason

    # 5. Markdown exporter leaves underscores in HTTPS References URLs intact
    assert r"v1\_json.tmpl" not in render_markdown(host_dk)
    gitea_snap = Snapshot.model_validate_json(
        Path("examples", "gitea-snapshot.json").read_bytes()
    )
    cfg_md = render_markdown(
        config_review(
            gitea_snap.model_copy(update={"snapshot_at": NOW.isoformat()}),
            now=NOW,
        )
    )
    ref_lines = [
        ln for ln in cfg_md.splitlines() if ln.startswith("References: https://")
    ]
    assert ref_lines
    assert all(r"\_" not in ln for ln in ref_lines)
    golden_md = Path("examples", "golden-complete.md").read_text(encoding="utf-8")
    assert "templates/swagger/v1_json.tmpl" in golden_md
    assert r"v1\_json.tmpl" not in golden_md
