from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import ssl
import time
import zlib
from urllib.parse import urlsplit

import httpcore
import httpx
from httpcore._backends.anyio import AnyIOBackend

from .safety import CONTROL_OR_BIDI_RE, SAFE_GET_PATHS, TOKEN_RE
from .urls import normalize_target_url
from .version import __version__

_UA = f"VersionSec-by-SKOPION/{__version__} (read-only; own-authorized-only)"
_SPECIAL_DENY_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT RFC 6598
    ipaddress.ip_network("192.88.99.0/24"),  # Deprecated 6to4 relay anycast
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking RFC 2544
    ipaddress.ip_network("::/96"),  # Deprecated IPv4-compatible IPv6
    ipaddress.ip_network("::ffff:0:0:0/96"),  # IPv4-translated SIIT
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64 RFC 6052
    ipaddress.ip_network("64:ff9b:1::/48"),  # Local-use NAT64 RFC 8215
    ipaddress.ip_network("2001::/32"),  # Teredo tunneling
    ipaddress.ip_network("2002::/16"),  # 6to4 tunneling
)


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_non_public_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None and _is_non_public_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and any(_is_non_public_ip(addr) for addr in ip.teredo):
            return True
    if any(ip in net for net in _SPECIAL_DENY_NETS if ip.version == net.version):
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or getattr(ip, "is_site_local", False)
        or not ip.is_global
    )


def _validate_resolved_infos(infos: list[tuple]) -> list[str]:
    if not infos:
        raise ValueError("Target hostname resolved no addresses")
    addrs: list[str] = []
    for _family, _kind, _proto, _canon, sockaddr in infos:
        raw_addr = sockaddr[0]
        if "%" in raw_addr:
            raise ValueError(
                "Private or scoped target address refused by --deny-private"
            )
        resolved = ipaddress.ip_address(raw_addr)
        if _is_non_public_ip(resolved):
            raise ValueError(
                "Private or non-public resolved address refused by --deny-private"
            )
        addrs.append(raw_addr)
    return addrs


def _assert_public_target(base_url: str) -> list[str]:
    parsed = urlsplit(base_url)
    host = parsed.hostname
    if not host:
        raise ValueError("Target URL has no hostname")
    if "%" in host:
        raise ValueError("Private or scoped target address refused by --deny-private")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(
                "Target hostname could not be resolved to a public address"
            ) from exc
        return _validate_resolved_infos(infos)
    if _is_non_public_ip(ip):
        raise ValueError("Private or non-public target IP refused by --deny-private")
    return [host]


async def _assert_public_target_async(base_url: str) -> list[str]:
    parsed = urlsplit(base_url)
    host = parsed.hostname
    if not host:
        raise ValueError("Target URL has no hostname")
    if "%" in host:
        raise ValueError("Private or scoped target address refused by --deny-private")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.run_in_executor(
                None, lambda: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            )
        except OSError as exc:
            raise ValueError(
                "Target hostname could not be resolved to a public address"
            ) from exc
        return _validate_resolved_infos(infos)
    if _is_non_public_ip(ip):
        raise ValueError("Private or non-public target IP refused by --deny-private")
    return [host]


class _PinnedPublicBackend(httpcore.AsyncNetworkBackend):
    """Resolve once, validate every IP, and connect TCP directly to a validated IP."""

    def __init__(self) -> None:
        self._inner: httpcore.AsyncNetworkBackend | None = None

    def _get_inner(self) -> httpcore.AsyncNetworkBackend:
        if self._inner is None:
            self._inner = AnyIOBackend()
        return self._inner

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> httpcore.AsyncNetworkStream:
        deadline = None if timeout is None else time.monotonic() + timeout
        if "%" in host:
            raise httpcore.ConnectError(
                "Private or scoped target address refused by --deny-private"
            )
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            loop = asyncio.get_running_loop()
            try:
                infos = await loop.run_in_executor(
                    None,
                    lambda: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM),
                )
                pinned_ips = _validate_resolved_infos(infos)
            except (OSError, ValueError) as exc:
                raise httpcore.ConnectError(str(exc)) from exc
        else:
            if _is_non_public_ip(ip):
                raise httpcore.ConnectError(
                    "Private or non-public target IP refused by --deny-private"
                )
            pinned_ips = [host]
        unique_ips = list(dict.fromkeys(pinned_ips))
        inner = self._get_inner()
        last_exc: Exception | None = None
        for idx, target_ip in enumerate(unique_ips):
            attempt_timeout = timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                attempt_timeout = remaining / (len(unique_ips) - idx)
            try:
                return await inner.connect_tcp(
                    target_ip,
                    port,
                    timeout=attempt_timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (OSError, httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_exc = exc
        if last_exc is None:
            raise httpcore.ConnectTimeout("Timed out before TCP connect")
        if isinstance(last_exc, (httpcore.ConnectError, httpcore.ConnectTimeout)):
            raise last_exc
        raise httpcore.ConnectError(str(last_exc)) from last_exc

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options=None
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Unix socket connections are disabled")

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


class _PinnedPublicTransport(httpx.AsyncHTTPTransport):
    """AsyncHTTPTransport using a DNS-rebinding-safe pinned network backend."""

    def __init__(self, *, verify: bool | str | ssl.SSLContext) -> None:
        ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=100,
            max_keepalive_connections=20,
            keepalive_expiry=5.0,
            http1=True,
            http2=False,
            network_backend=_PinnedPublicBackend(),
        )


def _validate_verify(verify: object) -> bool | ssl.SSLContext:
    if verify is False:
        raise ValueError("Certificate verification cannot be disabled")
    if isinstance(verify, str):
        if not verify.strip():
            raise ValueError("CA bundle path must not be empty")
        return ssl.create_default_context(cafile=verify)
    if isinstance(verify, ssl.SSLContext):
        if verify.verify_mode != ssl.CERT_REQUIRED or not verify.check_hostname:
            raise ValueError(
                "SSLContext must enforce CERT_REQUIRED and hostname verification"
            )
        return verify
    if verify is True:
        return True
    raise ValueError("Invalid TLS verification configuration")


def _make_decompressor(encodings: list[str]):
    if not encodings or encodings == ["identity"]:
        return None
    if len(encodings) > 1 or encodings[0] not in {"gzip", "deflate"}:
        return "unsupported"
    if encodings[0] == "gzip":
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    return zlib.decompressobj()


def _max_json_depth(raw: bytes | bytearray, limit: int = 16) -> int:
    depth = 0
    max_depth = 0
    in_str = False
    escape = False
    for b in raw:
        if in_str:
            if escape:
                escape = False
            elif b == 0x5C:
                escape = True
            elif b == 0x22:
                in_str = False
            continue
        if b == 0x22:
            in_str = True
        elif b in (0x7B, 0x5B):
            depth += 1
            if depth > max_depth:
                max_depth = depth
                if max_depth > limit:
                    return max_depth
        elif b in (0x7D, 0x5D) and depth > 0:
            depth -= 1
    return max_depth


class ForgeClient:
    """One origin, serial GETs, no retries, redirects, cookies or ambient proxies."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout: float = 10.0,
        verify: bool | str | ssl.SSLContext = True,
        request_budget: int = 12,
        total_timeout: float = 60.0,
        body_limit: int = 262144,
        deny_private: bool = False,
    ) -> None:
        self.base = normalize_target_url(base_url)
        self._deny_private = bool(deny_private)
        if self._deny_private:
            _assert_public_target(self.base)
        verified_tls = _validate_verify(verify)
        if not 0 < timeout <= 10 or not 0 < total_timeout <= 60:
            raise ValueError("Timeout exceeds transport bounds")
        if not 1 <= request_budget <= 12 or not 1 <= body_limit <= 262144:
            raise ValueError("Request or body budget exceeds transport bounds")
        if token is not None and not TOKEN_RE.fullmatch(token):
            raise ValueError(
                "Token must contain printable non-whitespace ASCII characters"
            )
        self.has_token = bool(token) and urlsplit(self.base).scheme == "https"
        self._token = token if self.has_token else None
        self._timeout = timeout
        self._deadline = time.monotonic() + total_timeout
        self._budget = request_budget
        self._limit = body_limit
        self.request_count = 0
        self.observations: dict[str, dict] = {}
        self._lock = asyncio.Lock()
        headers = {"User-Agent": _UA, "Accept-Encoding": "identity"}
        if self._deny_private:
            anon_transport = _PinnedPublicTransport(verify=verified_tls)
            auth_transport = _PinnedPublicTransport(verify=verified_tls)
            self._anon = httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                headers=headers,
                transport=anon_transport,
                trust_env=False,
            )
            self._auth = httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                headers=headers,
                transport=auth_transport,
                trust_env=False,
            )
        else:
            self._anon = httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                headers=headers,
                verify=verified_tls,
                trust_env=False,
            )
            self._auth = httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                headers=headers,
                verify=verified_tls,
                trust_env=False,
            )

    async def _read_response_bytes(
        self, response: httpx.Response, path: str
    ) -> tuple[bool, bytearray]:
        data = bytearray()
        if hasattr(response, "_content"):
            content = response._content
            if len(content) > self._limit:
                self.observations[path] = {
                    "error": "body_limit",
                    "status": response.status_code,
                }
                return False, data
            if path == "/api/v1/version":
                data.extend(content)
            return True, data

        raw_ce = response.headers.get("content-encoding", "")
        encodings = [p.strip().lower() for p in raw_ce.split(",") if p.strip()]
        decomp = _make_decompressor(encodings)
        if decomp == "unsupported":
            self.observations[path] = {
                "error": "body_limit",
                "status": response.status_code,
            }
            return False, data

        wire_size = 0
        decoded_size = 0
        async for raw_chunk in response.aiter_raw():
            wire_size += len(raw_chunk)
            if wire_size > self._limit:
                self.observations[path] = {
                    "error": "body_limit",
                    "status": response.status_code,
                }
                return False, data
            if decomp is None:
                decoded_size += len(raw_chunk)
                if decoded_size > self._limit:
                    self.observations[path] = {
                        "error": "body_limit",
                        "status": response.status_code,
                    }
                    return False, data
                if path == "/api/v1/version":
                    data.extend(raw_chunk)
            else:
                remaining_dec = self._limit - decoded_size
                try:
                    out = decomp.decompress(raw_chunk, max_length=remaining_dec + 1)
                except zlib.error:
                    self.observations[path] = {"error": "transport"}
                    return False, data
                decoded_size += len(out)
                if decoded_size > self._limit or decomp.unconsumed_tail:
                    self.observations[path] = {
                        "error": "body_limit",
                        "status": response.status_code,
                    }
                    return False, data
                if path == "/api/v1/version":
                    data.extend(out)

        if decomp is not None:
            flush_cap = max(1, (self._limit - decoded_size) + 1)
            try:
                tail = decomp.flush(flush_cap)
            except zlib.error:
                self.observations[path] = {"error": "transport"}
                return False, data
            decoded_size += len(tail)
            if decoded_size > self._limit or decomp.unconsumed_tail:
                self.observations[path] = {
                    "error": "body_limit",
                    "status": response.status_code,
                }
                return False, data
            if path == "/api/v1/version":
                data.extend(tail)
        return True, data

    async def get(self, path: str, *, auth: bool = False) -> httpx.Response | None:
        if path not in SAFE_GET_PATHS:
            raise ValueError("Refusing non-allowlisted read-only path")
        if auth and path != "/api/v1/version":
            raise ValueError("Authentication is limited to the version read")
        async with self._lock:
            remaining = self._deadline - time.monotonic()
            if self.request_count >= self._budget or remaining <= 0:
                self.observations[path] = {"error": "budget_exhausted"}
                return None
            if self._deny_private:
                try:
                    async with asyncio.timeout(min(remaining, self._timeout)):
                        await _assert_public_target_async(self.base)
                except TimeoutError:
                    self.observations[path] = {"error": "transport"}
                    return None
                remaining = self._deadline - time.monotonic()
                if remaining <= 0:
                    self.observations[path] = {"error": "budget_exhausted"}
                    return None
            self.request_count += 1
            client = self._auth if auth and self.has_token else self._anon
            client.cookies.clear()
            headers = (
                {"Authorization": f"token {self._token}"}
                if auth and self.has_token
                else {}
            )
            try:
                step_timeout = min(remaining, self._timeout)
                async with asyncio.timeout(step_timeout):
                    async with client.stream(
                        "GET", self.base + path, headers=headers, timeout=step_timeout
                    ) as response:
                        ok, data = await self._read_response_bytes(response, path)
                        if not ok:
                            return None
                        content_type = (
                            response.headers.get("content-type", "")
                            .split(";")[0]
                            .strip()
                            .lower()
                        )
                        # Only closed-value summaries survive. Bodies, cookies, URLs,
                        # arbitrary headers and user/repository names are never retained.
                        obs = {
                            "status": response.status_code,
                            "complete": True,
                            "html": content_type == "text/html",
                            "json": content_type == "application/json",
                            "https": urlsplit(self.base).scheme == "https",
                            "nosniff": response.headers.get(
                                "x-content-type-options", ""
                            ).lower()
                            == "nosniff",
                            "frame_policy": response.headers.get(
                                "x-frame-options", ""
                            ).upper()
                            in {"DENY", "SAMEORIGIN"},
                            "hsts_present": "strict-transport-security"
                            in response.headers,
                            "csp_present": "content-security-policy"
                            in response.headers,
                        }
                        self.observations[path] = obs
                        payload = {}
                        if path == "/api/v1/version" and response.status_code == 200:
                            try:
                                if _max_json_depth(data) > 16:
                                    raise ValueError("JSON nesting exceeds depth limit")
                                parsed = json.loads(data)
                                raw = (
                                    parsed.get("version")
                                    if isinstance(parsed, dict)
                                    else None
                                )
                                if isinstance(raw, str) and 0 < len(raw.strip()) <= 128:
                                    raw = raw.strip()
                                    if CONTROL_OR_BIDI_RE.search(raw) or (
                                        self._token and self._token in raw
                                    ):
                                        obs["error"] = "invalid_version"
                                        obs["complete"] = False
                                    else:
                                        payload["version"] = raw
                                else:
                                    obs["error"] = "invalid_version"
                                    obs["complete"] = False
                            except (ValueError, UnicodeError, RecursionError):
                                obs["error"] = "invalid_json"
                                obs["complete"] = False
                        return httpx.Response(response.status_code, json=payload)
            except (httpx.HTTPError, TimeoutError):
                self.observations[path] = {"error": "transport"}
                return None
            finally:
                client.cookies.clear()

    async def aclose(self) -> None:
        await self._anon.aclose()
        await self._auth.aclose()
