"""DNS-pinned, bounded HTTP/1.1 transport."""

from __future__ import annotations

import builtins
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import urljoin

from ._http11 import (
    canonical_selected_headers,
    content_length,
    header_value,
    media_type,
    read_response,
)
from .errors import (
    InvalidURLError,
    NetworkError,
    TimeoutError,
    TLSError,
    TransportSecurityUnavailable,
    UnsafeRedirectError,
)
from .limits import FetchLimits
from .models import RedirectHop
from .policy import PolicyDecision, StrictPolicy
from .resolver import Resolver, SystemResolver
from .url import NormalizedURL, normalize_url, redact_url

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_UNSAFE_LOCATION_RE = re.compile(r"[\x00-\x20\x7f-\x9f]")
_SELECTED_HEADERS = {
    "cache-control",
    "content-encoding",
    "content-language",
    "content-type",
    "etag",
    "last-modified",
}


class SocketLike(Protocol):
    def settimeout(self, value: float | None) -> None: ...

    def sendall(self, data: bytes) -> None: ...

    def recv(self, size: int) -> bytes: ...

    def getpeername(self) -> tuple[object, ...]: ...

    def close(self) -> None: ...


class Connector(Protocol):
    def connect(
        self,
        url: NormalizedURL,
        pinned_ip: str,
        policy: StrictPolicy,
        limits: FetchLimits,
        deadline: float,
    ) -> SocketLike: ...


class DefaultConnector:
    """Open a fresh direct-IP socket, preserving the origin hostname for TLS."""

    def connect(
        self,
        url: NormalizedURL,
        pinned_ip: str,
        policy: StrictPolicy,
        limits: FetchLimits,
        deadline: float,
    ) -> SocketLike:
        remaining = _remaining(deadline)
        timeout = min(limits.connect_timeout, remaining)
        try:
            address = ipaddress.ip_address(pinned_ip)
        except ValueError as exc:
            raise TransportSecurityUnavailable("pinned address is not a numeric IP") from exc
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        endpoint: tuple[str, int] | tuple[str, int, int, int]
        endpoint = (
            (pinned_ip, url.port) if family == socket.AF_INET else (pinned_ip, url.port, 0, 0)
        )
        raw: socket.socket | None = None
        try:
            raw = socket.socket(family, socket.SOCK_STREAM)
            raw.settimeout(timeout)
            raw.connect(endpoint)
        except builtins.TimeoutError as exc:
            if raw is not None:
                raw.close()
            raise TimeoutError("TCP connection timed out") from exc
        except OSError as exc:
            if raw is not None:
                raw.close()
            raise NetworkError("TCP connection failed") from exc
        if raw is None:
            raise TransportSecurityUnavailable("direct socket creation failed")
        if url.scheme == "http":
            return raw
        raw.settimeout(min(limits.tls_timeout, _remaining(deadline)))
        try:
            context = _create_ssl_context(policy)
            return context.wrap_socket(
                raw,
                server_hostname=url.host,
                suppress_ragged_eofs=False,
            )
        except TransportSecurityUnavailable:
            raw.close()
            raise
        except builtins.TimeoutError as exc:
            raw.close()
            raise TimeoutError("TLS handshake timed out") from exc
        except ssl.SSLError as exc:
            raw.close()
            raise TLSError("TLS handshake or certificate verification failed") from exc
        except (OSError, ValueError) as exc:
            raw.close()
            raise TransportSecurityUnavailable("secure TLS setup is unavailable") from exc


@dataclass(frozen=True, slots=True)
class TransportResponse:
    requested_url: str
    normalized_url: str
    final_url: str
    status_code: int
    reason_phrase: str
    headers: tuple[tuple[str, str], ...]
    selected_headers: tuple[tuple[str, str], ...]
    content_type: str
    declared_content_length: int | None
    received_body_bytes: int
    decoded_body_bytes: int
    body: bytes
    selected_peer_ip: str
    redirect_chain: tuple[RedirectHop, ...]
    policy_decisions: tuple[PolicyDecision, ...]
    elapsed_ms: int


@dataclass(frozen=True, slots=True)
class _SingleResponse:
    status_code: int
    reason_phrase: str
    headers: tuple[tuple[str, str], ...]
    raw_body: bytes
    decoded_body: bytes
    peer_ip: str


class SecureTransport:
    def __init__(
        self,
        *,
        resolver: Resolver | None = None,
        connector: Connector | None = None,
    ) -> None:
        self._resolver = SystemResolver() if resolver is None else resolver
        self._connector = DefaultConnector() if connector is None else connector

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        policy: StrictPolicy | None = None,
        limits: FetchLimits | None = None,
    ) -> TransportResponse:
        active_policy = StrictPolicy() if policy is None else policy
        active_limits = FetchLimits() if limits is None else limits
        normalized_method = method.upper()
        if normalized_method not in {"GET", "HEAD"}:
            raise InvalidURLError("only GET and HEAD methods are supported")
        start = time.monotonic()
        deadline = start + active_limits.total_timeout
        original = normalize_url(url)
        current = original
        seen = {current.normalized}
        redirects: list[RedirectHop] = []
        all_decisions: list[PolicyDecision] = []

        while True:
            _remaining(deadline)
            all_decisions.extend(active_policy.validate_url(current))
            resolver_timeout = min(active_limits.dns_timeout, _remaining(deadline))
            addresses = self._resolver.resolve(current.host, current.port, resolver_timeout)
            pinned_ip, address_decisions = active_policy.validate_addresses(addresses)
            all_decisions.extend(address_decisions)
            response = self._request_once(
                current,
                pinned_ip,
                normalized_method,
                active_policy,
                active_limits,
                deadline,
            )
            location = header_value(response.headers, "location")
            if response.status_code not in _REDIRECT_STATUSES or location is None:
                content_type = media_type(header_value(response.headers, "content-type"))
                selected = canonical_selected_headers(
                    response.headers,
                    _SELECTED_HEADERS,
                )
                declared = content_length(response.headers)
                return TransportResponse(
                    requested_url=redact_url(original.original),
                    normalized_url=redact_url(original.normalized),
                    final_url=redact_url(current.normalized),
                    status_code=response.status_code,
                    reason_phrase=response.reason_phrase,
                    headers=response.headers,
                    selected_headers=selected,
                    content_type=content_type,
                    declared_content_length=declared,
                    received_body_bytes=len(response.raw_body),
                    decoded_body_bytes=len(response.decoded_body),
                    body=response.decoded_body,
                    selected_peer_ip=response.peer_ip,
                    redirect_chain=tuple(redirects),
                    policy_decisions=tuple(all_decisions),
                    elapsed_ms=max(0, round((time.monotonic() - start) * 1000)),
                )
            if len(redirects) >= active_limits.max_redirects:
                raise UnsafeRedirectError("redirect limit exceeded")
            if _UNSAFE_LOCATION_RE.search(location) or any(
                character.isspace() for character in location
            ):
                raise UnsafeRedirectError("redirect target is invalid")
            try:
                target = normalize_url(urljoin(current.normalized, location))
            except (InvalidURLError, ValueError) as exc:
                raise UnsafeRedirectError("redirect target is invalid") from exc
            redirect_decision = active_policy.validate_redirect(current, target)
            if target.normalized in seen:
                raise UnsafeRedirectError("redirect loop detected")
            seen.add(target.normalized)
            redirects.append(
                RedirectHop(
                    redact_url(current.normalized),
                    response.status_code,
                    redact_url(location),
                    redact_url(target.normalized),
                    response.peer_ip,
                    (redirect_decision,),
                )
            )
            all_decisions.append(redirect_decision)
            current = target

    def _request_once(
        self,
        url: NormalizedURL,
        pinned_ip: str,
        method: str,
        policy: StrictPolicy,
        limits: FetchLimits,
        deadline: float,
    ) -> _SingleResponse:
        stream = self._connector.connect(url, pinned_ip, policy, limits, deadline)
        try:
            peer_ip = _peer_ip(stream)
            if ipaddress.ip_address(peer_ip) != ipaddress.ip_address(pinned_ip):
                raise TransportSecurityUnavailable(
                    "connected peer does not match the pinned address"
                )
            host = f"[{url.host}]" if ":" in url.host else url.host
            default_port = 443 if url.scheme == "https" else 80
            host_header = host if url.port == default_port else f"{host}:{url.port}"
            request = (
                f"{method} {url.path_and_query} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                "User-Agent: fetchseal/0.1\r\n"
                "Accept: text/html, text/plain, application/json, "
                "application/xml;q=0.9, */*;q=0.1\r\n"
                "Accept-Encoding: gzip, deflate, identity\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii")
            stream.settimeout(_remaining(deadline))
            stream.sendall(request)
            response = read_response(stream, method, limits, deadline)
            return _SingleResponse(
                response.status_code,
                response.reason_phrase,
                response.headers,
                response.raw_body,
                response.decoded_body,
                peer_ip,
            )
        except TransportSecurityUnavailable:
            raise
        except builtins.TimeoutError as exc:
            raise TimeoutError("HTTP operation timed out") from exc
        except ssl.SSLError as exc:
            raise TLSError("TLS connection failed") from exc
        except OSError as exc:
            raise NetworkError("HTTP connection failed") from exc
        finally:
            stream.close()


def _peer_ip(stream: SocketLike) -> str:
    try:
        peer = stream.getpeername()
        return str(peer[0])
    except (AttributeError, IndexError, OSError, TypeError) as exc:
        raise TransportSecurityUnavailable("transport cannot verify the connected peer") from exc


def _create_ssl_context(policy: StrictPolicy) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    if policy.ca_file is not None:
        context.load_verify_locations(cafile=str(policy.ca_file))
    elif hasattr(ssl, "enum_certificates"):
        certificates: list[str] = []
        for store_name in ("CA", "ROOT"):
            for certificate, encoding, trust in ssl.enum_certificates(store_name):
                if encoding != "x509_asn":
                    continue
                server_auth = trust is True or (
                    isinstance(trust, (set, frozenset)) and "1.3.6.1.5.5.7.3.1" in trust
                )
                if server_auth:
                    certificates.append(ssl.DER_cert_to_PEM_cert(certificate))
        if not certificates:
            raise TransportSecurityUnavailable("operating-system CA trust is unavailable")
        context.load_verify_locations(cadata="".join(certificates))
    else:
        paths = ssl.get_default_verify_paths()
        cafile = (
            paths.openssl_cafile
            if paths.openssl_cafile and Path(paths.openssl_cafile).is_file()
            else None
        )
        capath = (
            paths.openssl_capath
            if paths.openssl_capath and Path(paths.openssl_capath).is_dir()
            else None
        )
        if cafile is None and capath is None:
            raise TransportSecurityUnavailable("operating-system CA trust is unavailable")
        context.load_verify_locations(cafile=cafile, capath=capath)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    return context


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("total fetch deadline exceeded")
    return remaining
