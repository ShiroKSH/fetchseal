"""Host, address, port, and redirect policy."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path

from .errors import (
    FetchSealError,
    UnsafeHostError,
    UnsafeIPAddressError,
    UnsafePortError,
    UnsafeRedirectError,
)
from .url import NormalizedURL, normalize_url

_DENIED_V4 = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "168.63.129.16/32",  # Azure WireServer host-fabric service
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_DENIED_V6 = tuple(
    ipaddress.ip_network(value)
    for value in (
        "::/128",
        "::1/128",
        "100::/64",
        "2001::/32",  # Teredo
        "2001:2::/48",
        "2001:20::/28",  # ORCHIDv2, RFC 7343: not globally reachable
        "2001:db8::/32",
        "2002::/16",  # 6to4: fail closed for the transition mechanism
        "fec0::/10",  # RFC 3879 site-local addresses can still be routed locally
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    subject: str
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {"allowed": self.allowed, "subject": self.subject, "reason": self.reason}

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> PolicyDecision:
        if not isinstance(data, dict) or set(data) != {"allowed", "subject", "reason"}:
            raise ValueError("policy decision fields are malformed")
        allowed = data["allowed"]
        if not isinstance(allowed, bool):
            raise ValueError("policy decision allowed value must be boolean")
        subject = data["subject"]
        reason = data["reason"]
        if not isinstance(subject, str) or not isinstance(reason, str):
            raise ValueError("policy decision text values must be strings")
        return cls(allowed, subject, reason)


@dataclass(frozen=True, slots=True)
class StrictPolicy:
    allowed_domains: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = ()
    allow_cross_origin_redirects: bool = True
    ca_file: Path | None = None
    name: str = "strict-v1"

    def __post_init__(self) -> None:
        domains = tuple(
            sorted({_normalize_allowed_domain(value) for value in self.allowed_domains})
        )
        ports: set[int] = set()
        for value in self.allowed_ports:
            if type(value) is not int or not 1 <= value <= 65535:
                raise ValueError("allowed ports must be integers between 1 and 65535")
            ports.add(value)
        if not isinstance(self.allow_cross_origin_redirects, bool):
            raise ValueError("allow_cross_origin_redirects must be boolean")
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("policy name must be a non-empty string")
        object.__setattr__(self, "allowed_domains", domains)
        object.__setattr__(self, "allowed_ports", tuple(sorted(ports)))

    def validate_url(self, url: NormalizedURL) -> tuple[PolicyDecision, ...]:
        host = url.host.lower()
        if host == "localhost" or host.endswith(".localhost"):
            raise UnsafeHostError("localhost names are denied")
        if host.endswith(".local") or ("." not in host and not _is_ip_literal(host)):
            raise UnsafeHostError("local and dotless hostnames are denied")
        if self.allowed_domains and not any(
            host == domain or host.endswith(f".{domain}") for domain in self.allowed_domains
        ):
            raise UnsafeHostError("host is outside the domain allowlist")
        default_port = 443 if url.scheme == "https" else 80
        if url.port != default_port and url.port not in self.allowed_ports:
            raise UnsafePortError("non-default URL port is denied")
        return (
            PolicyDecision(True, "url", "scheme and authority accepted"),
            PolicyDecision(True, "port", "port accepted by policy"),
        )

    def classify_ip(self, value: str) -> tuple[bool, str]:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False, "invalid IP address"
        if isinstance(address, ipaddress.IPv4Address):
            if any(address in network for network in _DENIED_V4):
                return False, "non-public IPv4 range"
        else:
            mapped = address.ipv4_mapped
            if mapped is not None:
                ok, _ = self.classify_ip(str(mapped))
                return (ok, "public IPv4-mapped IPv6" if ok else "embedded non-public IPv4")
            if address in _NAT64:
                embedded = ipaddress.IPv4Address(address.packed[-4:])
                ok, _ = self.classify_ip(str(embedded))
                return (ok, "public NAT64 embedding" if ok else "NAT64 embeds non-public IPv4")
            if any(address in network for network in _DENIED_V6):
                return False, "non-public or transition IPv6 range"
        if (
            address.is_unspecified
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_private
            or address.is_reserved
            or getattr(address, "is_site_local", False)
        ):
            return False, "reserved or special-purpose address"
        if not address.is_global:
            return False, "address is not globally routable"
        return True, "globally routable address"

    def validate_addresses(
        self, addresses: tuple[str, ...]
    ) -> tuple[str, tuple[PolicyDecision, ...]]:
        if not addresses:
            raise UnsafeIPAddressError("DNS returned no usable addresses")
        decisions: list[PolicyDecision] = []
        parsed: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for value in addresses:
            allowed, reason = self.classify_ip(value)
            decisions.append(PolicyDecision(allowed, "dns_answer", reason))
            if not allowed:
                raise UnsafeIPAddressError("DNS returned a denied address")
            parsed.append(ipaddress.ip_address(value))
        selected = min(parsed, key=lambda item: (item.version, item.packed))
        decisions.append(
            PolicyDecision(True, "selected_peer", "deterministic public address selected")
        )
        return str(selected), tuple(decisions)

    def validate_redirect(self, source: NormalizedURL, target: NormalizedURL) -> PolicyDecision:
        if source.scheme == "https" and target.scheme != "https":
            raise UnsafeRedirectError("HTTPS to HTTP redirect is denied")
        if not self.allow_cross_origin_redirects and source.origin != target.origin:
            raise UnsafeRedirectError("cross-origin redirect is denied")
        return PolicyDecision(True, "redirect", "redirect accepted for full revalidation")


@dataclass(frozen=True, slots=True)
class CustomPolicy(StrictPolicy):
    name: str = "custom-v1"


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _normalize_allowed_domain(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("allowed domains must be non-empty strings")
    candidate = value.lower().rstrip(".")
    if not candidate or any(character in candidate for character in "/\\@[]:#?"):
        raise ValueError("allowed domains must contain a hostname only")
    try:
        return normalize_url(f"https://{candidate}/").host
    except FetchSealError as exc:
        raise ValueError("allowed domain is malformed") from exc
