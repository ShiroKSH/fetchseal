"""Strict URL normalization and safe diagnostic rendering."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import quote, urlsplit, urlunsplit

from .errors import InvalidURLError, UnsafeHostError, UnsafeSchemeError
from .limits import ARTIFACT_MAX_URL_LENGTH

_CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")
_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_BAD_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


@dataclass(frozen=True, slots=True)
class NormalizedURL:
    original: str
    normalized: str
    scheme: str
    host: str
    port: int
    path_and_query: str

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)


def _normalize_host(host: str) -> str:
    if "%" in host:
        raise UnsafeHostError("URL host must not contain percent encoding")
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise UnsafeHostError("URL host is empty")
    try:
        parsed_ip = ipaddress.ip_address(host)
    except ValueError:
        if _looks_numeric(host):
            raise UnsafeHostError("ambiguous numeric host is not allowed") from None
        unicode_host = unicodedata.normalize("NFC", host).lower()
        try:
            ascii_host = unicode_host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise UnsafeHostError("URL host has invalid IDNA encoding") from exc
        if any(ord(character) > 127 for character in unicode_host):
            round_trip = ascii_host.encode("ascii").decode("idna")
            if unicodedata.normalize("NFC", round_trip).lower() != unicode_host:
                raise UnsafeHostError("URL host uses a lossy IDNA mapping") from None
        if len(ascii_host) > 253:
            raise UnsafeHostError("URL host is too long") from None
        labels = ascii_host.split(".")
        if any(not _HOST_LABEL_RE.fullmatch(label) for label in labels):
            raise UnsafeHostError("URL host has an invalid label") from None
        return ascii_host
    if isinstance(parsed_ip, ipaddress.IPv4Address):
        return str(parsed_ip)
    return parsed_ip.compressed


def _looks_numeric(host: str) -> bool:
    lowered = host.lower()
    numeric_labels = lowered.split(".")
    return bool(
        re.fullmatch(r"[0-9.]+", lowered)
        or re.fullmatch(r"0x[0-9a-f]+", lowered)
        or (lowered.isdigit() and "." not in lowered)
        or (
            len(numeric_labels) > 1
            and all(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", label) for label in numeric_labels)
        )
    )


def normalize_url(value: str) -> NormalizedURL:
    if not isinstance(value, str) or not value:
        raise InvalidURLError("URL must be a non-empty string")
    if len(value) > ARTIFACT_MAX_URL_LENGTH:
        raise InvalidURLError("URL exceeds the maximum length")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InvalidURLError("URL contains invalid Unicode") from exc
    if _CONTROL_RE.search(value):
        raise InvalidURLError("URL contains control or whitespace characters")
    if value.startswith("//"):
        raise InvalidURLError("scheme-relative URLs are not allowed")
    authority = value.split("/", 3)[2] if "://" in value else ""
    if "\\" in authority:
        raise InvalidURLError("backslashes in URL authority are not allowed")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError("URL authority is malformed") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UnsafeSchemeError("only http and https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise InvalidURLError("URL userinfo is not allowed")
    if parts.hostname is None:
        raise InvalidURLError("URL host is missing")
    if _BAD_PERCENT_RE.search(parts.path) or _BAD_PERCENT_RE.search(parts.query):
        raise InvalidURLError("URL contains malformed percent encoding")
    host = _normalize_host(parts.hostname)
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    path = parts.path or "/"
    # Preserve valid URL delimiters while encoding non-ASCII and uppercasing percent escapes.
    normalized_path = quote(_uppercase_percent(path), safe="/%:@!$&'()*+,;=-._~%")
    normalized_query = quote(_uppercase_percent(parts.query), safe="=&;%:@!$'()*+,-._~/?")
    host_display = f"[{host}]" if ":" in host else host
    netloc = (
        host_display
        if effective_port == (443 if scheme == "https" else 80)
        else f"{host_display}:{effective_port}"
    )
    normalized = urlunsplit((scheme, netloc, normalized_path, normalized_query, ""))
    if len(normalized) > ARTIFACT_MAX_URL_LENGTH:
        raise InvalidURLError("normalized URL exceeds the maximum length")
    target = normalized_path + (f"?{normalized_query}" if normalized_query else "")
    return NormalizedURL(value, normalized, scheme, host, effective_port, target)


def redact_url(value: str) -> str:
    try:
        parts = urlsplit(value)
    except ValueError:
        return "<redacted-invalid-url>"
    queryless = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    if not parts.query:
        return queryless
    redacted_query = "&".join(
        f"{field.partition('=')[0]}=REDACTED" for field in parts.query.split("&")
    )
    if len(redacted_query) > len(parts.query):
        return queryless
    return urlunsplit((parts.scheme, parts.netloc, parts.path, redacted_query, ""))


def _uppercase_percent(value: str) -> str:
    return re.sub(r"%[0-9A-Fa-f]{2}", lambda match: match.group(0).upper(), value)
