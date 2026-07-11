"""Typed, safe failures exposed by FetchSeal."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import ClassVar


class FetchSealError(Exception):
    """Base error carrying a stable code and CLI exit status."""

    code: ClassVar[str] = "fetchseal_error"
    exit_code: ClassVar[int] = 1

    def __init__(
        self,
        message: str,
        *,
        context: Mapping[str, str | int | bool | None] | None = None,
    ) -> None:
        super().__init__(message)
        self.safe_message = message
        self.context = MappingProxyType(dict(context or {}))

    def to_dict(self) -> dict[str, object]:
        return {"code": self.code, "message": self.safe_message, "context": dict(self.context)}


class InvalidURLError(FetchSealError):
    code = "invalid_url"
    exit_code = 3


class PolicyDeniedError(FetchSealError):
    code = "policy_denied"
    exit_code = 3


class UnsafeSchemeError(PolicyDeniedError):
    code = "unsafe_scheme"


class UnsafeHostError(PolicyDeniedError):
    code = "unsafe_host"


class UnsafeIPAddressError(PolicyDeniedError):
    code = "unsafe_ip_address"


class UnsafePortError(PolicyDeniedError):
    code = "unsafe_port"


class UnsafeRedirectError(PolicyDeniedError):
    code = "unsafe_redirect"


class ResolutionError(FetchSealError):
    code = "resolution_error"
    exit_code = 4


class TransportSecurityUnavailable(FetchSealError):
    code = "transport_security_unavailable"
    exit_code = 8


class NetworkError(FetchSealError):
    code = "network_error"
    exit_code = 4


class TLSError(NetworkError):
    code = "tls_error"


class TimeoutError(NetworkError):
    code = "timeout"


class ResponseLimitError(FetchSealError):
    code = "response_limit"
    exit_code = 6


class HeaderLimitError(ResponseLimitError):
    code = "header_limit"


class BodyLimitError(ResponseLimitError):
    code = "body_limit"


class DecompressionLimitError(ResponseLimitError):
    code = "decompression_limit"


class HTTPStatusError(FetchSealError):
    code = "http_status"
    exit_code = 5


class UnsupportedMediaType(FetchSealError):
    code = "unsupported_media_type"
    exit_code = 6


class ExtractionError(FetchSealError):
    code = "extraction_error"
    exit_code = 6


class CacheError(FetchSealError):
    code = "cache_error"
    exit_code = 7


class IntegrityError(FetchSealError):
    code = "integrity_error"
    exit_code = 7
