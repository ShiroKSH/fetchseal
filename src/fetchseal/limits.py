"""Resource limits used at every untrusted boundary."""

import math
from dataclasses import dataclass

ARTIFACT_MAX_CHARACTERS = 2_000_000
ARTIFACT_MAX_SECTIONS = 2_000
ARTIFACT_MAX_LINKS = 5_000
ARTIFACT_MAX_URL_LENGTH = 8_192
ARTIFACT_MAX_REDIRECTS = 64

_REAL_LIMITS = (
    "dns_timeout",
    "connect_timeout",
    "tls_timeout",
    "first_byte_timeout",
    "total_timeout",
    "max_decompression_ratio",
)
_INTEGER_LIMITS = (
    "max_redirects",
    "max_informational_responses",
    "max_response_header_bytes",
    "max_header_count",
    "max_raw_body_bytes",
    "max_decoded_body_bytes",
    "max_extracted_characters",
    "max_sections",
    "max_links",
    "max_json_nesting",
    "max_xml_depth",
    "max_xml_nodes",
    "max_html_nodes",
    "max_chunk_count",
    "max_json_nodes",
)


@dataclass(frozen=True, slots=True)
class FetchLimits:
    dns_timeout: float = 5.0
    connect_timeout: float = 5.0
    tls_timeout: float = 5.0
    first_byte_timeout: float = 10.0
    total_timeout: float = 30.0
    max_redirects: int = 5
    max_informational_responses: int = 8
    max_response_header_bytes: int = 64 * 1024
    max_header_count: int = 100
    max_raw_body_bytes: int = 2 * 1024 * 1024
    max_decoded_body_bytes: int = 8 * 1024 * 1024
    max_decompression_ratio: float = 100.0
    max_extracted_characters: int = ARTIFACT_MAX_CHARACTERS
    max_sections: int = ARTIFACT_MAX_SECTIONS
    max_links: int = ARTIFACT_MAX_LINKS
    max_json_nesting: int = 64
    max_xml_depth: int = 64
    max_xml_nodes: int = 100_000
    max_html_nodes: int = 100_000
    max_chunk_count: int = 16 * 1024
    max_json_nodes: int = 100_000

    def __post_init__(self) -> None:
        for name in _REAL_LIMITS:
            value = getattr(self, name)
            if not _is_finite_positive(value):
                raise ValueError(f"{name} must be a finite positive number")
        for name in _INTEGER_LIMITS:
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.max_redirects > ARTIFACT_MAX_REDIRECTS:
            raise ValueError(
                f"max_redirects must not exceed the artifact schema limit of "
                f"{ARTIFACT_MAX_REDIRECTS}"
            )
        if self.max_extracted_characters > ARTIFACT_MAX_CHARACTERS:
            raise ValueError("extracted character limit exceeds the artifact schema limit")
        if self.max_sections > ARTIFACT_MAX_SECTIONS:
            raise ValueError("section limit exceeds the artifact schema limit")
        if self.max_links > ARTIFACT_MAX_LINKS:
            raise ValueError("link limit exceeds the artifact schema limit")
        if self.max_decoded_body_bytes < self.max_raw_body_bytes:
            raise ValueError("decoded body limit must not be smaller than raw body limit")


def _is_finite_positive(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return value > 0 and math.isfinite(value)
    except OverflowError:
        return False
