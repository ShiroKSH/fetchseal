"""Shared extraction contracts and bounds."""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass

from ..errors import ExtractionError
from ..limits import FetchLimits
from ..models import Content

_SURROGATE_RE = re.compile(r"[\uD800-\uDFFF]")


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    content: Content
    extractor: str
    version: str = "1"
    warnings: tuple[str, ...] = ()


@dataclass(slots=True)
class CharacterBudget:
    remaining: int
    subject: str

    def consume(self, characters: int) -> None:
        if characters > self.remaining:
            raise ExtractionError(f"{self.subject} exceeds the character limit")
        self.remaining -= characters


def decode_text(body: bytes, content_type_header: str | None, *, default: str = "utf-8") -> str:
    charset = default
    if content_type_header:
        match = re.search(r"(?:^|;)\s*charset\s*=\s*[\"']?([^;\"']+)", content_type_header, re.I)
        if match:
            charset = match.group(1).strip()
    try:
        codecs.lookup(charset)
        decoded = body.decode(charset, errors="strict")
    except (LookupError, UnicodeError) as exc:
        raise ExtractionError("response text decoding failed") from exc
    if _SURROGATE_RE.search(decoded):
        raise ExtractionError("response text contains invalid Unicode")
    return decoded


def enforce_content_limits(content: Content, limits: FetchLimits) -> Content:
    if len(content.text) > limits.max_extracted_characters:
        raise ExtractionError("extracted text exceeds the character limit")
    if len(content.markdown) > limits.max_extracted_characters:
        raise ExtractionError("extracted Markdown exceeds the character limit")
    if len(content.sections) > limits.max_sections:
        raise ExtractionError("extracted sections exceed the limit")
    if len(content.links) > limits.max_links:
        raise ExtractionError("extracted links exceed the limit")
    return content


def ensure_section_capacity(section_count: int, limits: FetchLimits) -> None:
    if section_count >= limits.max_sections:
        raise ExtractionError("extracted sections exceed the limit")
