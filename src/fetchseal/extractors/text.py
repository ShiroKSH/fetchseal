"""Deterministic plain-text extraction."""

from __future__ import annotations

import re

from ..errors import ExtractionError
from ..limits import FetchLimits
from ..models import Content, Section, make_section
from .base import (
    ExtractionResult,
    decode_text,
    enforce_content_limits,
    ensure_section_capacity,
)


def extract_text(
    body: bytes, content_type_header: str | None, limits: FetchLimits
) -> ExtractionResult:
    text = decode_text(body, content_type_header).replace("\r\n", "\n").replace("\r", "\n")
    sections: list[Section] = []
    normalized_length = 0

    def append_section(raw_start: int, raw_end: int) -> None:
        nonlocal normalized_length
        section_start = raw_start
        while section_start < raw_end and text[section_start].isspace():
            section_start += 1
        section_end = raw_end
        while section_end > section_start and text[section_end - 1].isspace():
            section_end -= 1
        if section_start == section_end:
            return
        ensure_section_capacity(len(sections), limits)
        separator_length = 2 if sections else 0
        value_length = section_end - section_start
        if normalized_length + separator_length + value_length > limits.max_extracted_characters:
            raise ExtractionError("extracted text exceeds the character limit")
        normalized_length += separator_length + value_length
        value = text[section_start:section_end]
        order = len(sections) + 1
        sections.append(
            make_section(
                order,
                "paragraph",
                (),
                f"chars:{section_start}-{section_end}",
                value,
                start_char=section_start,
                end_char=section_end,
            )
        )

    start = 0
    for boundary in re.finditer(r"\n[ \t]*\n+", text):
        append_section(start, boundary.start())
        start = boundary.end()
    append_section(start, len(text))
    normalized = "\n\n".join(section.text for section in sections)
    content = Content(None, None, normalized, normalized, tuple(sections), ())
    return ExtractionResult(enforce_content_limits(content, limits), "text")
