"""Bounded deterministic JSON extraction."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import TypeAlias, cast

from ..errors import ExtractionError
from ..limits import FetchLimits
from ..models import Content, Section, make_section
from ..serialization import JSONStructureError, check_json_structure
from .base import (
    CharacterBudget,
    ExtractionResult,
    decode_text,
    enforce_content_limits,
    ensure_section_capacity,
)

_JsonValue: TypeAlias = (
    bool | int | float | str | list["_JsonValue"] | dict[str, "_JsonValue"] | None
)


def extract_json(
    body: bytes, content_type_header: str | None, limits: FetchLimits
) -> ExtractionResult:
    text = decode_text(body, content_type_header)
    try:
        check_json_structure(
            text,
            limits.max_json_nesting,
            maximum_root_items=limits.max_sections,
            maximum_container_items=limits.max_json_nodes,
            maximum_total_values=limits.max_json_nodes,
            maximum_containers=limits.max_json_nodes,
        )
    except JSONStructureError as exc:
        if exc.kind == "nesting":
            raise ExtractionError("JSON nesting exceeds the limit") from exc
        if exc.kind == "root_items":
            raise ExtractionError("extracted sections exceed the limit") from exc
        raise ExtractionError("JSON node count exceeds the limit") from exc
    try:
        value = cast(_JsonValue, json.loads(text, parse_constant=_reject_constant))
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ExtractionError("JSON parsing failed") from exc
    _ensure_top_level_section_capacity(value, limits)
    rendered = _bounded_json_dumps(value, limits.max_extracted_characters)
    sections: list[Section] = []
    locator_budget = CharacterBudget(limits.max_extracted_characters, "JSON locator data")
    for locator, item in _top_level_entries(value, locator_budget):
        ensure_section_capacity(len(sections), limits)
        section_text = _bounded_json_dumps(item, limits.max_extracted_characters)
        sections.append(make_section(len(sections) + 1, "json", (), locator, section_text))
    content = Content(None, None, rendered, rendered, tuple(sections), ())
    return ExtractionResult(enforce_content_limits(content, limits), "json")


def _ensure_top_level_section_capacity(value: _JsonValue, limits: FetchLimits) -> None:
    if isinstance(value, (dict, list)) and len(value) > limits.max_sections:
        raise ExtractionError("extracted sections exceed the limit")


def _top_level_entries(
    value: _JsonValue, locator_budget: CharacterBudget
) -> Iterator[tuple[str, _JsonValue]]:
    if isinstance(value, dict):
        for key in sorted(value):
            locator_budget.consume(1 + len(key) + key.count("~") + key.count("/"))
            yield f"/{_pointer_token(key)}", value[key]
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            index_text = str(index)
            locator_budget.consume(1 + len(index_text))
            yield f"/{index_text}", item
        return
    yield "", value


def _bounded_json_dumps(value: _JsonValue, maximum_characters: int) -> str:
    try:
        _check_string_tokens(value, maximum_characters)
        encoder = json.JSONEncoder(
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
            allow_nan=False,
        )
        chunks: list[str] = []
        length = 0
        for chunk in encoder.iterencode(value):
            length += len(chunk)
            if length > maximum_characters:
                raise ExtractionError("extracted text exceeds the character limit")
            chunks.append(chunk)
    except (RecursionError, TypeError, ValueError) as exc:
        raise ExtractionError("JSON rendering failed") from exc
    return "".join(chunks)


def _check_string_tokens(value: _JsonValue, maximum_characters: int) -> None:
    if isinstance(value, str):
        _check_string_token(value, maximum_characters)
    elif isinstance(value, list):
        for item in value:
            _check_string_tokens(item, maximum_characters)
    elif isinstance(value, dict):
        for key, child in value.items():
            _check_string_token(key, maximum_characters)
            _check_string_tokens(child, maximum_characters)


def _check_string_token(value: str, maximum_characters: int) -> None:
    length = 2
    for char in value:
        codepoint = ord(char)
        if 0xD800 <= codepoint <= 0xDFFF:
            raise ExtractionError("JSON contains invalid Unicode")
        if char in {'"', "\\", "\b", "\f", "\n", "\r", "\t"}:
            length += 2
        elif codepoint < 0x20:
            length += 6
        else:
            length += 1
        if length > maximum_characters:
            raise ExtractionError("extracted text exceeds the character limit")


def _pointer_token(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is denied: {value}")
