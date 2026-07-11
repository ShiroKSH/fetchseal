"""Static streaming XML extraction without DTDs, entities, XSLT, or network access."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.etree import ElementTree

from ..errors import ExtractionError
from ..limits import FetchLimits
from ..models import Content, Section, make_section
from .base import (
    CharacterBudget,
    ExtractionResult,
    decode_text,
    enforce_content_limits,
    ensure_section_capacity,
)

_FORBIDDEN_XML_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_TEXT_RUN_RE = re.compile(r"\s+|\S+")


@dataclass(slots=True)
class _NormalizedText:
    maximum: int
    chunks: list[str] = field(default_factory=list)
    length: int = 0
    has_content: bool = False
    pending_space: bool = False

    def append(self, value: str) -> None:
        for match in _TEXT_RUN_RE.finditer(value):
            chunk = match.group(0)
            if chunk.isspace():
                self.pending_space = self.has_content
                continue
            if self.pending_space:
                self._write(" ")
            self._write(chunk)
            self.has_content = True
            self.pending_space = False

    def _write(self, value: str) -> None:
        self.length += len(value)
        if self.length > self.maximum:
            raise ExtractionError("extracted text exceeds the character limit")
        self.chunks.append(value)

    def value(self) -> str:
        return "".join(self.chunks)


@dataclass(slots=True)
class _Frame:
    tag: str
    sibling_index: int
    text: _NormalizedText
    child_counts: dict[str, int] = field(default_factory=dict)
    has_child: bool = False


class _StreamingTarget:
    def __init__(self, limits: FetchLimits) -> None:
        self.limits = limits
        self.stack: list[_Frame] = []
        self.document_text = _NormalizedText(limits.max_extracted_characters)
        self.sections: list[Section] = []
        self.rendered_lines: list[str] = []
        self.rendered_length = 0
        self.nodes = 0
        self.root: tuple[str, int] | None = None
        self.locator_budget = CharacterBudget(limits.max_extracted_characters, "XML locator data")

    def start(self, tag_value: str, attrs: dict[str, str]) -> None:
        del attrs
        self.nodes += 1
        if self.nodes > self.limits.max_xml_nodes:
            raise ExtractionError("XML node count exceeds the limit")
        depth = len(self.stack) + 1
        if depth > self.limits.max_xml_depth:
            raise ExtractionError("XML depth exceeds the limit")

        tag = _tag(tag_value)
        if self.stack:
            parent = self.stack[-1]
            parent.has_child = True
            index = parent.child_counts.get(tag, 0) + 1
            parent.child_counts[tag] = index
        else:
            index = 1
            self.root = (tag, index)
        self.stack.append(_Frame(tag, index, _NormalizedText(self.limits.max_extracted_characters)))

    def data(self, value: str) -> None:
        self.document_text.append(value)
        if self.stack:
            self.stack[-1].text.append(value)

    def end(self, tag_value: str) -> None:
        del tag_value
        frame = self.stack.pop()
        value = frame.text.value()
        if frame.has_child or not value:
            return
        ensure_section_capacity(len(self.sections), self.limits)
        separator_length = 2 if self.rendered_lines else 0
        if (
            self.rendered_length + separator_length + len(value)
            > self.limits.max_extracted_characters
        ):
            raise ExtractionError("extracted text exceeds the character limit")
        self.rendered_length += separator_length + len(value)
        self.rendered_lines.append(value)
        locator = self._locator(frame)
        self.sections.append(make_section(len(self.sections) + 1, "xml", (), locator, value))

    def close(self) -> None:
        return None

    def result(self) -> Content:
        if self.root is None:
            raise ExtractionError("XML parsing failed")
        if not self.sections:
            value = self.document_text.value()
            if value:
                ensure_section_capacity(0, self.limits)
                tag, sibling_index = self.root
                locator = "/" + self._locator_part(tag, sibling_index)
                self.sections.append(make_section(1, "xml", (), locator, value))
                self.rendered_lines.append(value)
        rendered = "\n\n".join(self.rendered_lines)
        return Content(None, None, rendered, rendered, tuple(self.sections), ())

    def _locator(self, frame: _Frame) -> str:
        parts: list[str] = []
        for ancestor in self.stack:
            parts.append(self._locator_part(ancestor.tag, ancestor.sibling_index))
        parts.append(self._locator_part(frame.tag, frame.sibling_index))
        return "/" + "/".join(parts)

    def _locator_part(self, tag: str, sibling_index: int) -> str:
        index = str(sibling_index)
        self.locator_budget.consume(len(tag) + len(index) + 3)
        return f"{tag}[{index}]"


def extract_xml(
    body: bytes, content_type_header: str | None, limits: FetchLimits
) -> ExtractionResult:
    text = decode_text(body, content_type_header)
    if _FORBIDDEN_XML_RE.search(text):
        raise ExtractionError("XML DTDs and entity declarations are denied")
    target = _StreamingTarget(limits)
    parser = ElementTree.XMLParser(target=target)  # noqa: S314
    try:
        parser.feed(text)
        parser.close()
    except ExtractionError:
        raise
    except (ElementTree.ParseError, RecursionError, ValueError) as exc:
        raise ExtractionError("XML parsing failed") from exc
    content = target.result()
    return ExtractionResult(enforce_content_limits(content, limits), "xml")


def _tag(value: str) -> str:
    return value.rsplit("}", 1)[-1]
