"""Bounded static HTML extraction using the standard-library parser."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from ..errors import ExtractionError
from ..limits import ARTIFACT_MAX_URL_LENGTH, FetchLimits
from ..models import Content, Link, Section, make_section
from ..url import redact_url
from .base import (
    CharacterBudget,
    ExtractionResult,
    decode_text,
    enforce_content_limits,
    ensure_section_capacity,
)

_SKIP_TAGS = {"script", "style", "template", "noscript", "svg", "iframe", "object"}
_VOID_TAGS = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}
_SECTION_TAGS = {
    "p",
    "li",
    "blockquote",
    "pre",
    "code",
    "td",
    "th",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
}
_HEADING_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
_TEXT_TAGS = _SECTION_TAGS | {"a", "title"}
_TEXT_RUN_RE = re.compile(r"\s+|\S+")


@dataclass(slots=True)
class _Node:
    tag: str
    attrs: dict[str, str]
    parent: _Node | None = None
    sibling_index: int = 1
    text_start: int = 0
    text_end: int | None = None
    children: list[_Node] = field(default_factory=list)
    child_tag_counts: dict[str, int] = field(default_factory=dict)
    normalized_text: str | None = None
    preserved_text: str | None = None


class _TreeBuilder(HTMLParser):
    def __init__(self, maximum_nodes: int) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _Node("#document", {})
        self.stack = [self.root]
        self.text_chunks: list[str] = []
        self.maximum_nodes = maximum_nodes
        self.nodes = 0
        self.skip_depth = 0
        self.open_tag_counts: dict[str, int] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if self.skip_depth:
            if tag not in _VOID_TAGS:
                self.skip_depth += 1
            return
        attr_map = {key.lower(): value or "" for key, value in attrs}
        hidden = "hidden" in attr_map or attr_map.get("aria-hidden", "").lower() == "true"
        if tag in _SKIP_TAGS or hidden:
            if tag not in _VOID_TAGS:
                self.skip_depth = 1
            return
        self.nodes += 1
        if self.nodes > self.maximum_nodes:
            raise ExtractionError("HTML node count exceeds the limit")
        parent = self.stack[-1]
        sibling_index = parent.child_tag_counts.get(tag, 0) + 1
        parent.child_tag_counts[tag] = sibling_index
        node = _Node(
            tag,
            attr_map,
            parent,
            sibling_index,
            len(self.text_chunks),
        )
        parent.children.append(node)
        if tag == "br":
            self.text_chunks.append("\n")
        if tag not in _VOID_TAGS:
            self.stack.append(node)
            self.open_tag_counts[tag] = self.open_tag_counts.get(tag, 0) + 1
        else:
            node.text_end = len(self.text_chunks)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        previous_skip_depth = self.skip_depth
        self.handle_starttag(tag, attrs)
        if previous_skip_depth or self.skip_depth > previous_skip_depth:
            self.skip_depth = previous_skip_depth
            return
        if self.stack[-1].tag == tag.lower() and tag.lower() not in _VOID_TAGS:
            node = self.stack.pop()
            self._remove_open_tag(node.tag)
            node.text_end = len(self.text_chunks)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if self.skip_depth:
            self.skip_depth -= 1
            return
        if self.open_tag_counts.get(tag, 0) == 0:
            return
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                end = len(self.text_chunks)
                for node in self.stack[index:]:
                    node.text_end = end
                    self._remove_open_tag(node.tag)
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if not self.skip_depth and data:
            self.text_chunks.append(data)

    def finish(self) -> None:
        end = len(self.text_chunks)
        self.root.text_end = end
        for node in self.stack[1:]:
            node.text_end = end

    def _remove_open_tag(self, tag: str) -> None:
        count = self.open_tag_counts[tag] - 1
        if count:
            self.open_tag_counts[tag] = count
        else:
            del self.open_tag_counts[tag]


class _TextIndex:
    def __init__(self, chunks: list[str], maximum_materialized_characters: int) -> None:
        self.chunks = chunks
        self.chunk_offsets = [0]
        for chunk in chunks:
            self.chunk_offsets.append(self.chunk_offsets[-1] + len(chunk))
        self.remaining_materialized = maximum_materialized_characters
        self.remaining_scanned = self.chunk_offsets[-1] + maximum_materialized_characters

    def text(self, node: _Node, *, preserve: bool = False) -> str:
        cached = node.preserved_text if preserve else node.normalized_text
        if cached is not None:
            return cached
        end = node.text_end if node.text_end is not None else len(self.chunks)
        raw_length = self.chunk_offsets[end] - self.chunk_offsets[node.text_start]
        if raw_length > self.remaining_scanned:
            raise ExtractionError("extracted text exceeds the character limit")
        self.remaining_scanned -= raw_length
        if preserve:
            value = self._preserved_text(node.text_start, end)
        else:
            value = self._collapsed_text(node.text_start, end)
        if preserve:
            node.preserved_text = value
        else:
            node.normalized_text = value
        return value

    def consume(self, characters: int) -> None:
        if characters > self.remaining_materialized:
            raise ExtractionError("extracted text exceeds the character limit")
        self.remaining_materialized -= characters

    def _collapsed_text(self, start: int, end: int) -> str:
        parts: list[str] = []
        has_content = False
        pending_space = False
        for index in range(start, end):
            chunk = self.chunks[index]
            for match in _TEXT_RUN_RE.finditer(chunk):
                run_start, run_end = match.span()
                if chunk[run_start].isspace():
                    pending_space = has_content
                    continue
                self.consume(run_end - run_start + (1 if pending_space else 0))
                if pending_space:
                    parts.append(" ")
                parts.append(chunk[run_start:run_end])
                has_content = True
                pending_space = False
        return "".join(parts)

    def _preserved_text(self, start: int, end: int) -> str:
        first: tuple[int, int] | None = None
        for index in range(start, end):
            chunk = self.chunks[index]
            for offset, character in enumerate(chunk):
                if not character.isspace():
                    first = (index, offset)
                    break
            if first is not None:
                break
        if first is None:
            return ""

        last: tuple[int, int] | None = None
        for index in range(end - 1, first[0] - 1, -1):
            chunk = self.chunks[index]
            for offset in range(len(chunk) - 1, -1, -1):
                if not chunk[offset].isspace():
                    last = (index, offset)
                    break
            if last is not None:
                break
        if last is None:
            raise AssertionError("non-whitespace HTML text has no final character")

        parts: list[str] = []
        pending_carriage_return = False
        for index in range(first[0], last[0] + 1):
            chunk = self.chunks[index]
            run_start = first[1] if index == first[0] else 0
            run_end = last[1] + 1 if index == last[0] else len(chunk)
            if run_start == run_end:
                continue
            if pending_carriage_return:
                self.consume(1)
                parts.append("\n")
                if chunk[run_start] == "\n":
                    run_start += 1
                pending_carriage_return = False
            if run_start == run_end:
                continue
            if chunk[run_end - 1] == "\r":
                pending_carriage_return = True
                run_end -= 1
            if run_start == run_end:
                continue
            normalized_length = run_end - run_start - chunk.count("\r\n", run_start, run_end)
            self.consume(normalized_length)
            value = chunk[run_start:run_end]
            parts.append(value.replace("\r\n", "\n").replace("\r", "\n"))
        if pending_carriage_return:
            self.consume(1)
            parts.append("\n")
        return "".join(parts)


def extract_html(
    body: bytes,
    content_type_header: str | None,
    limits: FetchLimits,
    base_url: str,
) -> ExtractionResult:
    source = decode_text(body, content_type_header)
    parser = _TreeBuilder(limits.max_html_nodes)
    try:
        parser.feed(source)
        parser.close()
        parser.finish()
    except (RecursionError, ValueError) as exc:
        raise ExtractionError("HTML parsing failed") from exc
    sections: list[Section] = []
    links: list[Link] = []
    headings: list[str] = []
    title: str | None = None
    language: str | None = None
    text_index = _TextIndex(parser.text_chunks, limits.max_extracted_characters)
    locator_budget = CharacterBudget(limits.max_extracted_characters, "HTML locator data")
    heading_budget = CharacterBudget(limits.max_extracted_characters, "HTML heading path data")
    link_url_budget = CharacterBudget(limits.max_extracted_characters, "HTML link URL data")
    for node in _walk(parser.root):
        if node.tag == "html" and node.attrs.get("lang"):
            candidate = node.attrs["lang"].strip()
            if len(candidate) > limits.max_extracted_characters:
                raise ExtractionError("HTML language metadata exceeds the character limit")
            language = candidate or None
        if node.tag not in _TEXT_TAGS:
            continue
        if node.tag == "title":
            if title is None:
                value = text_index.text(node)
                if value:
                    title = value
            continue
        if node.tag in _SECTION_TAGS:
            if node.tag == "code" and node.parent is not None and node.parent.tag == "pre":
                continue
            value = text_index.text(node, preserve=node.tag in {"pre", "code"})
            if not value:
                continue
            ensure_section_capacity(len(sections), limits)
            if sections:
                text_index.consume(2)
            if node.tag in _HEADING_TAGS:
                level = int(node.tag[1])
                headings[level - 1 :] = [value]
            order = len(sections) + 1
            kind = "heading" if node.tag in _HEADING_TAGS else _kind(node.tag)
            heading_path = tuple(headings)
            heading_budget.consume(sum(len(heading) for heading in heading_path))
            sections.append(
                make_section(order, kind, heading_path, _path(node, locator_budget), value)
            )
            continue
        if "href" in node.attrs:
            target = _safe_link(base_url, node.attrs["href"])
            if target is not None:
                if len(links) >= limits.max_links:
                    raise ExtractionError("extracted links exceed the limit")
                link_url_budget.consume(len(target))
                value = text_index.text(node)
                links.append(Link(value, target, _path(node, locator_budget)))
    if not sections:
        fallback = text_index.text(parser.root)
        if fallback:
            ensure_section_capacity(0, limits)
            sections.append(make_section(1, "document", (), "/", fallback))
    text = "\n\n".join(section.text for section in sections)
    markdown = _markdown(tuple(sections), limits.max_extracted_characters)
    content = Content(title, language, text, markdown, tuple(sections), tuple(links))
    return ExtractionResult(enforce_content_limits(content, limits), "html-static")


def _walk(root: _Node) -> Iterator[_Node]:
    stack = [child for child in reversed(root.children) if isinstance(child, _Node)]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _path(node: _Node, budget: CharacterBudget) -> str:
    parts: list[str] = []
    current: _Node | None = node
    while current is not None and current.tag != "#document":
        index = str(current.sibling_index)
        budget.consume(len(current.tag) + len(index) + 3)
        parts.append(f"{current.tag}[{index}]")
        current = current.parent
    return "/" + "/".join(reversed(parts))


def _safe_link(base_url: str, href: str) -> str | None:
    if (
        len(base_url) > ARTIFACT_MAX_URL_LENGTH
        or len(href) > ARTIFACT_MAX_URL_LENGTH
        or re.search(r"[\x00-\x20\x7f]", href)
    ):
        return None
    try:
        target = urljoin(base_url, href)
        parts = urlsplit(target)
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"} or parts.username is not None:
        return None
    export_url = urlunsplit((parts.scheme.lower(), parts.netloc, parts.path, parts.query, ""))
    if len(export_url) > ARTIFACT_MAX_URL_LENGTH:
        return None
    return redact_url(export_url)


def _kind(tag: str) -> str:
    return {
        "li": "list_item",
        "blockquote": "blockquote",
        "pre": "code",
        "code": "code",
        "td": "table_cell",
        "th": "table_heading",
    }.get(tag, "paragraph")


def _markdown(sections: tuple[Section, ...], maximum_characters: int) -> str:
    lines: list[str] = []
    budget = CharacterBudget(maximum_characters, "HTML Markdown")
    for section in sections:
        kind = section.kind
        value = section.text
        if kind == "heading":
            heading_path = section.heading_path
            prefix = f"{'#' * max(1, len(heading_path))} "
            suffix = ""
        elif kind == "list_item":
            prefix = "- "
            suffix = ""
        elif kind == "blockquote":
            prefix = "> "
            suffix = ""
        elif kind == "code":
            prefix = "```\n"
            suffix = "\n```"
        else:
            prefix = ""
            suffix = ""
        budget.consume((2 if lines else 0) + len(prefix) + len(value) + len(suffix))
        lines.append(f"{prefix}{value}{suffix}")
    return "\n\n".join(lines)
