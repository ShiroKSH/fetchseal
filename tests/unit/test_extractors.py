from __future__ import annotations

from dataclasses import replace

import pytest

import fetchseal.extractors.html as html_extractor
import fetchseal.extractors.json as json_extractor
import fetchseal.extractors.text as text_extractor
from fetchseal.errors import ExtractionError, UnsupportedMediaType
from fetchseal.extractors import extract
from fetchseal.limits import ARTIFACT_MAX_URL_LENGTH, FetchLimits


def test_plain_text_sections_have_character_locators() -> None:
    result = extract(
        b"first paragraph\n\nsecond paragraph",
        "text/plain",
        "text/plain; charset=utf-8",
        FetchLimits(),
        "https://example.com/",
    )
    assert result.content.text == "first paragraph\n\nsecond paragraph"
    assert [section.locator for section in result.content.sections] == [
        "chars:0-15",
        "chars:17-33",
    ]
    assert result.content.sections[0].citation_id.startswith("S0001-")


def test_plain_text_keeps_final_paragraph_before_trailing_newline() -> None:
    result = extract(
        b"final paragraph\n",
        "text/plain",
        "text/plain; charset=utf-8",
        FetchLimits(),
        "https://example.com/",
    )
    assert result.content.text == "final paragraph"
    assert result.content.sections[0].locator == "chars:0-15"


def test_html_is_static_deterministic_and_source_addressable() -> None:
    body = b"""<html lang=en><head><title>Page</title><script>steal()</script></head>
    <body><h1>Heading</h1><p>Hello <a href='/next#x'>world</a>.</p>
    <p hidden>secret</p><pre>x = 1</pre><iframe src='x'>bad</iframe></body></html>"""
    first = extract(
        body, "text/html", "text/html; charset=utf-8", FetchLimits(), "https://example.com/base"
    )
    second = extract(
        body, "text/html", "text/html; charset=utf-8", FetchLimits(), "https://example.com/base"
    )
    assert first == second
    assert first.content.title == "Page"
    assert first.content.language == "en"
    assert "steal" not in first.content.text and "secret" not in first.content.text
    assert first.content.links[0].url == "https://example.com/next"
    assert first.content.sections[0].locator == "/html[1]/body[1]/h1[1]"
    assert "```" in first.content.markdown


def test_self_closing_skipped_html_does_not_swallow_following_content() -> None:
    result = extract(
        b"<html><body><script/><p>kept</p></body></html>",
        "text/html",
        "text/html",
        FetchLimits(),
        "https://example.com/",
    )
    assert result.content.text == "kept"


def test_html_link_query_values_are_redacted() -> None:
    result = extract(
        b"<a href='https://example.com/?token=secret&view=full'>link</a>",
        "text/html",
        "text/html",
        FetchLimits(),
        "https://example.com/",
    )
    assert result.content.links[0].url == "https://example.com/"


def test_malformed_html_href_is_omitted_without_aborting_fetch(artifact_factory) -> None:
    artifact = artifact_factory(
        b"<p>kept</p><a href='https://['>bad</a><a href='/safe'>safe</a>",
        content_type="text/html; charset=utf-8",
    )

    assert artifact.content.text == "kept"
    assert [link.url for link in artifact.content.links] == ["https://example.com/safe"]


def test_html_link_urls_have_per_item_and_aggregate_budgets() -> None:
    oversized = "https://example.com/" + "x" * 8_192
    result = extract(
        f"<a href='{oversized}'>link</a>".encode(),
        "text/html",
        "text/html",
        FetchLimits(),
        "https://example.com/",
    )
    assert result.content.links == ()

    target = "https://e.co/" + "x" * 10
    exact_limit = len(target) * 2
    two_links = (f"<a href='{target}'>x</a>" * 2).encode()
    accepted = extract(
        two_links,
        "text/html",
        "text/html",
        replace(FetchLimits(), max_extracted_characters=exact_limit),
        "https://example.com/",
    )
    assert len(accepted.content.links) == 2

    with pytest.raises(ExtractionError, match="link URL"):
        extract(
            two_links + f"<a href='{target}'>x</a>".encode(),
            "text/html",
            "text/html",
            replace(FetchLimits(), max_extracted_characters=exact_limit),
            "https://example.com/",
        )


def test_html_node_and_output_limits_fail() -> None:
    with pytest.raises(ExtractionError, match="node count"):
        extract(
            b"<p>a</p><p>b</p>",
            "text/html",
            "text/html",
            replace(FetchLimits(), max_html_nodes=1),
            "https://example.com/",
        )
    with pytest.raises(ExtractionError, match="character"):
        extract(
            b"<p>long value</p>",
            "text/html",
            "text/html",
            replace(FetchLimits(), max_extracted_characters=3),
            "https://example.com/",
        )


def test_deep_html_wrappers_do_not_repeat_subtree_walks() -> None:
    depth = 6_000
    body = ("<div>" * depth + "<p>kept</p>" + "</div>" * depth).encode()
    result = extract(
        body,
        "text/html",
        "text/html; charset=utf-8",
        replace(FetchLimits(), max_html_nodes=depth + 1),
        "https://example.com/",
    )
    assert result.content.text == "kept"
    assert result.content.sections[0].locator.count("/div[1]") == depth
    assert result.content.sections[0].locator.endswith("/p[1]")


def test_nested_html_sections_stop_materializing_at_character_budget(monkeypatch) -> None:
    created_sections = 0
    original_make_section = html_extractor.make_section

    def counted_make_section(*args, **kwargs):
        nonlocal created_sections
        created_sections += 1
        return original_make_section(*args, **kwargs)

    monkeypatch.setattr(html_extractor, "make_section", counted_make_section)
    fragmented_text = "<span>x</span>" * 64
    body = ("<p>" * 50 + fragmented_text + "</p>" * 50).encode()
    with pytest.raises(ExtractionError, match="character"):
        extract(
            body,
            "text/html",
            "text/html; charset=utf-8",
            replace(FetchLimits(), max_extracted_characters=130, max_sections=100),
            "https://example.com/",
        )
    assert created_sections == 2


def test_unmatched_html_end_tags_do_not_rescan_the_open_stack() -> None:
    class CountingStack(list[html_extractor._Node]):
        index_reads = 0

        def __getitem__(self, index):
            if isinstance(index, int):
                self.index_reads += 1
            return super().__getitem__(index)

    depth = 200
    parser = html_extractor._TreeBuilder(depth + 1)
    parser.feed("<div>" * depth)
    stack = CountingStack(parser.stack)
    parser.stack = stack

    parser.feed("</missing>" * depth)
    assert stack.index_reads == 0

    parser.feed("</div>" * depth)
    assert stack.index_reads == depth
    assert parser.stack == [parser.root]

    parser.feed("<span/>")
    reads_after_start_end = stack.index_reads
    parser.feed("</span>" * depth)
    assert stack.index_reads == reads_after_start_end
    assert parser.open_tag_counts == {}


def test_html_locator_budget_bounds_depth_times_items_and_allows_exact_limit() -> None:
    exact_locator = "/div[1]/p[1]"
    result = extract(
        b"<div><p>x</p></div>",
        "text/html",
        "text/html",
        replace(FetchLimits(), max_extracted_characters=len(exact_locator)),
        "https://example.com/",
    )
    assert result.content.sections[0].locator == exact_locator

    amplified = ("<div>" * 10 + "<p>x</p>" * 10 + "</div>" * 10).encode()
    with pytest.raises(ExtractionError, match="HTML locator"):
        extract(
            amplified,
            "text/html",
            "text/html",
            replace(FetchLimits(), max_extracted_characters=80),
            "https://example.com/",
        )


def test_html_markdown_overhead_is_checked_before_rendering() -> None:
    with pytest.raises(ExtractionError, match="HTML Markdown"):
        extract(
            b"<code>x</code>",
            "text/html",
            "text/html",
            replace(FetchLimits(), max_extracted_characters=8),
            "https://example.com/",
        )


@pytest.mark.parametrize(
    "body",
    [
        ("<a href='/next'>" * 50 + "<span>x</span>" * 64 + "</a>" * 50).encode(),
        ("<title>" + "t" * 80 + "</title><p>" + "p" * 80 + "</p>").encode(),
        ("<html lang='" + "l" * 101 + "'></html>").encode(),
    ],
)
def test_html_materialized_text_budget_includes_links_and_title(body: bytes) -> None:
    with pytest.raises(ExtractionError, match="character"):
        extract(
            body,
            "text/html",
            "text/html; charset=utf-8",
            replace(FetchLimits(), max_extracted_characters=100, max_links=100),
            "https://example.com/",
        )


def test_html_collapsed_text_rejects_before_slicing_oversized_runs() -> None:
    class SliceRejectingChunks(list[str]):
        def __getitem__(self, key):
            if isinstance(key, slice):
                raise AssertionError("HTML text chunks must be consumed incrementally")
            return super().__getitem__(key)

    chunks = SliceRejectingChunks(["aa " * 10_000])
    index = html_extractor._TextIndex(chunks, 100)
    node = html_extractor._Node("p", {}, text_start=0, text_end=1)

    with pytest.raises(ExtractionError, match="character"):
        index.text(node)


def test_html_preserved_text_streams_normalization_and_trimming() -> None:
    chunks = ["  a\r", "\nb\rc  "]
    index = html_extractor._TextIndex(chunks, 5)
    node = html_extractor._Node("pre", {}, text_start=0, text_end=2)

    assert index.text(node, preserve=True) == "a\nb\nc"
    assert index.remaining_materialized == 0


def test_html_preserved_text_rejects_before_slicing_oversized_output() -> None:
    class SliceRejectingString(str):
        def __getitem__(self, key):
            if isinstance(key, slice):
                raise AssertionError("oversized preserved text must not be sliced")
            return super().__getitem__(key)

    chunks = [SliceRejectingString("a" + "\r\n" * 1_000 + "b")]
    index = html_extractor._TextIndex(chunks, 100)
    node = html_extractor._Node("pre", {}, text_start=0, text_end=1)

    with pytest.raises(ExtractionError, match="character"):
        index.text(node, preserve=True)


def test_html_oversized_href_is_rejected_before_urljoin(monkeypatch) -> None:
    def reject_urljoin(*args, **kwargs):
        raise AssertionError("urljoin must not receive an oversized href")

    monkeypatch.setattr(html_extractor, "urljoin", reject_urljoin)
    assert (
        html_extractor._safe_link("https://example.com/", "a" * (ARTIFACT_MAX_URL_LENGTH + 1))
        is None
    )


def test_json_is_sorted_and_uses_json_pointer() -> None:
    result = extract(
        b'{"b": 2, "a/b": {"x": 1}}',
        "application/problem+json",
        "application/problem+json",
        FetchLimits(),
        "https://example.com/",
    )
    assert result.content.text.index('"a/b"') < result.content.text.index('"b"')
    assert result.content.sections[0].locator == "/a~1b"


def test_json_depth_and_syntax_are_bounded() -> None:
    with pytest.raises(ExtractionError, match="nesting"):
        extract(
            b"[[[0]]]",
            "application/json",
            None,
            replace(FetchLimits(), max_json_nesting=2),
            "https://example.com/",
        )
    with pytest.raises(ExtractionError, match="parsing"):
        extract(b"{", "application/json", None, FetchLimits(), "https://example.com/")
    with pytest.raises(ExtractionError, match="parsing"):
        extract(b"NaN", "application/json", None, FetchLimits(), "https://example.com/")
    with pytest.raises(ExtractionError, match="JSON rendering"):
        extract(b"1e400", "application/json", None, FetchLimits(), "https://example.com/")
    with pytest.raises(ExtractionError, match="invalid Unicode"):
        extract(
            b'{"x":"\\ud800"}',
            "application/json",
            None,
            FetchLimits(),
            "https://example.com/",
        )
    valid = extract(b"1e308", "application/json", None, FetchLimits(), "https://example.com/")
    assert valid.content.text == "1e+308"


def test_json_nesting_preflight_ignores_escaped_container_tokens_in_strings() -> None:
    result = extract(
        b'{"x":"[{\\"}]"}',
        "application/json",
        None,
        replace(FetchLimits(), max_json_nesting=1),
        "https://example.com/",
    )

    assert result.content.sections[0].text == '"[{\\"}]"'


def test_json_rendering_is_bounded_before_sections_are_materialized(monkeypatch) -> None:
    created_sections = 0
    original_make_section = json_extractor.make_section

    def counted_make_section(*args, **kwargs):
        nonlocal created_sections
        created_sections += 1
        return original_make_section(*args, **kwargs)

    monkeypatch.setattr(json_extractor, "make_section", counted_make_section)
    body = ("[" + ",".join("[0]" for _ in range(50)) + "]").encode()
    with pytest.raises(ExtractionError, match="character"):
        extract(
            body,
            "application/json",
            None,
            replace(FetchLimits(), max_extracted_characters=40, max_sections=50),
            "https://example.com/",
        )
    assert created_sections == 0


def test_json_streamed_rendering_preserves_output_at_exact_limit(monkeypatch) -> None:
    expected = '{\n  "a": 1\n}'

    def reject_eager_dumps(*args, **kwargs):
        raise AssertionError("json.dumps must not eagerly materialize extractor output")

    monkeypatch.setattr(json_extractor.json, "dumps", reject_eager_dumps)
    result = extract(
        b'{"a":1}',
        "application/json",
        None,
        replace(FetchLimits(), max_extracted_characters=len(expected)),
        "https://example.com/",
    )
    assert result.content.text == expected

    with pytest.raises(ExtractionError, match="character"):
        extract(
            b'{"a":1}',
            "application/json",
            None,
            replace(FetchLimits(), max_extracted_characters=len(expected) - 1),
            "https://example.com/",
        )


def test_json_rendering_maps_recursive_token_preflight_to_typed_error(monkeypatch) -> None:
    def fail_token_preflight(*args, **kwargs):
        raise RecursionError

    monkeypatch.setattr(json_extractor, "_check_string_tokens", fail_token_preflight)
    with pytest.raises(ExtractionError, match="JSON rendering"):
        extract(
            b'{"a": 1}',
            "application/json",
            None,
            FetchLimits(),
            "https://example.com/",
        )


def test_json_pointer_characters_share_an_aggregate_budget() -> None:
    key = "~" * 12
    body = ('{"' + key + '":0}').encode()
    rendered_length = len('{\n  "' + key + '": 0\n}')

    with pytest.raises(ExtractionError, match="JSON locator"):
        extract(
            body,
            "application/json",
            None,
            replace(FetchLimits(), max_extracted_characters=rendered_length),
            "https://example.com/",
        )


def test_json_top_level_limit_precedes_rendering_and_allows_exact_limit(monkeypatch) -> None:
    def reject_render(*args, **kwargs):
        raise AssertionError("top-level capacity must be checked before rendering")

    monkeypatch.setattr(json_extractor, "_bounded_json_dumps", reject_render)
    with pytest.raises(ExtractionError, match="sections exceed"):
        extract(
            b"[0,1]",
            "application/json",
            None,
            replace(FetchLimits(), max_sections=1),
            "https://example.com/",
        )

    monkeypatch.undo()
    result = extract(
        b"[0,1]",
        "application/json",
        None,
        replace(FetchLimits(), max_sections=2),
        "https://example.com/",
    )
    assert [section.locator for section in result.content.sections] == ["/0", "/1"]


@pytest.mark.parametrize(
    "body",
    [
        b'[0,"[,]",{"value":"{\\"}"}]',
        b'{"a":0,"b":"[,]","c":{"value":"{\\"}"}}',
    ],
)
def test_json_breadth_limit_precedes_eager_parsing(
    body: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    def reject_json_loads(*args, **kwargs):
        raise AssertionError("over-broad JSON must be rejected before parsing")

    monkeypatch.setattr(json_extractor.json, "loads", reject_json_loads)
    with pytest.raises(ExtractionError, match="sections exceed"):
        extract(
            body,
            "application/json",
            None,
            replace(FetchLimits(), max_sections=2),
            "https://example.com/",
        )


@pytest.mark.parametrize(
    "body",
    [
        b'{"a":[0,1,2]}',
        b'{"a":{"b":0,"c":"[,] {\\"}","d":2}}',
    ],
)
def test_json_nested_node_limit_precedes_eager_parsing(
    body: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    def reject_json_loads(*args, **kwargs):
        raise AssertionError("over-broad nested JSON must be rejected before parsing")

    monkeypatch.setattr(json_extractor.json, "loads", reject_json_loads)
    with pytest.raises(ExtractionError, match="node count"):
        extract(
            body,
            "application/json",
            None,
            replace(FetchLimits(), max_json_nodes=4),
            "https://example.com/",
        )


@pytest.mark.parametrize(
    "body",
    [
        b'{"a":[0,1]}',
        b'{"a":{"b":"[,] {\\"}","c":0}}',
    ],
)
def test_json_nested_node_limit_allows_exact_boundary(body: bytes) -> None:
    result = extract(
        body,
        "application/json",
        None,
        replace(FetchLimits(), max_json_nodes=4),
        "https://example.com/",
    )

    assert len(result.content.sections) == 1


def test_xml_rejects_entities_and_bounds_depth() -> None:
    with pytest.raises(ExtractionError, match="DTD"):
        extract(
            b'<!DOCTYPE x [<!ENTITY e "boom">]><x>&e;</x>',
            "application/xml",
            None,
            FetchLimits(),
            "https://example.com/",
        )
    with pytest.raises(ExtractionError, match="depth"):
        extract(
            b"<a><b><c>x</c></b></a>",
            "text/xml",
            None,
            replace(FetchLimits(), max_xml_depth=2),
            "https://example.com/",
        )
    result = extract(
        b"<root><item>one</item><item>two</item></root>",
        "application/xml",
        None,
        FetchLimits(),
        "https://example.com/",
    )
    assert [section.locator for section in result.content.sections] == [
        "/root[1]/item[1]",
        "/root[1]/item[2]",
    ]
    with pytest.raises(ExtractionError, match="node count"):
        extract(
            b"<root><a/><b/></root>",
            "application/xml",
            None,
            replace(FetchLimits(), max_xml_nodes=2),
            "https://example.com/",
        )


@pytest.mark.parametrize(
    ("body", "limits", "message"),
    [
        (
            b"<root><a/><b/>",
            replace(FetchLimits(), max_xml_nodes=2),
            "node count",
        ),
        (
            b"<root><a><b>",
            replace(FetchLimits(), max_xml_depth=2),
            "depth",
        ),
        (
            b"<root>abcd",
            replace(FetchLimits(), max_extracted_characters=3),
            "character",
        ),
    ],
)
def test_xml_limits_fire_while_incomplete_document_is_parsed(
    body: bytes, limits: FetchLimits, message: str
) -> None:
    with pytest.raises(ExtractionError, match=message):
        extract(body, "application/xml", None, limits, "https://example.com/")


def test_xml_streaming_fallback_preserves_mixed_text_order() -> None:
    result = extract(
        b"<root>before<empty/>after</root>",
        "application/xml",
        None,
        FetchLimits(),
        "https://example.com/",
    )
    assert result.content.text == "beforeafter"
    assert result.content.sections[0].locator == "/root[1]"


def test_xml_locator_budget_bounds_tag_paths_and_allows_exact_limit() -> None:
    exact_locator = "/r[1]/i[1]"
    result = extract(
        b"<r><i>x</i></r>",
        "application/xml",
        None,
        replace(FetchLimits(), max_extracted_characters=len(exact_locator)),
        "https://example.com/",
    )
    assert result.content.sections[0].locator == exact_locator

    amplified = ("<root>" + "<item>x</item>" * 10 + "</root>").encode()
    with pytest.raises(ExtractionError, match="XML locator"):
        extract(
            amplified,
            "application/xml",
            None,
            replace(FetchLimits(), max_extracted_characters=40),
            "https://example.com/",
        )


def test_plain_text_separator_matches_are_consumed_streaming(monkeypatch) -> None:
    body = "\n\n".join(f"paragraph-{index}" for index in range(20))
    real_matches = [
        (match.start(), match.end()) for match in text_extractor.re.finditer(r"\n[ \t]*\n+", body)
    ]

    class FakeMatch:
        live = 0
        peak = 0

        def __init__(self, start: int, end: int) -> None:
            self._start = start
            self._end = end
            type(self).live += 1
            type(self).peak = max(type(self).peak, type(self).live)

        def __del__(self) -> None:
            type(self).live -= 1

        def start(self) -> int:
            return self._start

        def end(self) -> int:
            return self._end

    def fake_finditer(pattern, value):
        assert pattern == r"\n[ \t]*\n+"
        assert value == body
        for start, end in real_matches:
            yield FakeMatch(start, end)

    monkeypatch.setattr(text_extractor.re, "finditer", fake_finditer)
    result = extract(
        body.encode(),
        "text/plain",
        None,
        FetchLimits(),
        "https://example.com/",
    )
    assert result.content.text == body
    assert FakeMatch.peak <= 2


def test_plain_text_normalized_budget_allows_exact_limit() -> None:
    result = extract(
        b"a\n\nb",
        "text/plain",
        None,
        replace(FetchLimits(), max_extracted_characters=4),
        "https://example.com/",
    )
    assert result.content.text == "a\n\nb"

    with pytest.raises(ExtractionError, match="character"):
        extract(
            b"a\n\nb",
            "text/plain",
            None,
            replace(FetchLimits(), max_extracted_characters=3),
            "https://example.com/",
        )


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        (b"first\n\nsecond", "text/plain"),
        (b"<p>first</p><p>second</p>", "text/html"),
        (b'{"first": 1, "second": 2}', "application/json"),
        (b"<root><first>1</first><second>2</second></root>", "application/xml"),
    ],
)
def test_section_limit_fails_consistently(body: bytes, content_type: str) -> None:
    with pytest.raises(ExtractionError, match="sections exceed"):
        extract(
            body,
            content_type,
            None,
            replace(FetchLimits(), max_sections=1),
            "https://example.com/",
        )


def test_binary_is_metadata_only_or_typed_error() -> None:
    with pytest.raises(UnsupportedMediaType):
        extract(b"binary", "application/octet-stream", None, FetchLimits(), "https://example.com/")
    result = extract(
        b"binary",
        "application/octet-stream",
        None,
        FetchLimits(),
        "https://example.com/",
        metadata_only=True,
    )
    assert result.content.text == ""


def test_unknown_charset_is_typed() -> None:
    with pytest.raises(ExtractionError, match="decoding"):
        extract(
            b"x",
            "text/plain",
            "text/plain; charset=does-not-exist",
            FetchLimits(),
            "https://example.com/",
        )
    with pytest.raises(ExtractionError, match="invalid Unicode"):
        extract(
            b"\\ud800",
            "text/plain",
            "text/plain; charset=unicode_escape",
            FetchLimits(),
            "https://example.com/",
        )
    with pytest.raises(ExtractionError, match="decoding"):
        extract(
            b"x",
            "text/plain",
            "text/plain; charset=undefined",
            FetchLimits(),
            "https://example.com/",
        )
