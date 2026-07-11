from __future__ import annotations

import math

import pytest

from fetchseal.diff import diff_artifacts
from fetchseal.limits import FetchLimits
from fetchseal.serialization import check_json_nesting


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("total_timeout", math.nan),
        ("dns_timeout", math.inf),
        ("max_decompression_ratio", -math.inf),
        ("total_timeout", True),
        ("total_timeout", 10**1000),
        ("max_sections", 1.5),
        ("max_links", True),
        ("max_informational_responses", 0),
    ],
)
def test_limits_reject_non_finite_and_wrong_numeric_types(name: str, value: object) -> None:
    with pytest.raises(ValueError):
        FetchLimits(**{name: value})


def test_redirect_limit_matches_artifact_schema() -> None:
    assert FetchLimits(max_redirects=64).max_redirects == 64


def test_json_nesting_preflight_accepts_exact_limit_and_rejects_one_more() -> None:
    check_json_nesting('{"x":' + "[" * 63 + '"[{\\"}]"' + "]" * 63 + "}", 64)

    with pytest.raises(ValueError, match="nesting"):
        check_json_nesting('{"x":' + "[" * 64 + "0" + "]" * 64 + "}", 64)
    with pytest.raises(ValueError, match="64"):
        FetchLimits(max_redirects=65)


def test_informational_response_limit_accepts_positive_integers() -> None:
    assert FetchLimits(max_informational_responses=1).max_informational_responses == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("max_extracted_characters", 2_000_001),
        ("max_sections", 2_001),
        ("max_links", 5_001),
    ],
)
def test_limits_cannot_exceed_artifact_schema_ceilings(field: str, value: int) -> None:
    with pytest.raises(ValueError, match="artifact schema"):
        FetchLimits(**{field: value})


def test_diff_reports_an_ordinary_section_edit_as_changed(artifact_factory) -> None:
    before = artifact_factory(b"before")
    after = artifact_factory(b"after")

    sections = diff_artifacts(before, after)["sections"]

    assert sections == {
        "added": [],
        "removed": [],
        "changed": [after.sections[0].citation_id],
    }


def test_diff_aligns_unchanged_sections_around_an_insertion(artifact_factory) -> None:
    before = artifact_factory(b"one\n\nthree")
    after = artifact_factory(b"one\n\ntwo\n\nthree")

    sections = diff_artifacts(before, after)["sections"]

    assert sections["added"] == [after.sections[1].citation_id]
    assert sections["removed"] == []
    assert sections["changed"] == []
