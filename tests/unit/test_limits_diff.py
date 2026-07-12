from __future__ import annotations

import math

import pytest

from fetchseal.diff import diff_artifacts
from fetchseal.limits import FetchLimits
from fetchseal.serialization import (
    check_artifact_json_structure,
    check_json_nesting,
    check_json_structure,
)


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
        ("max_chunk_count", 0),
        ("max_json_nodes", 0),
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


def test_json_structure_preflight_counts_only_real_container_items() -> None:
    check_json_structure(
        ' { "escaped": "[,]{\\"}", "nested": [0, {"x": true}] } ',
        3,
        maximum_container_items=2,
        maximum_total_values=6,
        maximum_containers=3,
        expected_root="object",
    )

    with pytest.raises(ValueError, match="root items"):
        check_json_structure("[0,1,2]", 1, maximum_container_items=2)
    with pytest.raises(ValueError, match="values"):
        check_json_structure("[[0,1],[2,3]]", 2, maximum_total_values=6)
    with pytest.raises(ValueError, match="containers"):
        check_json_structure("[[[]]]", 3, maximum_containers=2)
    with pytest.raises(ValueError, match="root must be an object"):
        check_json_structure("[]", 1, expected_root="object")


def test_artifact_json_preflight_allows_largest_v1_container() -> None:
    check_artifact_json_structure('{"items":[' + "0," * 4_999 + "0]}", 64)

    with pytest.raises(ValueError, match="container items"):
        check_artifact_json_structure('{"items":[' + "0," * 5_000 + "0]}", 64)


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
