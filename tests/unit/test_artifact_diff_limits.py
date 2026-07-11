from __future__ import annotations

from dataclasses import replace
from difflib import SequenceMatcher
from unittest.mock import patch

import pytest
from jsonschema import Draft202012Validator, ValidationError

import fetchseal.models as models_module
from fetchseal.diff import diff_artifacts
from fetchseal.errors import IntegrityError
from fetchseal.limits import (
    ARTIFACT_MAX_CHARACTERS,
    ARTIFACT_MAX_LINKS,
    ARTIFACT_MAX_SECTIONS,
    ARTIFACT_MAX_URL_LENGTH,
)
from fetchseal.models import (
    Content,
    ContextArtifact,
    Link,
    RedirectHop,
    ResponseMetadata,
    compute_capture_id,
    make_section,
)
from fetchseal.schema import get_schema


def test_schema_declares_v1_content_resource_ceilings() -> None:
    schema = get_schema()
    content = schema["properties"]["content"]["properties"]

    assert content["text"]["maxLength"] == ARTIFACT_MAX_CHARACTERS
    assert content["markdown"]["maxLength"] == ARTIFACT_MAX_CHARACTERS
    assert content["sections"]["maxItems"] == ARTIFACT_MAX_SECTIONS
    assert content["links"]["maxItems"] == ARTIFACT_MAX_LINKS
    assert schema["properties"]["response"]["properties"]["status_code"]["minimum"] == 200
    assert schema["$defs"]["link"]["properties"]["url"]["maxLength"] == (ARTIFACT_MAX_URL_LENGTH)
    assert schema["$defs"]["section"]["properties"]["text"]["maxLength"] == (
        ARTIFACT_MAX_CHARACTERS
    )
    assert schema["$defs"]["section"]["properties"]["heading_path"]["maxItems"] == (
        models_module._MAX_HEADING_PATH_ITEMS
    )
    assert (
        schema["properties"]["response"]["properties"]["selected_headers"]["maxProperties"]
        == models_module._MAX_SELECTED_HEADERS
    )
    assert schema["properties"]["warnings"]["maxItems"] == models_module._MAX_WARNINGS
    assert schema["properties"]["policy_decisions"]["maxItems"] == (
        models_module._MAX_POLICY_DECISIONS
    )
    assert (
        schema["$defs"]["redirect"]["properties"]["policy_decisions"]["maxItems"]
        == models_module._MAX_REDIRECT_POLICY_DECISIONS
    )


def _content_data(field: str, count: int) -> dict[str, object]:
    data: dict[str, object] = {
        "title": None,
        "language": None,
        "text": "",
        "markdown": "",
        "sections": [],
        "links": [],
    }
    if field in {"text", "markdown"}:
        data[field] = "x" * count
    elif field == "sections":
        section = {
            "citation_id": "S0001-00000000",
            "order": 1,
            "kind": "paragraph",
            "heading_path": [],
            "locator": "chars:0-1",
            "start_char": 0,
            "end_char": 1,
            "text": "x",
            "sha256": "0" * 64,
        }
        data[field] = [section] * count
    else:
        data[field] = [{"text": "x", "url": "https://example.com/", "locator": "/a"}] * count
    return data


@pytest.mark.parametrize(
    ("field", "maximum"),
    [
        ("text", ARTIFACT_MAX_CHARACTERS),
        ("markdown", ARTIFACT_MAX_CHARACTERS),
        ("sections", ARTIFACT_MAX_SECTIONS),
        ("links", ARTIFACT_MAX_LINKS),
    ],
)
def test_content_import_accepts_v1_resource_ceiling(field: str, maximum: int) -> None:
    content = Content.from_dict(_content_data(field, maximum))

    assert len(getattr(content, field)) == maximum


@pytest.mark.parametrize(
    ("field", "maximum"),
    [
        ("text", ARTIFACT_MAX_CHARACTERS),
        ("markdown", ARTIFACT_MAX_CHARACTERS),
        ("sections", ARTIFACT_MAX_SECTIONS),
        ("links", ARTIFACT_MAX_LINKS),
    ],
)
def test_content_import_rejects_values_above_v1_resource_ceiling(field: str, maximum: int) -> None:
    with pytest.raises(IntegrityError, match="limit"):
        Content.from_dict(_content_data(field, maximum + 1))


def test_artifact_import_and_schema_reject_informational_final_status(artifact_factory) -> None:
    data = artifact_factory().to_dict()
    data["response"]["status_code"] = 103

    with pytest.raises(IntegrityError, match="response status"):
        ContextArtifact.from_dict(data)
    with pytest.raises(ValidationError):
        Draft202012Validator(get_schema()).validate(data)


def test_direct_artifact_rejects_informational_final_status_before_serializing(
    artifact_factory,
) -> None:
    artifact = artifact_factory()
    informational = replace(
        artifact,
        response=replace(artifact.response, status_code=103),
    )

    with (
        patch("fetchseal.models.canonical_json_bytes") as serialize,
        pytest.raises(IntegrityError, match="response status"),
    ):
        informational.canonical_json()

    serialize.assert_not_called()


def test_artifact_rejects_invalid_unicode_before_hashing_or_serializing(
    artifact_factory,
) -> None:
    artifact = artifact_factory(b"safe")
    data = artifact.to_dict()
    data["content"]["text"] = "\ud800"
    with pytest.raises(IntegrityError, match="invalid Unicode"):
        ContextArtifact.from_dict(data)

    malformed = replace(
        artifact,
        content=replace(artifact.content, text="\ud800"),
    )
    with (
        patch("fetchseal.models.sha256_hex") as digest,
        patch("fetchseal.models.canonical_json_bytes") as serialize,
        pytest.raises(IntegrityError, match="invalid Unicode"),
    ):
        malformed.canonical_json()
    digest.assert_not_called()
    serialize.assert_not_called()


def test_link_import_accepts_exact_url_limit_and_rejects_larger_value() -> None:
    exact = {"text": "", "url": "u" * ARTIFACT_MAX_URL_LENGTH, "locator": ""}

    assert len(Link.from_dict(exact).url) == ARTIFACT_MAX_URL_LENGTH
    with pytest.raises(IntegrityError, match=r"link URL.*limit"):
        Link.from_dict({**exact, "url": exact["url"] + "u"})


def test_nested_collection_import_count_caps_accept_exact_and_reject_above(
    artifact_factory,
) -> None:
    artifact = artifact_factory()

    response = artifact.to_dict()["response"]
    response["selected_headers"] = {
        f"x-test-{index}": "" for index in range(models_module._MAX_SELECTED_HEADERS)
    }
    assert len(ResponseMetadata.from_dict(response).selected_headers) == (
        models_module._MAX_SELECTED_HEADERS
    )
    response["selected_headers"]["too-many"] = ""
    with pytest.raises(IntegrityError, match=r"response headers.*limit"):
        ResponseMetadata.from_dict(response)

    section = artifact.to_dict()["content"]["sections"][0]
    section["heading_path"] = [""] * models_module._MAX_HEADING_PATH_ITEMS
    assert len(models_module.Section.from_dict(section).heading_path) == (
        models_module._MAX_HEADING_PATH_ITEMS
    )
    section["heading_path"].append("")
    with pytest.raises(IntegrityError, match=r"heading path.*limit"):
        models_module.Section.from_dict(section)

    decision = {"allowed": True, "subject": "", "reason": ""}
    redirect = {
        "from_url": "",
        "status_code": 301,
        "raw_location": "",
        "normalized_to_url": "",
        "selected_peer_ip": "",
        "policy_decisions": [decision] * models_module._MAX_REDIRECT_POLICY_DECISIONS,
    }
    assert len(RedirectHop.from_dict(redirect).policy_decisions) == (
        models_module._MAX_REDIRECT_POLICY_DECISIONS
    )
    redirect["policy_decisions"].append(decision)
    with pytest.raises(IntegrityError, match=r"redirect policy decisions.*limit"):
        RedirectHop.from_dict(redirect)

    data = artifact.to_dict()
    data["warnings"] = [""] * models_module._MAX_WARNINGS
    assert len(ContextArtifact._from_dict_unverified(data).warnings) == models_module._MAX_WARNINGS
    data["warnings"].append("")
    with pytest.raises(IntegrityError, match=r"warnings.*limit"):
        ContextArtifact._from_dict_unverified(data)

    data = artifact.to_dict()
    data["policy_decisions"] = [decision] * models_module._MAX_POLICY_DECISIONS
    assert len(ContextArtifact._from_dict_unverified(data).policy_decisions) == (
        models_module._MAX_POLICY_DECISIONS
    )
    data["policy_decisions"].append(decision)
    with pytest.raises(IntegrityError, match=r"artifact policy decisions.*limit"):
        ContextArtifact._from_dict_unverified(data)


def test_direct_collection_count_cap_runs_before_capture_serialization(artifact_factory) -> None:
    artifact = artifact_factory()
    oversized = replace(
        artifact,
        warnings=("",) * (models_module._MAX_WARNINGS + 1),
    )

    with (
        patch("fetchseal.models.canonical_json_bytes") as serialize,
        pytest.raises(IntegrityError, match=r"warnings.*limit"),
    ):
        compute_capture_id(oversized)

    serialize.assert_not_called()


def test_direct_link_url_limit_is_checked_before_hashing_or_serializing(
    artifact_factory,
) -> None:
    artifact = artifact_factory()
    oversized = replace(
        artifact,
        content=replace(
            artifact.content,
            links=(Link("", "u" * (ARTIFACT_MAX_URL_LENGTH + 1), ""),),
        ),
    )

    with (
        patch("fetchseal.models.canonical_json_bytes") as serialize,
        patch("fetchseal.models.sha256_hex") as digest,
        pytest.raises(IntegrityError, match=r"link URL.*limit"),
    ):
        oversized.verify()

    serialize.assert_not_called()
    digest.assert_not_called()


_NESTED_CATEGORIES = (
    "section_text",
    "section_locator_heading",
    "link_text",
    "link_url",
    "link_locator",
    "auxiliary",
)


def _artifact_with_nested_overflow(
    artifact: ContextArtifact,
    category: str,
) -> ContextArtifact:
    chunk = "x" * (ARTIFACT_MAX_CHARACTERS // 2 + 1)
    section = artifact.sections[0]
    if category == "section_text":
        oversized = replace(section, text=chunk)
        return replace(
            artifact,
            content=replace(artifact.content, sections=(oversized, oversized)),
        )
    if category == "section_locator_heading":
        oversized = replace(section, locator=chunk, heading_path=(chunk,))
        return replace(
            artifact,
            content=replace(artifact.content, sections=(oversized,)),
        )
    if category == "link_text":
        link = Link(chunk, "", "")
        return replace(artifact, content=replace(artifact.content, links=(link, link)))
    if category == "link_url":
        link = Link("", "u" * ARTIFACT_MAX_URL_LENGTH, "")
        count = ARTIFACT_MAX_CHARACTERS // ARTIFACT_MAX_URL_LENGTH + 1
        return replace(
            artifact,
            content=replace(artifact.content, links=(link,) * count),
        )
    if category == "link_locator":
        link = Link("", "", chunk)
        return replace(artifact, content=replace(artifact.content, links=(link, link)))
    if category == "auxiliary":
        return replace(artifact, warnings=(chunk, chunk))
    raise AssertionError(f"unknown category: {category}")


def _artifact_at_nested_limit(
    artifact: ContextArtifact,
    category: str,
) -> ContextArtifact:
    section = artifact.sections[0]
    if category == "section_text":
        exact = make_section(
            1,
            section.kind,
            section.heading_path,
            section.locator,
            "x" * ARTIFACT_MAX_CHARACTERS,
            start_char=section.start_char,
            end_char=section.end_char,
        )
        return replace(artifact, content=replace(artifact.content, sections=(exact,)))
    if category == "section_locator_heading":
        locator_length = ARTIFACT_MAX_CHARACTERS // 2
        exact = make_section(
            1,
            section.kind,
            ("h" * (ARTIFACT_MAX_CHARACTERS - locator_length),),
            "l" * locator_length,
            section.text,
            start_char=section.start_char,
            end_char=section.end_char,
        )
        return replace(artifact, content=replace(artifact.content, sections=(exact,)))
    if category == "link_text":
        return replace(
            artifact,
            content=replace(
                artifact.content,
                links=(Link("x" * ARTIFACT_MAX_CHARACTERS, "", ""),),
            ),
        )
    if category == "link_url":
        full_count, remainder = divmod(ARTIFACT_MAX_CHARACTERS, ARTIFACT_MAX_URL_LENGTH)
        full = Link("", "u" * ARTIFACT_MAX_URL_LENGTH, "")
        links = (full,) * full_count
        if remainder:
            links += (Link("", "u" * remainder, ""),)
        return replace(artifact, content=replace(artifact.content, links=links))
    if category == "link_locator":
        return replace(
            artifact,
            content=replace(
                artifact.content,
                links=(Link("", "", "x" * ARTIFACT_MAX_CHARACTERS),),
            ),
        )
    if category == "auxiliary":
        used = sum(len(value) for value in models_module._artifact_auxiliary_strings(artifact))
        return replace(
            artifact,
            warnings=(*artifact.warnings, "x" * (ARTIFACT_MAX_CHARACTERS - used)),
        )
    raise AssertionError(f"unknown category: {category}")


@pytest.mark.parametrize("category", _NESTED_CATEGORIES)
def test_compute_capture_id_rejects_each_nested_aggregate_before_serializing(
    artifact_factory,
    category: str,
) -> None:
    oversized = _artifact_with_nested_overflow(artifact_factory(), category)

    with (
        patch("fetchseal.models.canonical_json_bytes") as serialize,
        pytest.raises(IntegrityError, match="limit"),
    ):
        compute_capture_id(oversized)

    serialize.assert_not_called()


@pytest.mark.parametrize("category", _NESTED_CATEGORIES)
def test_each_nested_aggregate_accepts_exact_limit_on_direct_and_import_paths(
    artifact_factory,
    category: str,
) -> None:
    exact = _artifact_at_nested_limit(artifact_factory(), category)
    exact = replace(exact, capture_id=compute_capture_id(exact))

    exact.verify()
    assert ContextArtifact.from_dict(exact.to_dict()) == exact


def test_artifact_import_rejects_aggregate_section_text_before_hashing(artifact_factory) -> None:
    data = artifact_factory().to_dict()
    section = data["content"]["sections"][0]
    chunk = "x" * (ARTIFACT_MAX_CHARACTERS // 2 + 1)
    first = {**section, "text": chunk}
    second = {**section, "text": chunk}
    data["content"]["sections"] = [first, second]

    with (
        patch("fetchseal.models.sha256_hex") as digest,
        pytest.raises(IntegrityError, match=r"section text.*limit"),
    ):
        ContextArtifact.from_dict(data)

    digest.assert_not_called()


def test_canonical_json_rejects_nested_aggregate_before_serializing(artifact_factory) -> None:
    oversized = _artifact_with_nested_overflow(artifact_factory(), "link_locator")

    with (
        patch("fetchseal.models.canonical_json_bytes") as serialize,
        pytest.raises(IntegrityError, match=r"link locator.*limit"),
    ):
        oversized.canonical_json()

    serialize.assert_not_called()


def test_diff_rejects_nested_aggregate_before_hashing_or_matching(artifact_factory) -> None:
    artifact = artifact_factory()
    oversized = _artifact_with_nested_overflow(artifact, "auxiliary")

    with (
        patch("fetchseal.models.sha256_hex") as digest,
        patch("fetchseal.diff.SequenceMatcher") as matcher,
        pytest.raises(IntegrityError, match=r"auxiliary.*limit"),
    ):
        diff_artifacts(oversized, artifact)

    digest.assert_not_called()
    matcher.assert_not_called()


def test_verify_rejects_oversized_direct_content_before_hashing(artifact_factory) -> None:
    artifact = artifact_factory()
    oversized = replace(
        artifact,
        content=replace(artifact.content, text="x" * (ARTIFACT_MAX_CHARACTERS + 1)),
    )

    with (
        patch("fetchseal.models.sha256_hex") as digest,
        pytest.raises(IntegrityError, match="limit"),
    ):
        oversized.verify()

    digest.assert_not_called()


def test_capture_id_rejects_oversized_direct_content_before_serializing(
    artifact_factory,
) -> None:
    artifact = artifact_factory()
    oversized = replace(
        artifact,
        content=replace(artifact.content, markdown="x" * (ARTIFACT_MAX_CHARACTERS + 1)),
    )

    with (
        patch("fetchseal.models.canonical_json_bytes") as serialize,
        pytest.raises(IntegrityError, match="limit"),
    ):
        compute_capture_id(oversized)

    serialize.assert_not_called()


def test_diff_rejects_oversized_direct_artifact_before_verification_or_matching(
    artifact_factory,
) -> None:
    artifact = artifact_factory()
    oversized = replace(
        artifact,
        content=replace(
            artifact.content,
            sections=artifact.sections * (ARTIFACT_MAX_SECTIONS + 1),
        ),
    )

    with (
        patch.object(ContextArtifact, "verify", autospec=True) as verify,
        patch("fetchseal.diff.SequenceMatcher") as matcher,
        pytest.raises(IntegrityError, match="limit"),
    ):
        diff_artifacts(oversized, artifact)

    verify.assert_not_called()
    matcher.assert_not_called()


def test_diff_uses_bounded_matching_for_maximum_repeated_sections(artifact_factory) -> None:
    body = b"\n\n".join([b"repeat"] * ARTIFACT_MAX_SECTIONS)
    before = artifact_factory(body)
    after = artifact_factory(body)

    with patch("fetchseal.diff.SequenceMatcher", wraps=SequenceMatcher) as matcher:
        sections = diff_artifacts(before, after)["sections"]

    assert sections == {"added": [], "removed": [], "changed": []}
    assert matcher.call_args.kwargs["autojunk"] is True


def test_diff_preserves_small_repeated_section_alignment(artifact_factory) -> None:
    before = artifact_factory(b"repeat\n\nrepeat\n\ntail")
    after = artifact_factory(b"repeat\n\ninserted\n\nrepeat\n\ntail")

    sections = diff_artifacts(before, after)["sections"]

    assert sections == {
        "added": [after.sections[1].citation_id],
        "removed": [],
        "changed": [],
    }
