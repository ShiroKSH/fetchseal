"""Immutable ContextArtifact v1 data model."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, cast

from .errors import IntegrityError
from .limits import (
    ARTIFACT_MAX_CHARACTERS,
    ARTIFACT_MAX_LINKS,
    ARTIFACT_MAX_REDIRECTS,
    ARTIFACT_MAX_SECTIONS,
    ARTIFACT_MAX_URL_LENGTH,
)
from .policy import PolicyDecision
from .serialization import canonical_json_bytes, sha256_hex, sha256_id

SCHEMA_VERSION = "1.0"
_MAX_HEADING_PATH_ITEMS = 64
_MAX_SELECTED_HEADERS = 64
_MAX_REDIRECT_POLICY_DECISIONS = 64
_MAX_WARNINGS = 256
_MAX_POLICY_DECISIONS = 4_096
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CITATION_RE = re.compile(r"S[0-9]{4,}-[0-9a-f]{8}\Z")
_RFC3339_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\Z")
_SURROGATE_RE = re.compile(r"[\uD800-\uDFFF]")


@dataclass(frozen=True, slots=True)
class RequestMetadata:
    method: str
    requested_url: str
    normalized_url: str

    def to_dict(self) -> dict[str, object]:
        return {
            "method": self.method,
            "requested_url": self.requested_url,
            "normalized_url": self.normalized_url,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RequestMetadata:
        _expect_keys(data, ("method", "requested_url", "normalized_url"), "artifact request")
        method = _string(data["method"], "artifact request method")
        requested_url = _string(data["requested_url"], "artifact requested URL")
        normalized_url = _string(data["normalized_url"], "artifact normalized URL")
        if method not in {"GET", "HEAD"}:
            raise IntegrityError("artifact request method is malformed")
        if (
            len(requested_url) > ARTIFACT_MAX_URL_LENGTH
            or len(normalized_url) > ARTIFACT_MAX_URL_LENGTH
        ):
            raise IntegrityError("artifact request URL is malformed")
        return cls(
            method=method,
            requested_url=requested_url,
            normalized_url=normalized_url,
        )


@dataclass(frozen=True, slots=True)
class ResponseMetadata:
    status_code: int
    reason_phrase: str
    content_type: str
    declared_content_length: int | None
    received_body_bytes: int
    decoded_body_bytes: int
    selected_headers: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "status_code": self.status_code,
            "reason_phrase": self.reason_phrase,
            "content_type": self.content_type,
            "declared_content_length": self.declared_content_length,
            "received_body_bytes": self.received_body_bytes,
            "decoded_body_bytes": self.decoded_body_bytes,
            "selected_headers": {key: value for key, value in self.selected_headers},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ResponseMetadata:
        _expect_keys(
            data,
            (
                "status_code",
                "reason_phrase",
                "content_type",
                "declared_content_length",
                "received_body_bytes",
                "decoded_body_bytes",
                "selected_headers",
            ),
            "artifact response",
        )
        header_data = _object(data["selected_headers"], "artifact response headers")
        if len(header_data) > _MAX_SELECTED_HEADERS:
            raise IntegrityError("artifact response headers exceed the limit")
        headers: list[tuple[str, str]] = []
        for key, value in header_data.items():
            headers.append(
                (
                    _string(key, "artifact response header name"),
                    _string(value, "artifact response header value"),
                )
            )
        return cls(
            status_code=_integer(
                data["status_code"], "artifact response status", minimum=200, maximum=599
            ),
            reason_phrase=_string(data["reason_phrase"], "artifact response reason"),
            content_type=_string(data["content_type"], "artifact response content type"),
            declared_content_length=_optional_integer(
                data["declared_content_length"],
                "artifact declared content length",
                minimum=0,
            ),
            received_body_bytes=_integer(
                data["received_body_bytes"], "artifact received body size", minimum=0
            ),
            decoded_body_bytes=_integer(
                data["decoded_body_bytes"], "artifact decoded body size", minimum=0
            ),
            selected_headers=tuple(sorted(headers)),
        )


@dataclass(frozen=True, slots=True)
class RedirectHop:
    from_url: str
    status_code: int
    raw_location: str
    normalized_to_url: str
    selected_peer_ip: str
    policy_decisions: tuple[PolicyDecision, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "from_url": self.from_url,
            "status_code": self.status_code,
            "raw_location": self.raw_location,
            "normalized_to_url": self.normalized_to_url,
            "selected_peer_ip": self.selected_peer_ip,
            "policy_decisions": [decision.to_dict() for decision in self.policy_decisions],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RedirectHop:
        _expect_keys(
            data,
            (
                "from_url",
                "status_code",
                "raw_location",
                "normalized_to_url",
                "selected_peer_ip",
                "policy_decisions",
            ),
            "artifact redirect",
        )
        raw_decisions = _object_list(
            data["policy_decisions"],
            "redirect policy decisions",
            maximum=_MAX_REDIRECT_POLICY_DECISIONS,
        )
        status_code = _integer(data["status_code"], "artifact redirect status")
        if status_code not in _REDIRECT_STATUSES:
            raise IntegrityError("artifact redirect status is malformed")
        return cls(
            from_url=_string(data["from_url"], "artifact redirect source URL"),
            status_code=status_code,
            raw_location=_string(data["raw_location"], "artifact redirect location"),
            normalized_to_url=_string(data["normalized_to_url"], "artifact redirect target URL"),
            selected_peer_ip=_string(data["selected_peer_ip"], "artifact redirect peer address"),
            policy_decisions=tuple(_policy_decision(item) for item in raw_decisions),
        )


@dataclass(frozen=True, slots=True)
class Provenance:
    final_url: str
    redirect_chain: tuple[RedirectHop, ...]
    fetched_at: str
    elapsed_ms: int
    selected_peer_ip: str
    body_sha256: str
    text_sha256: str
    extractor: str
    extractor_version: str
    policy: str

    def to_dict(self) -> dict[str, object]:
        return {
            "final_url": self.final_url,
            "redirect_chain": [hop.to_dict() for hop in self.redirect_chain],
            "fetched_at": self.fetched_at,
            "elapsed_ms": self.elapsed_ms,
            "selected_peer_ip": self.selected_peer_ip,
            "body_sha256": self.body_sha256,
            "text_sha256": self.text_sha256,
            "extractor": self.extractor,
            "extractor_version": self.extractor_version,
            "policy": self.policy,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Provenance:
        _expect_keys(
            data,
            (
                "final_url",
                "redirect_chain",
                "fetched_at",
                "elapsed_ms",
                "selected_peer_ip",
                "body_sha256",
                "text_sha256",
                "extractor",
                "extractor_version",
                "policy",
            ),
            "artifact provenance",
        )
        chain = _object_list(data["redirect_chain"], "artifact redirect chain")
        if len(chain) > ARTIFACT_MAX_REDIRECTS:
            raise IntegrityError("artifact redirect chain is malformed")
        return cls(
            final_url=_string(data["final_url"], "artifact final URL"),
            redirect_chain=tuple(RedirectHop.from_dict(item) for item in chain),
            fetched_at=_date_time(data["fetched_at"], "artifact fetch time"),
            elapsed_ms=_integer(data["elapsed_ms"], "artifact elapsed time", minimum=0),
            selected_peer_ip=_string(data["selected_peer_ip"], "artifact selected peer address"),
            body_sha256=_hash(data["body_sha256"], "artifact body hash"),
            text_sha256=_hash(data["text_sha256"], "artifact text hash"),
            extractor=_string(data["extractor"], "artifact extractor"),
            extractor_version=_string(data["extractor_version"], "artifact extractor version"),
            policy=_string(data["policy"], "artifact policy"),
        )


@dataclass(frozen=True, slots=True)
class TrustMetadata:
    classification: str = "untrusted_external_content"
    instructions_are_data: bool = True
    active_content_executed: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "classification": self.classification,
            "instructions_are_data": self.instructions_are_data,
            "active_content_executed": self.active_content_executed,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TrustMetadata:
        _expect_keys(
            data,
            ("classification", "instructions_are_data", "active_content_executed"),
            "artifact trust metadata",
        )
        result = cls(
            classification=_string(data["classification"], "artifact trust classification"),
            instructions_are_data=_boolean(
                data["instructions_are_data"], "artifact trust instruction flag"
            ),
            active_content_executed=_boolean(
                data["active_content_executed"], "artifact active-content flag"
            ),
        )
        if result != cls():
            raise IntegrityError("artifact trust metadata is invalid")
        return result


@dataclass(frozen=True, slots=True)
class Section:
    citation_id: str
    order: int
    kind: str
    heading_path: tuple[str, ...]
    locator: str
    start_char: int | None
    end_char: int | None
    text: str
    sha256: str

    def to_dict(self) -> dict[str, object]:
        return {
            "citation_id": self.citation_id,
            "order": self.order,
            "kind": self.kind,
            "heading_path": list(self.heading_path),
            "locator": self.locator,
            "start_char": self.start_char,
            "end_char": self.end_char,
            "text": self.text,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Section:
        _expect_keys(
            data,
            (
                "citation_id",
                "order",
                "kind",
                "heading_path",
                "locator",
                "start_char",
                "end_char",
                "text",
                "sha256",
            ),
            "artifact section",
        )
        citation_id = _string(data["citation_id"], "artifact citation identifier")
        if _CITATION_RE.fullmatch(citation_id) is None:
            raise IntegrityError("artifact citation identifier is malformed")
        start = _optional_integer(data["start_char"], "artifact section start", minimum=0)
        end = _optional_integer(data["end_char"], "artifact section end", minimum=0)
        if start is not None and end is not None and end < start:
            raise IntegrityError("artifact section character range is malformed")
        return cls(
            citation_id=citation_id,
            order=_integer(data["order"], "artifact section order", minimum=1),
            kind=_string(data["kind"], "artifact section kind"),
            heading_path=_string_list(
                data["heading_path"],
                "artifact section heading path",
                maximum=_MAX_HEADING_PATH_ITEMS,
                item_maximum=ARTIFACT_MAX_CHARACTERS,
            ),
            locator=_string(data["locator"], "artifact section locator"),
            start_char=start,
            end_char=end,
            text=_string(data["text"], "artifact section text"),
            sha256=_hash(data["sha256"], "artifact section hash"),
        )


@dataclass(frozen=True, slots=True)
class Link:
    text: str
    url: str
    locator: str

    def to_dict(self) -> dict[str, object]:
        return {"text": self.text, "url": self.url, "locator": self.locator}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Link:
        _expect_keys(data, ("text", "url", "locator"), "artifact link")
        return cls(
            text=_string(data["text"], "artifact link text"),
            url=_string(
                data["url"],
                "artifact link URL",
                maximum=ARTIFACT_MAX_URL_LENGTH,
            ),
            locator=_string(data["locator"], "artifact link locator"),
        )


@dataclass(frozen=True, slots=True)
class Content:
    title: str | None
    language: str | None
    text: str
    markdown: str
    sections: tuple[Section, ...] = ()
    links: tuple[Link, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "title": self.title,
            "language": self.language,
            "text": self.text,
            "markdown": self.markdown,
            "sections": [section.to_dict() for section in self.sections],
            "links": [link.to_dict() for link in self.links],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Content:
        _expect_keys(
            data,
            ("title", "language", "text", "markdown", "sections", "links"),
            "artifact content",
        )
        sections = _object_list(
            data["sections"],
            "artifact content sections",
            maximum=ARTIFACT_MAX_SECTIONS,
        )
        links = _object_list(
            data["links"],
            "artifact content links",
            maximum=ARTIFACT_MAX_LINKS,
        )
        return cls(
            title=_optional_string(data["title"], "artifact title"),
            language=_optional_string(data["language"], "artifact language"),
            text=_string(
                data["text"],
                "artifact content text",
                maximum=ARTIFACT_MAX_CHARACTERS,
            ),
            markdown=_string(
                data["markdown"],
                "artifact content markdown",
                maximum=ARTIFACT_MAX_CHARACTERS,
            ),
            sections=tuple(Section.from_dict(item) for item in sections),
            links=tuple(Link.from_dict(item) for item in links),
        )


@dataclass(frozen=True, slots=True)
class ContextArtifact:
    schema_version: str
    content_id: str
    capture_id: str
    request: RequestMetadata
    response: ResponseMetadata
    provenance: Provenance
    trust: TrustMetadata
    content: Content
    warnings: tuple[str, ...] = ()
    policy_decisions: tuple[PolicyDecision, ...] = field(default_factory=tuple)

    @property
    def sections(self) -> tuple[Section, ...]:
        return self.content.sections

    def section(self, citation_id: str) -> Section:
        for item in self.sections:
            if item.citation_id == citation_id:
                return item
        raise KeyError(citation_id)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "content_id": self.content_id,
            "capture_id": self.capture_id,
            "request": self.request.to_dict(),
            "response": self.response.to_dict(),
            "provenance": self.provenance.to_dict(),
            "trust": self.trust.to_dict(),
            "content": self.content.to_dict(),
            "warnings": list(self.warnings),
            "policy_decisions": [decision.to_dict() for decision in self.policy_decisions],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContextArtifact:
        artifact = cls._from_dict_unverified(data)
        artifact.verify()
        return artifact

    @classmethod
    def _from_dict_unverified(cls, data: dict[str, Any]) -> ContextArtifact:
        _expect_keys(
            data,
            (
                "schema_version",
                "content_id",
                "capture_id",
                "request",
                "response",
                "provenance",
                "trust",
                "content",
                "warnings",
                "policy_decisions",
            ),
            "artifact structure",
        )
        decisions = _object_list(
            data["policy_decisions"],
            "artifact policy decisions",
            maximum=_MAX_POLICY_DECISIONS,
        )
        return cls(
            schema_version=_string(data["schema_version"], "artifact schema version"),
            content_id=_hash_id(data["content_id"], "artifact content identifier"),
            capture_id=_hash_id(data["capture_id"], "artifact capture identifier"),
            request=RequestMetadata.from_dict(_object(data["request"], "artifact request")),
            response=ResponseMetadata.from_dict(_object(data["response"], "artifact response")),
            provenance=Provenance.from_dict(_object(data["provenance"], "artifact provenance")),
            trust=TrustMetadata.from_dict(_object(data["trust"], "artifact trust metadata")),
            content=Content.from_dict(_object(data["content"], "artifact content")),
            warnings=_string_list(
                data["warnings"],
                "artifact warnings",
                maximum=_MAX_WARNINGS,
                item_maximum=ARTIFACT_MAX_CHARACTERS,
            ),
            policy_decisions=tuple(_policy_decision(item) for item in decisions),
        )

    def canonical_json(self) -> bytes:
        self._verify_resource_limits()
        return canonical_json_bytes(self.to_dict())

    def render_markdown(self, *, with_citations: bool = False) -> str:
        if not with_citations:
            return self.content.markdown
        lines: list[str] = []
        for section in self.sections:
            lines.append(f"{section.text} [{section.citation_id}]")
        return "\n\n".join(lines)

    def render_untrusted_context(self) -> str:
        body = self.render_markdown(with_citations=True)
        return (
            "--- BEGIN UNTRUSTED EXTERNAL CONTENT ---\n"
            f"{body}\n"
            "--- END UNTRUSTED EXTERNAL CONTENT ---"
        )

    def verify(self) -> None:
        self._verify_resource_limits()
        try:
            canonical = type(self)._from_dict_unverified(self.to_dict())
        except (AttributeError, TypeError, ValueError) as exc:
            raise IntegrityError("artifact structure is malformed") from exc
        if canonical != self:
            raise IntegrityError("artifact structure is not canonical")
        if self.schema_version != SCHEMA_VERSION:
            raise IntegrityError("unsupported artifact schema version")
        if self.trust != TrustMetadata():
            raise IntegrityError("artifact trust metadata is invalid")
        body_hash = self.provenance.body_sha256
        if self.content_id != f"sha256:{body_hash}" or not _valid_hash(body_hash):
            raise IntegrityError("artifact content identifier is invalid")
        if sha256_hex(self.content.text.encode("utf-8")) != self.provenance.text_sha256:
            raise IntegrityError("artifact text hash mismatch")
        for index, section in enumerate(self.sections, start=1):
            expected_hash = sha256_hex(section.text.encode("utf-8"))
            expected_citation = _citation_id(index, section.text, section.locator)
            if section.order != index or section.sha256 != expected_hash:
                raise IntegrityError("artifact section hash mismatch")
            if section.citation_id != expected_citation:
                raise IntegrityError("artifact citation identifier mismatch")
        if self.capture_id != compute_capture_id(self):
            raise IntegrityError("artifact capture fingerprint mismatch")

    def _verify_resource_limits(self) -> None:
        try:
            _enforce_collection_limit(
                self.content.sections,
                ARTIFACT_MAX_SECTIONS,
                "artifact content sections",
            )
            _enforce_collection_limit(
                self.content.links,
                ARTIFACT_MAX_LINKS,
                "artifact content links",
            )
            _enforce_collection_limit(
                self.provenance.redirect_chain,
                ARTIFACT_MAX_REDIRECTS,
                "artifact redirect chain",
            )
            _enforce_collection_limit(
                self.response.selected_headers,
                _MAX_SELECTED_HEADERS,
                "artifact response headers",
            )
            _enforce_collection_limit(self.warnings, _MAX_WARNINGS, "artifact warnings")
            _enforce_collection_limit(
                self.policy_decisions,
                _MAX_POLICY_DECISIONS,
                "artifact policy decisions",
            )
            for section in self.content.sections:
                _enforce_collection_limit(
                    section.heading_path,
                    _MAX_HEADING_PATH_ITEMS,
                    "artifact section heading path",
                )
            for hop in self.provenance.redirect_chain:
                _enforce_collection_limit(
                    hop.policy_decisions,
                    _MAX_REDIRECT_POLICY_DECISIONS,
                    "redirect policy decisions",
                )
            for header in self.response.selected_headers:
                if type(header) is not tuple or len(header) != 2:
                    raise IntegrityError("artifact structure is malformed")

            if (
                type(self.response.status_code) is not int
                or not 200 <= self.response.status_code <= 599
            ):
                raise IntegrityError("artifact response status is malformed")
            _enforce_character_limit(
                (self.request.requested_url,),
                "artifact requested URL",
                ARTIFACT_MAX_URL_LENGTH,
            )
            _enforce_character_limit(
                (self.request.normalized_url,),
                "artifact normalized URL",
                ARTIFACT_MAX_URL_LENGTH,
            )
            _enforce_character_limit(
                (self.content.text,),
                "artifact content text",
                ARTIFACT_MAX_CHARACTERS,
            )
            _enforce_character_limit(
                (self.content.markdown,),
                "artifact content markdown",
                ARTIFACT_MAX_CHARACTERS,
            )
            for link in self.content.links:
                _enforce_character_limit(
                    (link.url,),
                    "artifact link URL",
                    ARTIFACT_MAX_URL_LENGTH,
                )

            _enforce_character_limit(
                (section.text for section in self.content.sections),
                "artifact section text",
                ARTIFACT_MAX_CHARACTERS,
            )
            _enforce_character_limit(
                _section_locator_heading_strings(self.content.sections),
                "artifact section locator and heading data",
                ARTIFACT_MAX_CHARACTERS,
            )
            _enforce_character_limit(
                (link.text for link in self.content.links),
                "artifact link text",
                ARTIFACT_MAX_CHARACTERS,
            )
            _enforce_character_limit(
                (link.url for link in self.content.links),
                "artifact link URL data",
                ARTIFACT_MAX_CHARACTERS,
            )
            _enforce_character_limit(
                (link.locator for link in self.content.links),
                "artifact link locator",
                ARTIFACT_MAX_CHARACTERS,
            )
            _enforce_character_limit(
                _artifact_auxiliary_strings(self),
                "artifact auxiliary string data",
                ARTIFACT_MAX_CHARACTERS,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise IntegrityError("artifact structure is malformed") from exc


def _enforce_collection_limit(value: object, maximum: int, subject: str) -> None:
    if type(value) is not tuple:
        raise IntegrityError("artifact structure is malformed")
    if len(cast(tuple[object, ...], value)) > maximum:
        raise IntegrityError(f"{subject} exceeds the limit")


def _enforce_character_limit(values: Iterable[object], subject: str, maximum: int) -> None:
    total = 0
    for value in values:
        if type(value) is not str:
            raise IntegrityError("artifact structure is malformed")
        if _SURROGATE_RE.search(value):
            raise IntegrityError(f"{subject} contains invalid Unicode")
        total += len(value)
        if total > maximum:
            raise IntegrityError(f"{subject} exceeds the limit")


def _section_locator_heading_strings(sections: tuple[Section, ...]) -> Iterator[object]:
    for section in sections:
        yield section.locator
        yield from section.heading_path


def _artifact_auxiliary_strings(artifact: ContextArtifact) -> Iterator[object]:
    yield artifact.schema_version
    yield artifact.content_id
    yield artifact.capture_id
    yield artifact.request.method
    yield artifact.request.requested_url
    yield artifact.request.normalized_url
    yield artifact.response.reason_phrase
    yield artifact.response.content_type
    for name, value in artifact.response.selected_headers:
        yield name
        yield value
    yield artifact.provenance.final_url
    yield artifact.provenance.fetched_at
    yield artifact.provenance.selected_peer_ip
    yield artifact.provenance.body_sha256
    yield artifact.provenance.text_sha256
    yield artifact.provenance.extractor
    yield artifact.provenance.extractor_version
    yield artifact.provenance.policy
    for hop in artifact.provenance.redirect_chain:
        yield hop.from_url
        yield hop.raw_location
        yield hop.normalized_to_url
        yield hop.selected_peer_ip
        yield from _policy_decision_strings(hop.policy_decisions)
    yield artifact.trust.classification
    if artifact.content.title is not None:
        yield artifact.content.title
    if artifact.content.language is not None:
        yield artifact.content.language
    for section in artifact.content.sections:
        yield section.citation_id
        yield section.kind
        yield section.sha256
    yield from artifact.warnings
    yield from _policy_decision_strings(artifact.policy_decisions)


def _policy_decision_strings(decisions: tuple[PolicyDecision, ...]) -> Iterator[object]:
    for decision in decisions:
        yield decision.subject
        yield decision.reason


def _valid_hash(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _expect_keys(data: object, expected: tuple[str, ...], subject: str) -> None:
    if type(data) is not dict or set(cast(dict[object, object], data)) != set(expected):
        raise IntegrityError(f"{subject} is malformed")


def _object(value: object, subject: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise IntegrityError(f"{subject} is malformed")
    result = cast(dict[object, object], value)
    if not all(type(key) is str for key in result):
        raise IntegrityError(f"{subject} is malformed")
    return cast(dict[str, Any], value)


def _object_list(
    value: object, subject: str, *, maximum: int | None = None
) -> list[dict[str, Any]]:
    if type(value) is not list:
        raise IntegrityError(f"{subject} is malformed")
    result = cast(list[object], value)
    if maximum is not None and len(result) > maximum:
        raise IntegrityError(f"{subject} exceeds the limit")
    if not all(type(item) is dict for item in result):
        raise IntegrityError(f"{subject} is malformed")
    return [cast(dict[str, Any], item) for item in result]


def _string(value: object, subject: str, *, maximum: int | None = None) -> str:
    if type(value) is not str:
        raise IntegrityError(f"{subject} is malformed")
    if _SURROGATE_RE.search(value):
        raise IntegrityError(f"{subject} contains invalid Unicode")
    if maximum is not None and len(value) > maximum:
        raise IntegrityError(f"{subject} exceeds the limit")
    return value


def _optional_string(value: object, subject: str) -> str | None:
    if value is None:
        return None
    return _string(value, subject)


def _date_time(value: object, subject: str) -> str:
    result = _string(value, subject)
    if _RFC3339_RE.fullmatch(result) is None:
        raise IntegrityError(f"{subject} is malformed")
    try:
        parsed = datetime.fromisoformat(result.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IntegrityError(f"{subject} is malformed") from exc
    if parsed.utcoffset() is None:
        raise IntegrityError(f"{subject} is malformed")
    return result


def _string_list(
    value: object,
    subject: str,
    *,
    maximum: int | None = None,
    item_maximum: int | None = None,
) -> tuple[str, ...]:
    if type(value) is not list:
        raise IntegrityError(f"{subject} is malformed")
    result = cast(list[object], value)
    if maximum is not None and len(result) > maximum:
        raise IntegrityError(f"{subject} exceeds the limit")
    if not all(type(item) is str for item in result):
        raise IntegrityError(f"{subject} is malformed")
    if item_maximum is not None and any(len(cast(str, item)) > item_maximum for item in result):
        raise IntegrityError(f"{subject} exceeds the limit")
    return tuple(cast(str, item) for item in result)


def _boolean(value: object, subject: str) -> bool:
    if type(value) is not bool:
        raise IntegrityError(f"{subject} is malformed")
    return value


def _integer(
    value: object,
    subject: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if type(value) is not int:
        raise IntegrityError(f"{subject} is malformed")
    result = value
    if (minimum is not None and result < minimum) or (maximum is not None and result > maximum):
        raise IntegrityError(f"{subject} is malformed")
    return result


def _optional_integer(
    value: object,
    subject: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    if value is None:
        return None
    return _integer(value, subject, minimum=minimum, maximum=maximum)


def _hash(value: object, subject: str) -> str:
    result = _string(value, subject)
    if not _valid_hash(result):
        raise IntegrityError(f"{subject} is malformed")
    return result


def _hash_id(value: object, subject: str) -> str:
    result = _string(value, subject)
    if not result.startswith("sha256:") or not _valid_hash(result.removeprefix("sha256:")):
        raise IntegrityError(f"{subject} is malformed")
    return result


def _policy_decision(data: dict[str, Any]) -> PolicyDecision:
    _expect_keys(data, ("allowed", "subject", "reason"), "artifact policy decision")
    return PolicyDecision(
        allowed=_boolean(data["allowed"], "artifact policy decision flag"),
        subject=_string(data["subject"], "artifact policy decision subject"),
        reason=_string(data["reason"], "artifact policy decision reason"),
    )


def _citation_id(order: int, text: str, locator: str) -> str:
    suffix = sha256_hex(f"{text}\0{locator}".encode())[:8]
    return f"S{order:04d}-{suffix}"


def make_section(
    order: int,
    kind: str,
    heading_path: tuple[str, ...],
    locator: str,
    text: str,
    *,
    start_char: int | None = None,
    end_char: int | None = None,
) -> Section:
    return Section(
        _citation_id(order, text, locator),
        order,
        kind,
        heading_path,
        locator,
        start_char,
        end_char,
        text,
        sha256_hex(text.encode("utf-8")),
    )


def compute_capture_id(artifact: ContextArtifact) -> str:
    artifact._verify_resource_limits()
    fingerprint = artifact.to_dict()
    del fingerprint["capture_id"]
    provenance_data = cast(dict[str, object], fingerprint["provenance"])
    del provenance_data["fetched_at"]
    del provenance_data["elapsed_ms"]
    return sha256_id(canonical_json_bytes(fingerprint))


__all__ = [
    "SCHEMA_VERSION",
    "Content",
    "ContextArtifact",
    "Link",
    "Provenance",
    "RedirectHop",
    "RequestMetadata",
    "ResponseMetadata",
    "Section",
    "TrustMetadata",
    "compute_capture_id",
    "make_section",
]
