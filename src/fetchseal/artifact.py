"""ContextArtifact construction from bounded transport output."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime

from .extractors import extract
from .limits import FetchLimits
from .models import (
    SCHEMA_VERSION,
    ContextArtifact,
    Provenance,
    RequestMetadata,
    ResponseMetadata,
    TrustMetadata,
    compute_capture_id,
)
from .serialization import sha256_hex
from .transport import TransportResponse


def build_artifact(
    response: TransportResponse,
    *,
    method: str,
    policy_name: str,
    limits: FetchLimits,
    metadata_only: bool = False,
    now: Callable[[], datetime] | None = None,
) -> ContextArtifact:
    content_type_header = _header(response.headers, "content-type")
    result = extract(
        response.body,
        response.content_type,
        content_type_header,
        limits,
        response.final_url,
        metadata_only=metadata_only or method == "HEAD",
    )
    request = RequestMetadata(
        method=method,
        requested_url=response.requested_url,
        normalized_url=response.normalized_url,
    )
    response_metadata = ResponseMetadata(
        status_code=response.status_code,
        reason_phrase=response.reason_phrase,
        content_type=response.content_type,
        declared_content_length=response.declared_content_length,
        received_body_bytes=response.received_body_bytes,
        decoded_body_bytes=response.decoded_body_bytes,
        selected_headers=tuple(sorted(dict(response.selected_headers).items())),
    )
    current_time = datetime.now(UTC) if now is None else now()
    fetched_at = (
        current_time.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    )
    body_hash = sha256_hex(response.body)
    provenance = Provenance(
        final_url=response.final_url,
        redirect_chain=response.redirect_chain,
        fetched_at=fetched_at,
        elapsed_ms=response.elapsed_ms,
        selected_peer_ip=response.selected_peer_ip,
        body_sha256=body_hash,
        text_sha256=sha256_hex(result.content.text.encode("utf-8")),
        extractor=result.extractor,
        extractor_version=result.version,
        policy=policy_name,
    )
    content_id = f"sha256:{body_hash}"
    trust = TrustMetadata()
    artifact = ContextArtifact(
        schema_version=SCHEMA_VERSION,
        content_id=content_id,
        capture_id="sha256:" + "0" * 64,
        request=request,
        response=response_metadata,
        provenance=provenance,
        trust=trust,
        content=result.content,
        warnings=result.warnings,
        policy_decisions=response.policy_decisions,
    )
    artifact = replace(artifact, capture_id=compute_capture_id(artifact))
    artifact.verify()
    return artifact


def _header(headers: tuple[tuple[str, str], ...], name: str) -> str | None:
    for key, value in headers:
        if key == name:
            return value
    return None
