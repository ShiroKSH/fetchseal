"""Media-type extraction dispatcher."""

from __future__ import annotations

from ..errors import UnsupportedMediaType
from ..limits import FetchLimits
from ..models import Content
from .base import ExtractionResult
from .html import extract_html
from .json import extract_json
from .text import extract_text
from .xml import extract_xml


def extract(
    body: bytes,
    content_type: str,
    content_type_header: str | None,
    limits: FetchLimits,
    base_url: str,
    *,
    metadata_only: bool = False,
) -> ExtractionResult:
    if metadata_only:
        return ExtractionResult(Content(None, None, "", "", (), ()), "metadata-only")
    media_type = content_type.lower()
    if media_type == "text/plain":
        return extract_text(body, content_type_header, limits)
    if media_type in {"text/html", "application/xhtml+xml"}:
        return extract_html(body, content_type_header, limits, base_url)
    if media_type == "application/json" or media_type.endswith("+json"):
        return extract_json(body, content_type_header, limits)
    if media_type in {"application/xml", "text/xml"} or media_type.endswith("+xml"):
        return extract_xml(body, content_type_header, limits)
    raise UnsupportedMediaType("response media type is not supported")


__all__ = ["ExtractionResult", "extract"]
