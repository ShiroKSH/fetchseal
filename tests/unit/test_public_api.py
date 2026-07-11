from __future__ import annotations

import pytest

import fetchseal
from fetchseal.errors import FetchSealError
from fetchseal.integrations import mcp
from fetchseal.limits import FetchLimits


def test_public_entities_are_exported() -> None:
    required = {
        "fetch",
        "async_fetch",
        "Client",
        "AsyncClient",
        "StrictPolicy",
        "CustomPolicy",
        "ContextArtifact",
        "Content",
        "Section",
        "Link",
        "Provenance",
        "RedirectHop",
        "TrustMetadata",
        "PolicyDecision",
        "FetchLimits",
    }
    assert required <= set(fetchseal.__all__)
    assert issubclass(fetchseal.UnsafeHostError, FetchSealError)


def test_limits_validate_relationships() -> None:
    with pytest.raises(ValueError, match="positive"):
        FetchLimits(total_timeout=0)
    with pytest.raises(ValueError, match="decoded"):
        FetchLimits(max_raw_body_bytes=10, max_decoded_body_bytes=9)


def test_mcp_extra_is_lazy() -> None:
    try:
        server = mcp.create_server()
    except RuntimeError as exc:
        assert "fetchseal[mcp]" in str(exc)
    else:
        assert server is not None
