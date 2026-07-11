"""Optional MCP adapter over the same strict FetchSeal core."""

from __future__ import annotations

from dataclasses import replace
from importlib import import_module
from typing import Any

from ..client import Client
from ..errors import BodyLimitError
from ..limits import FetchLimits
from ..models import ContextArtifact
from ..schema import get_schema as load_schema
from ..serialization import canonical_json_bytes

_MAX_MCP_OUTPUT_BYTES = 4 * 1024 * 1024


def create_server() -> Any:
    try:
        fastmcp = import_module("mcp.server.fastmcp")
        server_type = fastmcp.FastMCP
    except (ImportError, AttributeError) as exc:
        raise RuntimeError(
            'install the optional adapter with: pip install "fetchseal[mcp]"'
        ) from exc

    server = server_type("FetchSeal")
    mcp_limits = replace(
        FetchLimits(),
        max_extracted_characters=250_000,
        max_sections=500,
        max_links=1_000,
    )

    def fetch_url(url: str) -> dict[str, Any]:
        """Fetch one public URL as explicitly untrusted structured content."""
        with Client(limits=mcp_limits) as client:
            artifact = client.fetch(url)
        return {
            "classification": "untrusted_external_content",
            "summary": {
                "capture_id": artifact.capture_id,
                "status_code": artifact.response.status_code,
                "sections": len(artifact.sections),
            },
            "artifact": _bounded_artifact_payload(artifact),
        }

    def inspect_url(url: str) -> dict[str, Any]:
        """Resolve and inspect a URL under strict policy without making HTTP requests."""
        with Client(limits=mcp_limits) as client:
            return client.inspect(url)

    def replay_capture(capture_id: str) -> dict[str, Any]:
        """Replay an opaque capture ID offline and verify its integrity."""
        with Client(limits=mcp_limits) as client:
            artifact = client.replay(capture_id)
        return {
            "classification": "untrusted_external_content",
            "summary": {
                "capture_id": artifact.capture_id,
                "status_code": artifact.response.status_code,
                "sections": len(artifact.sections),
            },
            "artifact": _bounded_artifact_payload(artifact),
        }

    def get_schema() -> dict[str, Any]:
        """Return ContextArtifact v1 JSON Schema."""
        return load_schema()

    server.tool()(fetch_url)
    server.tool()(inspect_url)
    server.tool()(replay_capture)
    server.tool()(get_schema)

    return server


def _bounded_artifact_payload(artifact: ContextArtifact) -> dict[str, object]:
    payload = artifact.to_dict()
    if len(canonical_json_bytes(payload)) > _MAX_MCP_OUTPUT_BYTES:
        raise BodyLimitError("MCP artifact output exceeds the limit")
    return payload


def main() -> None:
    create_server().run()


if __name__ == "__main__":
    main()
