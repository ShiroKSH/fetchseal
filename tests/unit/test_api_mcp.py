from __future__ import annotations

from types import SimpleNamespace

import pytest

import fetchseal.api as api
import fetchseal.integrations.mcp as mcp_adapter
from fetchseal.errors import BodyLimitError


def test_one_shot_sync_api(artifact_factory, monkeypatch) -> None:
    artifact = artifact_factory()

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def fetch(self, url, *, record=False):
            assert record
            return artifact

    monkeypatch.setattr(api, "Client", Client)
    assert api.fetch("https://example.com", record=True) == artifact


@pytest.mark.asyncio
async def test_one_shot_async_api(artifact_factory, monkeypatch) -> None:
    artifact = artifact_factory()

    class Client:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def fetch(self, url, *, record=False):
            assert record
            return artifact

    monkeypatch.setattr(api, "AsyncClient", Client)
    assert await api.async_fetch("https://example.com", record=True) == artifact


def test_mcp_registers_exact_bounded_tools(artifact_factory, monkeypatch) -> None:
    artifact = artifact_factory()

    class StubClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def fetch(self, url):
            return artifact

        def inspect(self, url):
            return {"allowed": True}

        def replay(self, capture_id):
            assert capture_id == artifact.capture_id
            return artifact

    class Server:
        def __init__(self, name):
            assert name == "FetchSeal"
            self.tools = {}
            self.ran = False

        def tool(self):
            def register(function):
                self.tools[function.__name__] = function
                return function

            return register

        def run(self):
            self.ran = True

    monkeypatch.setattr(mcp_adapter, "Client", StubClient)
    monkeypatch.setattr(
        mcp_adapter,
        "import_module",
        lambda name: SimpleNamespace(FastMCP=Server),
    )
    server = mcp_adapter.create_server()
    assert set(server.tools) == {"fetch_url", "inspect_url", "replay_capture", "get_schema"}
    assert server.tools["fetch_url"]("https://example.com")["classification"].startswith(
        "untrusted"
    )
    assert server.tools["inspect_url"]("https://example.com")["allowed"]
    assert server.tools["replay_capture"](artifact.capture_id)["artifact"]["capture_id"]
    assert server.tools["get_schema"]()["title"]

    monkeypatch.setattr(mcp_adapter, "create_server", lambda: server)
    mcp_adapter.main()
    assert server.ran


def test_mcp_missing_server_attribute_is_clear(monkeypatch) -> None:
    monkeypatch.setattr(mcp_adapter, "import_module", lambda name: SimpleNamespace())
    with pytest.raises(RuntimeError, match=r"fetchseal\[mcp\]"):
        mcp_adapter.create_server()


def test_mcp_artifact_payload_has_a_serialized_size_limit(artifact_factory, monkeypatch) -> None:
    artifact = artifact_factory()
    monkeypatch.setattr(mcp_adapter, "_MAX_MCP_OUTPUT_BYTES", 1)

    with pytest.raises(BodyLimitError, match="output"):
        mcp_adapter._bounded_artifact_payload(artifact)
