from __future__ import annotations

from pathlib import Path

import pytest
from conftest import PUBLIC_IP, FakeConnector, FakeResolver, FakeSocket, http_response

from fetchseal import AsyncClient, Client
from fetchseal.errors import HTTPStatusError


def make_client(tmp_path: Path, body: bytes = b"hello", *, status: int = 200) -> Client:
    response = http_response(
        body,
        status=status,
        reason="OK" if status < 400 else "Not Found",
    )
    return Client(
        resolver=FakeResolver(),
        connector=FakeConnector([FakeSocket(response)]),
        cache_dir=tmp_path,
    )


def test_sync_client_fetch_record_replay_and_close(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    artifact = client.fetch("https://example.com/", record=True)
    assert client.replay(artifact.capture_id) == artifact
    client.close()
    with pytest.raises(RuntimeError, match="closed"):
        client.fetch("https://example.com/")


def test_fail_on_http_error_is_typed(tmp_path: Path) -> None:
    with make_client(tmp_path, status=404) as client, pytest.raises(HTTPStatusError) as caught:
        client.fetch("https://example.com/", fail_on_http_error=True)
    assert caught.value.context["status_code"] == 404


@pytest.mark.asyncio
async def test_async_client_has_sync_parity(tmp_path: Path) -> None:
    response = http_response(b"async")
    async with AsyncClient(
        resolver=FakeResolver(),
        connector=FakeConnector([FakeSocket(response)]),
        cache_dir=tmp_path,
    ) as client:
        artifact = await client.fetch("https://example.com/", record=True)
        replayed = await client.replay(artifact.capture_id)
    assert artifact == replayed


@pytest.mark.asyncio
async def test_async_inspect_does_not_connect(tmp_path: Path) -> None:
    connector = FakeConnector([])
    async with AsyncClient(
        resolver=FakeResolver(), connector=connector, cache_dir=tmp_path
    ) as client:
        result = await client.inspect("https://example.com/")
    assert result["allowed"] is True
    assert result["selected_ip"] == PUBLIC_IP
    assert not connector.calls


def test_inspect_redacts_denied_addresses_and_never_connects(tmp_path: Path) -> None:
    connector = FakeConnector([])
    resolver = FakeResolver({"example.com": (PUBLIC_IP, "127.0.0.1")})
    with Client(resolver=resolver, connector=connector, cache_dir=tmp_path) as client:
        result = client.inspect("https://example.com/?token=secret")
    assert result["allowed"] is False
    assert result["normalized_url"] == "https://example.com/"
    denied = [item for item in result["dns_answers"] if not item["allowed"]]
    assert denied[0]["address"] == "<denied>"
    assert not connector.calls


def test_client_preserves_a_falsey_injected_resolver(tmp_path: Path) -> None:
    class FalseyResolver(FakeResolver):
        def __bool__(self) -> bool:
            return False

    resolver = FalseyResolver()
    client = Client(resolver=resolver, connector=FakeConnector([]), cache_dir=tmp_path)

    assert client.resolver is resolver
