from __future__ import annotations

import pytest
from conftest import PUBLIC_IP, FakeConnector, FakeResolver, FakeSocket, http_response

from fetchseal import Client, UnsafeIPAddressError

AZURE_WIRESERVER_IP = "168.63.129.16"


@pytest.mark.parametrize(
    ("url", "host"),
    [
        (f"http://{AZURE_WIRESERVER_IP}/?comp=versions", AZURE_WIRESERVER_IP),
        ("http://public.example/?comp=versions", "public.example"),
    ],
)
def test_client_and_inspect_block_azure_wireserver_before_connector(url: str, host: str) -> None:
    resolver = FakeResolver({host: (AZURE_WIRESERVER_IP,)})
    connector = FakeConnector([])

    with Client(resolver=resolver, connector=connector) as client:
        inspection = client.inspect(url)
        assert inspection["allowed"] is False
        assert inspection["selected_ip"] is None
        with pytest.raises(UnsafeIPAddressError, match="denied address"):
            client.fetch(url)

    assert connector.calls == []


def test_redirect_to_azure_wireserver_is_blocked_before_second_connection() -> None:
    redirect = FakeSocket(
        http_response(
            b"",
            status=302,
            reason="Found",
            headers=[("Location", f"http://{AZURE_WIRESERVER_IP}/?comp=versions")],
        )
    )
    resolver = FakeResolver(
        {
            "example.com": (PUBLIC_IP,),
            AZURE_WIRESERVER_IP: (AZURE_WIRESERVER_IP,),
        }
    )
    connector = FakeConnector([redirect])

    with (
        Client(resolver=resolver, connector=connector) as client,
        pytest.raises(UnsafeIPAddressError, match="denied address"),
    ):
        client.fetch("http://example.com/")

    assert connector.calls == [("http://example.com/", PUBLIC_IP)]
    assert redirect.closed
