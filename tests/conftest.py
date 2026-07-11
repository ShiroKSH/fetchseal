from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from fetchseal import Client

PUBLIC_IP = "93.184.216.34"
OTHER_PUBLIC_IP = "1.1.1.1"


class FakeResolver:
    def __init__(self, mapping: dict[str, tuple[str, ...]] | None = None) -> None:
        self.mapping = mapping or {"example.com": (PUBLIC_IP,)}
        self.calls: list[tuple[str, int, float]] = []

    def resolve(self, host: str, port: int, timeout: float) -> tuple[str, ...]:
        self.calls.append((host, port, timeout))
        return self.mapping[host]


class FakeSocket:
    def __init__(self, response: bytes, peer: str = PUBLIC_IP, *, chunk_size: int = 16_384) -> None:
        self.response = bytearray(response)
        self.peer = peer
        self.chunk_size = chunk_size
        self.sent = bytearray()
        self.timeouts: list[float | None] = []
        self.closed = False

    def settimeout(self, value: float | None) -> None:
        self.timeouts.append(value)

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def recv(self, size: int) -> bytes:
        if not self.response:
            return b""
        count = min(size, self.chunk_size, len(self.response))
        value = bytes(self.response[:count])
        del self.response[:count]
        return value

    def getpeername(self) -> tuple[object, ...]:
        return (self.peer, 443)

    def close(self) -> None:
        self.closed = True


class TimeoutSocket(FakeSocket):
    def recv(self, size: int) -> bytes:
        raise TimeoutError


class FakeConnector:
    def __init__(self, sockets: list[FakeSocket]) -> None:
        self.sockets = sockets
        self.calls: list[tuple[str, str]] = []

    def connect(
        self, url: Any, pinned_ip: str, policy: Any, limits: Any, deadline: float
    ) -> FakeSocket:
        self.calls.append((url.normalized, pinned_ip))
        return self.sockets.pop(0)


def http_response(
    body: bytes = b"hello",
    *,
    status: int = 200,
    reason: str = "OK",
    headers: list[tuple[str, str]] | None = None,
    add_length: bool = True,
) -> bytes:
    values = list(headers or [("Content-Type", "text/plain; charset=utf-8")])
    if add_length and not any(
        key.lower() in {"content-length", "transfer-encoding"} for key, _ in values
    ):
        values.append(("Content-Length", str(len(body))))
    head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(
        f"{key}: {value}\r\n" for key, value in values
    )
    return head.encode("iso-8859-1") + b"\r\n" + body


@pytest.fixture
def artifact_factory(tmp_path: Path) -> Callable[..., Any]:
    def factory(
        body: bytes = b"hello world",
        *,
        content_type: str = "text/plain; charset=utf-8",
        status: int = 200,
        record: bool = False,
    ) -> Any:
        resolver = FakeResolver()
        sock = FakeSocket(
            http_response(
                body,
                status=status,
                reason="OK" if status < 400 else "Not Found",
                headers=[("Content-Type", content_type)],
            )
        )
        connector = FakeConnector([sock])
        with Client(resolver=resolver, connector=connector, cache_dir=tmp_path) as client:
            artifact = client.fetch("https://example.com/path", record=record)
        return artifact

    return factory
