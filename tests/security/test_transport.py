from __future__ import annotations

import gzip
import ssl
from dataclasses import replace

import pytest
from conftest import (
    OTHER_PUBLIC_IP,
    PUBLIC_IP,
    FakeConnector,
    FakeResolver,
    FakeSocket,
    TimeoutSocket,
    http_response,
)

import fetchseal.resolver as resolver_module
from fetchseal.errors import (
    BodyLimitError,
    DecompressionLimitError,
    ExtractionError,
    HeaderLimitError,
    NetworkError,
    TimeoutError,
    TLSError,
    TransportSecurityUnavailable,
    UnsafeIPAddressError,
    UnsafeRedirectError,
    UnsupportedMediaType,
)
from fetchseal.limits import FetchLimits
from fetchseal.transport import SecureTransport


def test_pinned_request_verifies_peer_before_send() -> None:
    sock = FakeSocket(http_response(b"safe"), chunk_size=1)
    connector = FakeConnector([sock])
    response = SecureTransport(resolver=FakeResolver(), connector=connector).fetch(
        "https://example.com/a?x=1"
    )
    assert response.body == b"safe"
    assert response.selected_peer_ip == PUBLIC_IP
    assert bytes(sock.sent).startswith(b"GET /a?x=1 HTTP/1.1\r\nHost: example.com\r\n")
    assert response.requested_url == "https://example.com/a"
    assert response.normalized_url == "https://example.com/a"
    assert response.final_url == "https://example.com/a"
    assert b"Connection: close" in sock.sent
    assert sock.closed


def test_peer_mismatch_is_blocked_before_request_bytes() -> None:
    sock = FakeSocket(http_response(), peer=OTHER_PUBLIC_IP)
    with pytest.raises(TransportSecurityUnavailable):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([sock])).fetch(
            "https://example.com/"
        )
    assert sock.sent == b""
    assert sock.closed


def test_public_redirect_to_private_is_blocked_before_second_connection() -> None:
    first = FakeSocket(
        http_response(
            b"",
            status=302,
            reason="Found",
            headers=[("Location", "https://internal.test/")],
        )
    )
    resolver = FakeResolver({"example.com": (PUBLIC_IP,), "internal.test": ("127.0.0.1",)})
    connector = FakeConnector([first])
    with pytest.raises(UnsafeIPAddressError):
        SecureTransport(resolver=resolver, connector=connector).fetch("https://example.com/")
    assert len(connector.calls) == 1
    assert [call[0] for call in resolver.calls] == ["example.com", "internal.test"]


def test_redirect_revalidates_dns_and_closes_each_origin() -> None:
    first = FakeSocket(
        http_response(
            b"",
            status=302,
            reason="Found",
            headers=[("Location", "https://other.example/final")],
        )
    )
    second = FakeSocket(http_response(b"done"), peer=OTHER_PUBLIC_IP)
    resolver = FakeResolver({"example.com": (PUBLIC_IP,), "other.example": (OTHER_PUBLIC_IP,)})
    connector = FakeConnector([first, second])
    response = SecureTransport(resolver=resolver, connector=connector).fetch("https://example.com/")
    assert response.body == b"done"
    assert len(response.redirect_chain) == 1
    assert first.closed and second.closed
    assert len(resolver.calls) == 2


def test_redirect_loop_and_https_downgrade_are_denied() -> None:
    loop = FakeSocket(
        http_response(b"", status=301, headers=[("Location", "https://example.com/")])
    )
    with pytest.raises(UnsafeRedirectError, match="loop"):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([loop])).fetch(
            "https://example.com/"
        )
    downgrade = FakeSocket(
        http_response(b"", status=302, headers=[("Location", "http://example.com/")])
    )
    with pytest.raises(UnsafeRedirectError, match="HTTPS"):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([downgrade])).fetch(
            "https://example.com/"
        )


@pytest.mark.parametrize(
    "location",
    [
        "https://exa\tmple.com/",
        "/pa\tth",
        "https://example.com/\x85next",
        "https://example.com/\xa0next",
    ],
)
def test_redirect_rejects_raw_location_whitespace_before_urljoin(location: str) -> None:
    response = FakeSocket(http_response(b"", status=302, headers=[("Location", location)]))
    resolver = FakeResolver()
    connector = FakeConnector([response])
    with pytest.raises(UnsafeRedirectError, match="invalid"):
        SecureTransport(resolver=resolver, connector=connector).fetch("https://example.com/")
    assert len(resolver.calls) == 1
    assert len(connector.calls) == 1


def test_malformed_redirect_location_raises_typed_error() -> None:
    response = FakeSocket(http_response(b"", status=302, headers=[("Location", "https://[")]))
    resolver = FakeResolver()
    connector = FakeConnector([response])

    with pytest.raises(UnsafeRedirectError, match="invalid"):
        SecureTransport(resolver=resolver, connector=connector).fetch("https://example.com/")

    assert len(resolver.calls) == 1
    assert len(connector.calls) == 1


def test_header_and_body_limits() -> None:
    tiny_headers = replace(FetchLimits(), max_response_header_bytes=30)
    with pytest.raises(HeaderLimitError):
        SecureTransport(
            resolver=FakeResolver(), connector=FakeConnector([FakeSocket(http_response())])
        ).fetch("https://example.com/", limits=tiny_headers)
    small_body = replace(FetchLimits(), max_raw_body_bytes=4, max_decoded_body_bytes=4)
    with pytest.raises(BodyLimitError):
        SecureTransport(
            resolver=FakeResolver(), connector=FakeConnector([FakeSocket(http_response(b"12345"))])
        ).fetch("https://example.com/", limits=small_body)


def test_conflicting_framing_and_unsupported_encoding_fail_closed() -> None:
    ambiguous = FakeSocket(
        http_response(
            b"5\r\nhello\r\n0\r\n\r\n",
            headers=[("Content-Length", "5"), ("Transfer-Encoding", "chunked")],
            add_length=False,
        )
    )
    with pytest.raises(NetworkError, match="framing"):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([ambiguous])).fetch(
            "https://example.com/"
        )
    encoded = FakeSocket(http_response(b"x", headers=[("Content-Encoding", "br")]))
    with pytest.raises(UnsupportedMediaType):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([encoded])).fetch(
            "https://example.com/"
        )


def test_chunked_and_gzip_are_decoded_with_separate_counts() -> None:
    chunked = FakeSocket(
        http_response(
            b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trace: ok\r\n\r\n",
            headers=[("Transfer-Encoding", "chunked"), ("Content-Type", "text/plain")],
            add_length=False,
        ),
        chunk_size=3,
    )
    response = SecureTransport(resolver=FakeResolver(), connector=FakeConnector([chunked])).fetch(
        "https://example.com/"
    )
    assert response.body == b"hello world"
    compressed = gzip.compress(b"bounded content")
    gzip_socket = FakeSocket(
        http_response(
            compressed,
            headers=[("Content-Encoding", "gzip"), ("Content-Type", "text/plain")],
        )
    )
    response = SecureTransport(
        resolver=FakeResolver(), connector=FakeConnector([gzip_socket])
    ).fetch("https://example.com/")
    assert response.body == b"bounded content"
    assert response.received_body_bytes == len(compressed)
    assert response.decoded_body_bytes == len(b"bounded content")


def test_decompression_bomb_is_stopped() -> None:
    compressed = gzip.compress(b"A" * 100_000)
    limits = replace(
        FetchLimits(),
        max_raw_body_bytes=len(compressed) + 10,
        max_decoded_body_bytes=200_000,
        max_decompression_ratio=5,
    )
    sock = FakeSocket(http_response(compressed, headers=[("Content-Encoding", "gzip")]))
    with pytest.raises(DecompressionLimitError):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([sock])).fetch(
            "https://example.com/", limits=limits
        )


@pytest.mark.parametrize("suffix", [b"padding" * 3_000, gzip.compress(b"second member")])
def test_compressed_trailing_data_cannot_pad_ratio_accounting(suffix: bytes) -> None:
    compressed = gzip.compress(b"A" * 100_000)
    limits = replace(
        FetchLimits(),
        max_raw_body_bytes=len(compressed) + len(suffix) + 10,
        max_decoded_body_bytes=200_000,
        max_decompression_ratio=10,
    )
    sock = FakeSocket(http_response(compressed + suffix, headers=[("Content-Encoding", "gzip")]))
    with pytest.raises(ExtractionError, match="trailing"):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([sock])).fetch(
            "https://example.com/", limits=limits
        )


@pytest.mark.parametrize(("status", "method"), [(204, "GET"), (304, "GET"), (200, "HEAD")])
def test_responses_without_bodies_skip_content_decoding(status: int, method: str) -> None:
    sock = FakeSocket(
        http_response(
            b"ignored",
            status=status,
            headers=[("Content-Encoding", "br"), ("Content-Type", "text/plain")],
        )
    )
    response = SecureTransport(resolver=FakeResolver(), connector=FakeConnector([sock])).fetch(
        "https://example.com/", method=method
    )
    assert response.body == b""
    assert response.received_body_bytes == 0
    assert response.decoded_body_bytes == 0


def test_informational_responses_are_skipped_until_the_final_response() -> None:
    informational = (
        b"HTTP/1.1 100 Continue\r\nX-Interim: one\r\n\r\n"
        b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
    )
    response = SecureTransport(
        resolver=FakeResolver(),
        connector=FakeConnector(
            [FakeSocket(informational + http_response(b"final"), chunk_size=7)]
        ),
    ).fetch("https://example.com/")

    assert response.status_code == 200
    assert response.body == b"final"
    assert all(name not in {"x-interim", "link"} for name, _ in response.headers)


def test_informational_response_count_is_bounded_and_switching_is_denied() -> None:
    informational = b"HTTP/1.1 100 Continue\r\n\r\n"
    final = http_response(b"final")
    with pytest.raises(HeaderLimitError, match="informational"):
        SecureTransport(
            resolver=FakeResolver(),
            connector=FakeConnector([FakeSocket(informational * 2 + final)]),
        ).fetch(
            "https://example.com/",
            limits=replace(FetchLimits(), max_informational_responses=1),
        )
    with pytest.raises(NetworkError, match="switching"):
        SecureTransport(
            resolver=FakeResolver(),
            connector=FakeConnector(
                [FakeSocket(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")]
            ),
        ).fetch("https://example.com/")


def test_informational_and_final_heads_share_byte_and_field_budgets() -> None:
    informational = b"HTTP/1.1 103 Early Hints\r\nX-Interim: one\r\n\r\n"
    final_head = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
    response_bytes = informational + final_head + b"ok"
    exact_byte_limit = len(informational) + len(final_head)

    response = SecureTransport(
        resolver=FakeResolver(), connector=FakeConnector([FakeSocket(response_bytes)])
    ).fetch(
        "https://example.com/",
        limits=replace(
            FetchLimits(),
            max_response_header_bytes=exact_byte_limit,
            max_header_count=2,
        ),
    )
    assert response.body == b"ok"

    for limits in (
        replace(FetchLimits(), max_response_header_bytes=exact_byte_limit - 1),
        replace(FetchLimits(), max_header_count=1),
    ):
        with pytest.raises(HeaderLimitError):
            SecureTransport(
                resolver=FakeResolver(), connector=FakeConnector([FakeSocket(response_bytes)])
            ).fetch("https://example.com/", limits=limits)


def test_ragged_tls_eof_is_a_typed_tls_failure() -> None:
    class RaggedTLSSocket(FakeSocket):
        def recv(self, size: int) -> bytes:
            raise ssl.SSLEOFError("unexpected EOF")

    stream = RaggedTLSSocket(b"")
    with pytest.raises(TLSError, match="TLS connection"):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([stream])).fetch(
            "https://example.com/"
        )
    assert stream.closed


def test_duplicate_selected_headers_are_canonicalized() -> None:
    sock = FakeSocket(
        http_response(
            b"ok",
            headers=[
                ("Content-Type", "text/plain"),
                ("Cache-Control", "max-age=0"),
                ("Cache-Control", "no-store"),
                ("ETag", '"one"'),
            ],
        )
    )
    response = SecureTransport(resolver=FakeResolver(), connector=FakeConnector([sock])).fetch(
        "https://example.com/"
    )
    assert response.selected_headers == (
        ("cache-control", "max-age=0, no-store"),
        ("content-type", "text/plain"),
        ("etag", '"one"'),
    )


def test_resolver_timeout_is_capped_by_total_deadline() -> None:
    resolver = FakeResolver()
    limits = replace(FetchLimits(), dns_timeout=10.0, total_timeout=0.25)
    SecureTransport(
        resolver=resolver,
        connector=FakeConnector([FakeSocket(http_response())]),
    ).fetch("https://example.com/", limits=limits)
    assert 0 < resolver.calls[0][2] <= limits.total_timeout


def test_timed_out_system_resolver_does_not_starve_followup_fetch(monkeypatch) -> None:
    slow_command = (resolver_module.sys.executable, "-c", "import time; time.sleep(60)")
    quick_command = (
        resolver_module.sys.executable,
        "-c",
        'print(\'{"addresses":["93.184.216.34"]}\', end="")',
    )
    monkeypatch.setattr(resolver_module, "_CAPACITY", resolver_module.BoundedSemaphore(1))
    monkeypatch.setattr(resolver_module, "_WORKER_COMMAND", slow_command)

    with pytest.raises(TimeoutError, match="DNS"):
        SecureTransport(connector=FakeConnector([])).fetch(
            "https://slow.example/",
            limits=replace(FetchLimits(), dns_timeout=0.2, total_timeout=1.0),
        )

    monkeypatch.setattr(resolver_module, "_WORKER_COMMAND", quick_command)
    response = SecureTransport(
        connector=FakeConnector([FakeSocket(http_response(b"recovered"))])
    ).fetch("https://recovered.example/")
    assert response.body == b"recovered"


def test_falsey_injected_resolver_and_connector_are_preserved() -> None:
    class FalseyResolver(FakeResolver):
        def __bool__(self) -> bool:
            return False

    class FalseyConnector(FakeConnector):
        def __bool__(self) -> bool:
            return False

    resolver = FalseyResolver()
    connector = FalseyConnector([FakeSocket(http_response(b"kept"))])
    response = SecureTransport(resolver=resolver, connector=connector).fetch("https://example.com/")
    assert response.body == b"kept"
    assert resolver.calls and connector.calls


def test_first_byte_timeout_is_typed() -> None:
    with pytest.raises(TimeoutError):
        SecureTransport(
            resolver=FakeResolver(), connector=FakeConnector([TimeoutSocket(b"")])
        ).fetch("https://example.com/")
