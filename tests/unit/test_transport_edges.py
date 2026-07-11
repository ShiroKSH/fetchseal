from __future__ import annotations

import asyncio
import builtins
import socket
import ssl
import threading
import time
import zlib
from dataclasses import replace

import pytest
from conftest import PUBLIC_IP, FakeConnector, FakeResolver, FakeSocket, http_response

import fetchseal.resolver as resolver_module
import fetchseal.transport as transport_module
from fetchseal.errors import (
    BodyLimitError,
    ExtractionError,
    HeaderLimitError,
    InvalidURLError,
    NetworkError,
    ResolutionError,
    TimeoutError,
    TLSError,
    TransportSecurityUnavailable,
    UnsafeRedirectError,
    UnsupportedMediaType,
)
from fetchseal.limits import FetchLimits
from fetchseal.resolver import SystemResolver
from fetchseal.transport import DefaultConnector, SecureTransport
from fetchseal.url import normalize_url


def run_response(response: bytes, *, limits: FetchLimits | None = None, method: str = "GET"):
    return SecureTransport(
        resolver=FakeResolver(), connector=FakeConnector([FakeSocket(response)])
    ).fetch("https://example.com/", limits=limits, method=method)


def test_method_head_eof_body_and_missing_content_type() -> None:
    with pytest.raises(InvalidURLError):
        run_response(http_response(), method="POST")
    head = run_response(http_response(b"ignored"), method="HEAD")
    assert head.body == b"" and head.received_body_bytes == 0
    eof = run_response(
        http_response(
            b"to eof",
            headers=[("Content-Type", "text/plain")],
            add_length=False,
        )
    )
    assert eof.body == b"to eof"
    unknown = run_response(http_response(b"", headers=[("X-Test", "yes")]))
    assert unknown.content_type == "application/octet-stream"


def test_redirect_limit_and_invalid_target() -> None:
    first = FakeSocket(
        http_response(b"", status=302, headers=[("Location", "https://other.example/")])
    )
    second = FakeSocket(
        http_response(b"", status=302, headers=[("Location", "https://third.example/")]),
        peer="1.1.1.1",
    )
    resolver = FakeResolver(
        {
            "example.com": (PUBLIC_IP,),
            "other.example": ("1.1.1.1",),
            "third.example": ("8.8.8.8",),
        }
    )
    with pytest.raises(UnsafeRedirectError, match="limit"):
        SecureTransport(resolver=resolver, connector=FakeConnector([first, second])).fetch(
            "https://example.com/", limits=replace(FetchLimits(), max_redirects=1)
        )
    invalid = FakeSocket(
        http_response(b"", status=302, headers=[("Location", "https://bad host/")])
    )
    with pytest.raises(UnsafeRedirectError, match="invalid"):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([invalid])).fetch(
            "https://example.com/"
        )


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (b"NOPE\r\n\r\n", NetworkError),
        (b"HTTP/1.1 200 OK\r\n folded\r\n\r\n", NetworkError),
        (b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n", NetworkError),
        (b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n", NetworkError),
        (b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n", NetworkError),
        (b"HTTP/1.1 200 OK\r\nContent-Length: " + b"9" * 5_000 + b"\r\n\r\n", BodyLimitError),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: compress\r\n\r\n", UnsupportedMediaType),
        (b"HTTP/1.1 200 OK\r\n\r\nabc", None),
    ],
)
def test_response_parser_edge_cases(response: bytes, error: type[Exception] | None) -> None:
    if error is None:
        assert run_response(response).body == b"abc"
    else:
        with pytest.raises(error):
            run_response(response)


def test_too_many_headers_and_short_body() -> None:
    response = http_response(b"", headers=[("A", "1"), ("B", "2")])
    with pytest.raises(HeaderLimitError, match="too many"):
        run_response(response, limits=replace(FetchLimits(), max_header_count=1))
    with pytest.raises(NetworkError, match="ended early"):
        run_response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx")


@pytest.mark.parametrize(
    "body",
    [
        b"zz\r\n",
        b"1\r\naXX0\r\n\r\n",
        b"0\r\nnot-a-trailer\r\n\r\n",
        b"0\r\nBad Name: value\r\n\r\n",
        b"0\r\nX-Test: bad\x00value\r\n\r\n",
    ],
)
def test_malformed_chunking_is_denied(body: bytes) -> None:
    response = http_response(
        body,
        headers=[("Transfer-Encoding", "chunked")],
        add_length=False,
    )
    with pytest.raises((NetworkError, HeaderLimitError)):
        run_response(response)


def test_chunk_and_identity_decoded_limits() -> None:
    chunked = http_response(
        b"5\r\nhello\r\n0\r\n\r\n",
        headers=[("Transfer-Encoding", "chunked")],
        add_length=False,
    )
    limits = replace(FetchLimits(), max_raw_body_bytes=4, max_decoded_body_bytes=4)
    with pytest.raises(BodyLimitError):
        run_response(chunked, limits=limits)


def test_zlib_and_raw_deflate_are_supported() -> None:
    value = b"deflated"
    wrapped = zlib.compress(value)
    response = http_response(wrapped, headers=[("Content-Encoding", "deflate")])
    assert run_response(response).body == value
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw = compressor.compress(value) + compressor.flush()
    response = http_response(raw, headers=[("Content-Encoding", "deflate")])
    assert run_response(response).body == value


def test_incomplete_compression_is_denied() -> None:
    response = http_response(b"not gzip", headers=[("Content-Encoding", "gzip")])
    with pytest.raises(ExtractionError):
        run_response(response)


def test_unverifiable_peer_is_denied() -> None:
    sock = FakeSocket(http_response())
    sock.getpeername = lambda: ()  # type: ignore[method-assign]
    with pytest.raises(TransportSecurityUnavailable):
        SecureTransport(resolver=FakeResolver(), connector=FakeConnector([sock])).fetch(
            "https://example.com/"
        )


def test_default_connector_http_and_tls(monkeypatch) -> None:
    class DirectSocket(FakeSocket):
        def __init__(self) -> None:
            super().__init__(b"")
            self.endpoints = []

        def connect(self, endpoint) -> None:
            self.endpoints.append(endpoint)

    http_raw = DirectSocket()
    tls_raw = DirectSocket()
    sockets = iter([http_raw, tls_raw])
    families = []

    def make_socket(family, kind):
        families.append((family, kind))
        return next(sockets)

    monkeypatch.setattr(transport_module.socket, "socket", make_socket)
    connector = DefaultConnector()
    deadline = time.monotonic() + 10
    assert (
        connector.connect(
            normalize_url("http://example.com/"),
            PUBLIC_IP,
            transport_module.StrictPolicy(),
            FetchLimits(),
            deadline,
        )
        is http_raw
    )
    assert http_raw.endpoints == [(PUBLIC_IP, 80)]

    class FakeContext:
        minimum_version = None

        def set_alpn_protocols(self, protocols):
            assert protocols == ["http/1.1"]

        def wrap_socket(self, stream, *, server_hostname, suppress_ragged_eofs):
            assert server_hostname == "example.com"
            assert suppress_ragged_eofs is False
            return stream

    monkeypatch.setattr(transport_module, "_create_ssl_context", lambda policy: FakeContext())
    assert (
        connector.connect(
            normalize_url("https://example.com/"),
            PUBLIC_IP,
            transport_module.StrictPolicy(),
            FetchLimits(),
            deadline,
        )
        is tls_raw
    )
    assert tls_raw.endpoints == [(PUBLIC_IP, 443)]
    assert families == [
        (socket.AF_INET, socket.SOCK_STREAM),
        (socket.AF_INET, socket.SOCK_STREAM),
    ]


def test_default_connector_uses_numeric_ipv6_endpoint(monkeypatch) -> None:
    class DirectSocket(FakeSocket):
        def __init__(self) -> None:
            super().__init__(b"")
            self.endpoint = None

        def connect(self, endpoint) -> None:
            self.endpoint = endpoint

    raw = DirectSocket()
    created = []

    def make_socket(family, kind):
        created.append((family, kind))
        return raw

    monkeypatch.setattr(transport_module.socket, "socket", make_socket)
    result = DefaultConnector().connect(
        normalize_url("http://[2606:4700:4700::1111]/"),
        "2606:4700:4700::1111",
        transport_module.StrictPolicy(),
        FetchLimits(),
        time.monotonic() + 10,
    )
    assert result is raw
    assert created == [(socket.AF_INET6, socket.SOCK_STREAM)]
    assert raw.endpoint == ("2606:4700:4700::1111", 80, 0, 0)


def test_tls_context_uses_explicit_os_store_not_ca_environment(monkeypatch, tmp_path) -> None:
    loaded = {}

    class Context:
        check_hostname = False
        verify_mode = None
        minimum_version = None

        def load_verify_locations(self, **kwargs):
            loaded.update(kwargs)

        def set_alpn_protocols(self, protocols):
            loaded["alpn"] = protocols

    context = Context()
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "attacker.pem"))
    monkeypatch.setattr(transport_module.ssl, "SSLContext", lambda protocol: context)
    monkeypatch.setattr(
        transport_module.ssl,
        "enum_certificates",
        lambda store: (
            [
                (
                    b"certificate",
                    "x509_asn",
                    frozenset({"1.3.6.1.5.5.7.3.1"}),
                )
            ]
            if store == "ROOT"
            else []
        ),
        raising=False,
    )
    monkeypatch.setattr(
        transport_module.ssl,
        "DER_cert_to_PEM_cert",
        lambda certificate: "PEM",
    )
    result = transport_module._create_ssl_context(transport_module.StrictPolicy())
    assert result is context
    assert loaded["cadata"] == "PEM"
    assert "cafile" not in loaded
    assert loaded["alpn"] == ["http/1.1"]


def test_tls_context_custom_ca_and_missing_store(monkeypatch, tmp_path) -> None:
    loaded = {}

    class Context:
        check_hostname = False
        verify_mode = None
        minimum_version = None

        def load_verify_locations(self, **kwargs):
            loaded.update(kwargs)

        def set_alpn_protocols(self, protocols):
            pass

    context = Context()
    monkeypatch.setattr(transport_module.ssl, "SSLContext", lambda protocol: context)
    ca_file = tmp_path / "ca.pem"
    result = transport_module._create_ssl_context(transport_module.StrictPolicy(ca_file=ca_file))
    assert result is context
    assert loaded["cafile"] == str(ca_file)

    monkeypatch.setattr(transport_module.ssl, "enum_certificates", lambda store: [], raising=False)
    with pytest.raises(TransportSecurityUnavailable, match="CA trust"):
        transport_module._create_ssl_context(transport_module.StrictPolicy())


@pytest.mark.parametrize(
    ("failure", "expected"),
    [(builtins.TimeoutError(), TimeoutError), (OSError(), NetworkError)],
)
def test_default_connector_maps_tcp_errors(monkeypatch, failure, expected) -> None:
    class FailingSocket(FakeSocket):
        def connect(self, endpoint) -> None:
            raise failure

    raw = FailingSocket(b"")
    monkeypatch.setattr(transport_module.socket, "socket", lambda *args: raw)
    with pytest.raises(expected):
        DefaultConnector().connect(
            normalize_url("http://example.com/"),
            PUBLIC_IP,
            transport_module.StrictPolicy(),
            FetchLimits(),
            time.monotonic() + 10,
        )
    assert raw.closed


def test_default_connector_rejects_non_numeric_pinned_address(monkeypatch) -> None:
    def unexpected_socket(*args):
        raise AssertionError("socket must not be created")

    monkeypatch.setattr(transport_module.socket, "socket", unexpected_socket)
    with pytest.raises(TransportSecurityUnavailable, match="numeric"):
        DefaultConnector().connect(
            normalize_url("http://example.com/"),
            "not-an-ip",
            transport_module.StrictPolicy(),
            FetchLimits(),
            time.monotonic() + 10,
        )


def test_default_connector_maps_tls_handshake_eof_and_closes_socket(monkeypatch) -> None:
    class DirectSocket(FakeSocket):
        def connect(self, endpoint) -> None:
            pass

    class RaggedContext:
        def wrap_socket(self, stream, *, server_hostname, suppress_ragged_eofs):
            assert server_hostname == "example.com"
            assert suppress_ragged_eofs is False
            raise ssl.SSLEOFError("unexpected EOF")

    raw = DirectSocket(b"")
    monkeypatch.setattr(transport_module.socket, "socket", lambda *args: raw)
    monkeypatch.setattr(transport_module, "_create_ssl_context", lambda policy: RaggedContext())
    with pytest.raises(TLSError, match="TLS handshake"):
        DefaultConnector().connect(
            normalize_url("https://example.com/"),
            PUBLIC_IP,
            transport_module.StrictPolicy(),
            FetchLimits(),
            time.monotonic() + 10,
        )
    assert raw.closed


def test_system_resolver_success_failure_and_timeout(monkeypatch) -> None:
    monkeypatch.setattr(
        resolver_module.socket,
        "getaddrinfo",
        lambda *args: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", (PUBLIC_IP, 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", (PUBLIC_IP, 443)),
        ],
    )
    assert SystemResolver().resolve("example.com", 443, 1) == (PUBLIC_IP,)

    def fail(*args):
        raise socket.gaierror

    monkeypatch.setattr(resolver_module.socket, "getaddrinfo", fail)
    with pytest.raises(ResolutionError):
        SystemResolver().resolve("example.com", 443, 1)


def test_resolver_timeout_retains_capacity_until_lookup_finishes(monkeypatch) -> None:
    callbacks = []

    class RunningFuture:
        def add_done_callback(self, callback):
            callbacks.append(callback)

        def result(self, timeout):
            raise resolver_module.FutureTimeout

        def cancel(self):
            return False

    class Executor:
        def __init__(self) -> None:
            self.submissions = 0

        def submit(self, *args):
            self.submissions += 1
            return RunningFuture()

    executor = Executor()
    monkeypatch.setattr(resolver_module, "_EXECUTOR", executor)
    monkeypatch.setattr(resolver_module, "_CAPACITY", threading.BoundedSemaphore(1))

    with pytest.raises(TimeoutError, match="DNS"):
        SystemResolver().resolve("first.example", 443, 0.01)
    with pytest.raises(TimeoutError, match="DNS"):
        SystemResolver().resolve("second.example", 443, 0.01)
    assert executor.submissions == 1

    callbacks[0](None)
    with pytest.raises(TimeoutError, match="DNS"):
        SystemResolver().resolve("third.example", 443, 0.01)
    assert executor.submissions == 2


@pytest.mark.asyncio
async def test_async_cancellation_does_not_release_a_running_resolver_slot(monkeypatch) -> None:
    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    calls = 0

    def blocking_getaddrinfo(*args):
        nonlocal calls
        calls += 1
        started.set()
        release.wait()
        finished.set()
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (PUBLIC_IP, 443))]

    executor = resolver_module.ThreadPoolExecutor(max_workers=1)
    monkeypatch.setattr(resolver_module, "_EXECUTOR", executor)
    monkeypatch.setattr(resolver_module, "_CAPACITY", threading.BoundedSemaphore(1))
    monkeypatch.setattr(resolver_module.socket, "getaddrinfo", blocking_getaddrinfo)
    resolver = SystemResolver()
    task = asyncio.create_task(asyncio.to_thread(resolver.resolve, "first.example", 443, 1.0))
    try:
        assert await asyncio.to_thread(started.wait, 1.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with pytest.raises(TimeoutError, match="DNS"):
            await asyncio.to_thread(resolver.resolve, "second.example", 443, 0.01)
        assert calls == 1
        release.set()
        assert await asyncio.to_thread(finished.wait, 1.0)
        assert await asyncio.to_thread(resolver.resolve, "third.example", 443, 1.0) == (PUBLIC_IP,)
        assert calls == 2
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)
