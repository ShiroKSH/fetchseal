from __future__ import annotations

import asyncio
import builtins
import io
import socket
import ssl
import threading
import time
import zlib
from dataclasses import replace

import pytest
from conftest import PUBLIC_IP, FakeConnector, FakeResolver, FakeSocket, http_response

import fetchseal._resolver_worker as resolver_worker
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
        (b"HTTP/1.1 200 OK\r\nContent-Length: \xb2\r\n\r\n", NetworkError),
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


def test_chunk_count_limit_accepts_boundary_and_rejects_next_chunk() -> None:
    limits = replace(FetchLimits(), max_chunk_count=2)
    accepted = http_response(
        b"1;part=first\r\na\r\n1;part=second\r\nb\r\n0;complete=yes\r\nX-Trace: ok\r\n\r\n",
        headers=[("Transfer-Encoding", "chunked")],
        add_length=False,
    )
    assert run_response(accepted, limits=limits).body == b"ab"

    rejected = http_response(
        b"1;part=first\r\na\r\n1;part=second\r\nb\r\n1;part=third\r\nc\r\n0\r\n\r\n",
        headers=[("Transfer-Encoding", "chunked")],
        add_length=False,
    )
    with pytest.raises(BodyLimitError, match="too many chunks"):
        run_response(rejected, limits=limits)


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


def test_system_resolver_worker_success_failure_and_malformed_output(monkeypatch) -> None:
    completed = resolver_module.subprocess.CompletedProcess(
        resolver_module._WORKER_COMMAND,
        0,
        b'{"addresses":["93.184.216.34","93.184.216.34"]}',
    )

    def succeed(*args, **kwargs):
        assert resolver_module.json.loads(kwargs["input"]) == {
            "host": "example.com",
            "port": 443,
        }
        return completed

    monkeypatch.setattr(resolver_module.subprocess, "run", succeed)
    assert SystemResolver().resolve("example.com", 443, 1) == (PUBLIC_IP,)

    for response in (
        resolver_module.subprocess.CompletedProcess(resolver_module._WORKER_COMMAND, 2, b""),
        resolver_module.subprocess.CompletedProcess(
            resolver_module._WORKER_COMMAND, 0, b'{"addresses":[]}'
        ),
        resolver_module.subprocess.CompletedProcess(
            resolver_module._WORKER_COMMAND, 0, b"not-json"
        ),
        resolver_module.subprocess.CompletedProcess(
            resolver_module._WORKER_COMMAND,
            0,
            b"x" * (resolver_module._MAX_WORKER_RESPONSE_BYTES + 1),
        ),
    ):
        monkeypatch.setattr(
            resolver_module.subprocess,
            "run",
            lambda *args, response=response, **kwargs: response,
        )
        with pytest.raises(ResolutionError):
            SystemResolver().resolve("example.com", 443, 1)

    def unavailable(*args, **kwargs):
        raise OSError("worker could not start")

    monkeypatch.setattr(resolver_module.subprocess, "run", unavailable)
    with pytest.raises(ResolutionError, match="unavailable"):
        SystemResolver().resolve("example.com", 443, 1)
    monkeypatch.setattr(resolver_module.subprocess, "run", succeed)
    assert SystemResolver().resolve("example.com", 443, 1) == (PUBLIC_IP,)


def test_resolver_worker_protocol_success(monkeypatch) -> None:
    class Stream:
        def __init__(self, value: bytes = b"") -> None:
            self.buffer = io.BytesIO(value)

    stdin = Stream(b'{"host":"example.com","port":443}')
    stdout = Stream()
    monkeypatch.setattr(resolver_worker.sys, "stdin", stdin)
    monkeypatch.setattr(resolver_worker.sys, "stdout", stdout)
    monkeypatch.setattr(
        resolver_worker.socket,
        "getaddrinfo",
        lambda *args: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", (PUBLIC_IP, 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", (PUBLIC_IP, 443)),
        ],
    )

    assert resolver_worker.main() == 0
    assert resolver_module.json.loads(stdout.buffer.getvalue()) == {"addresses": [PUBLIC_IP]}


@pytest.mark.parametrize(
    "raw_request",
    [
        b"not-json",
        b"[]",
        b'{"host":"example.com"}',
        b'{"host":"example.com","port":true}',
        b'{"host":"example.com","port":0}',
        b"x" * (resolver_worker._MAX_REQUEST_BYTES + 1),
    ],
)
def test_resolver_worker_rejects_malformed_requests(monkeypatch, raw_request: bytes) -> None:
    class Stream:
        def __init__(self, value: bytes = b"") -> None:
            self.buffer = io.BytesIO(value)

    monkeypatch.setattr(resolver_worker.sys, "stdin", Stream(raw_request))
    monkeypatch.setattr(resolver_worker.sys, "stdout", Stream())
    monkeypatch.setattr(
        resolver_worker.socket,
        "getaddrinfo",
        lambda *args: pytest.fail("invalid worker input must not reach getaddrinfo"),
    )
    assert resolver_worker.main() == 3


def test_resolver_worker_maps_lookup_failures_and_bounds_answers(monkeypatch) -> None:
    class Stream:
        def __init__(self, value: bytes = b"") -> None:
            self.buffer = io.BytesIO(value)

    request = b'{"host":"example.com","port":443}'

    def run_with(result) -> int:
        monkeypatch.setattr(resolver_worker.sys, "stdin", Stream(request))
        monkeypatch.setattr(resolver_worker.sys, "stdout", Stream())

        def getaddrinfo(*args):
            if isinstance(result, BaseException):
                raise result
            return result

        monkeypatch.setattr(resolver_worker.socket, "getaddrinfo", getaddrinfo)
        return resolver_worker.main()

    assert run_with(socket.gaierror()) == 2
    assert run_with([]) == 3
    too_many = [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", (f"192.0.2.{index}", 443))
        for index in range(resolver_worker._MAX_ADDRESSES + 1)
    ]
    assert run_with(too_many) == 3
    assert run_with([()]) == 3


def test_system_resolver_worker_resolves_localhost() -> None:
    assert SystemResolver().resolve("localhost", 80, 3)


def test_resolver_timeouts_kill_workers_and_release_all_capacity(monkeypatch) -> None:
    slow_command = (resolver_module.sys.executable, "-c", "import time; time.sleep(60)")
    quick_command = (
        resolver_module.sys.executable,
        "-c",
        'print(\'{"addresses":["93.184.216.34"]}\', end="")',
    )
    monkeypatch.setattr(resolver_module, "_CAPACITY", threading.BoundedSemaphore(4))
    monkeypatch.setattr(resolver_module, "_WORKER_COMMAND", slow_command)
    failures: list[BaseException] = []

    def resolve_slow(index: int) -> None:
        try:
            SystemResolver().resolve(f"slow-{index}.example", 443, 0.2)
        except BaseException as exc:
            failures.append(exc)

    threads = [threading.Thread(target=resolve_slow, args=(index,)) for index in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert all(not thread.is_alive() for thread in threads)
    assert len(failures) == 4
    assert all(isinstance(exc, TimeoutError) for exc in failures)
    monkeypatch.setattr(resolver_module, "_WORKER_COMMAND", quick_command)
    assert SystemResolver().resolve("recovered.example", 443, 3) == (PUBLIC_IP,)


@pytest.mark.asyncio
async def test_async_cancellation_releases_capacity_after_worker_teardown(monkeypatch) -> None:
    started = threading.Event()
    release = threading.Event()
    worker_done = threading.Event()

    def controlled_run(*args, **kwargs):
        started.set()
        release.wait()
        raise resolver_module.subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    def resolve_first() -> None:
        try:
            resolver.resolve("first.example", 443, 1.0)
        except TimeoutError:
            pass
        finally:
            worker_done.set()

    monkeypatch.setattr(resolver_module, "_CAPACITY", threading.BoundedSemaphore(1))
    monkeypatch.setattr(resolver_module.subprocess, "run", controlled_run)
    resolver = SystemResolver()
    task = asyncio.create_task(asyncio.to_thread(resolve_first))
    try:
        assert await asyncio.to_thread(started.wait, 1.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with pytest.raises(TimeoutError, match="DNS"):
            await asyncio.to_thread(resolver.resolve, "second.example", 443, 0.01)
        release.set()
        assert await asyncio.to_thread(worker_done.wait, 1.0)
        completed = resolver_module.subprocess.CompletedProcess(
            resolver_module._WORKER_COMMAND,
            0,
            b'{"addresses":["93.184.216.34"]}',
        )
        monkeypatch.setattr(
            resolver_module.subprocess,
            "run",
            lambda *args, **kwargs: completed,
        )
        assert await asyncio.to_thread(resolver.resolve, "third.example", 443, 1.0) == (PUBLIC_IP,)
    finally:
        release.set()
