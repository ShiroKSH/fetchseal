"""Strict, bounded HTTP/1.1 response parsing and content decoding."""

from __future__ import annotations

import re
import time
import zlib
from dataclasses import dataclass
from typing import Protocol

from .errors import (
    BodyLimitError,
    DecompressionLimitError,
    ExtractionError,
    HeaderLimitError,
    NetworkError,
    TimeoutError,
    UnsupportedMediaType,
)
from .limits import FetchLimits

_STATUS_RE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: ([\x20-\x7e\x80-\xff]*))?\Z")
_HEADER_NAME_RE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_NO_BODY_STATUSES = {204, 304}


class _ReadableSocket(Protocol):
    def settimeout(self, value: float | None) -> None: ...

    def recv(self, size: int) -> bytes: ...


@dataclass(frozen=True, slots=True)
class HTTP11Response:
    status_code: int
    reason_phrase: str
    headers: tuple[tuple[str, str], ...]
    raw_body: bytes
    decoded_body: bytes


def read_response(
    stream: _ReadableSocket,
    method: str,
    limits: FetchLimits,
    deadline: float,
) -> HTTP11Response:
    reader = _SocketReader(stream, limits, deadline)
    remaining_header_bytes = limits.max_response_header_bytes
    remaining_header_count = limits.max_header_count
    informational_responses = 0
    while True:
        status, reason, headers, header_bytes, header_count = _read_head(
            reader,
            remaining_header_bytes,
            remaining_header_count,
        )
        remaining_header_bytes -= header_bytes
        remaining_header_count -= header_count
        if status >= 200:
            break
        if status == 101:
            raise NetworkError("HTTP protocol switching is unsupported")
        informational_responses += 1
        if informational_responses > limits.max_informational_responses:
            raise HeaderLimitError("HTTP response has too many informational responses")
    has_body = method != "HEAD" and status not in _NO_BODY_STATUSES
    if not has_body:
        raw_body = b""
        decoded_body = b""
    else:
        raw_body = _read_body(reader, headers, limits)
        decoded_body = _decode_body(raw_body, header_value(headers, "content-encoding"), limits)
    return HTTP11Response(status, reason, headers, raw_body, decoded_body)


def canonical_selected_headers(
    headers: tuple[tuple[str, str], ...], selected_names: frozenset[str] | set[str]
) -> tuple[tuple[str, str], ...]:
    grouped: dict[str, list[str]] = {}
    for name, value in headers:
        if name in selected_names:
            grouped.setdefault(name, []).append(value)
    return tuple((name, ", ".join(grouped[name])) for name in sorted(grouped))


def header_value(headers: tuple[tuple[str, str], ...], name: str) -> str | None:
    values = [value for key, value in headers if key == name]
    if not values:
        return None
    if name == "content-length" and len(set(values)) != 1:
        raise NetworkError("conflicting Content-Length headers are denied")
    return ", ".join(values) if name != "content-length" else values[0]


def content_length(headers: tuple[tuple[str, str], ...]) -> int | None:
    value = header_value(headers, "content-length")
    if value is None:
        return None
    if not value.isascii() or not value.isdigit():
        raise NetworkError("Content-Length is malformed")
    if len(value) > 20:
        raise BodyLimitError("declared response body exceeds the supported range")
    return int(value)


def media_type(content_type: str | None) -> str:
    if content_type is None:
        return "application/octet-stream"
    return content_type.split(";", 1)[0].strip().lower()


class _SocketReader:
    def __init__(self, stream: _ReadableSocket, limits: FetchLimits, deadline: float) -> None:
        self.stream = stream
        self.limits = limits
        self.deadline = deadline
        self.buffer = bytearray()
        self.first_read = True

    def _recv(self) -> bytes:
        remaining = _remaining(self.deadline)
        timeout = min(self.limits.first_byte_timeout, remaining) if self.first_read else remaining
        self.first_read = False
        self.stream.settimeout(timeout)
        return self.stream.recv(16 * 1024)

    def readline(self, limit: int) -> bytes:
        while True:
            marker = self.buffer.find(b"\r\n")
            if marker >= 0:
                if marker + 2 > limit:
                    raise HeaderLimitError("HTTP header line exceeds the limit")
                line = bytes(self.buffer[:marker])
                del self.buffer[: marker + 2]
                return line
            if len(self.buffer) >= limit:
                raise HeaderLimitError("HTTP header line exceeds the limit")
            chunk = self._recv()
            if not chunk:
                raise NetworkError("HTTP response ended before headers completed")
            self.buffer.extend(chunk)

    def read_exact(self, length: int) -> bytes:
        while len(self.buffer) < length:
            chunk = self._recv()
            if not chunk:
                raise NetworkError("HTTP response body ended early")
            self.buffer.extend(chunk)
        result = bytes(self.buffer[:length])
        del self.buffer[:length]
        return result

    def read_to_eof(self, limit: int) -> bytes:
        result = bytearray(self.buffer)
        self.buffer.clear()
        if len(result) > limit:
            raise BodyLimitError("raw response body exceeds the limit")
        while True:
            chunk = self._recv()
            if not chunk:
                return bytes(result)
            result.extend(chunk)
            if len(result) > limit:
                raise BodyLimitError("raw response body exceeds the limit")


def _read_head(
    reader: _SocketReader,
    byte_limit: int,
    header_limit: int,
) -> tuple[int, str, tuple[tuple[str, str], ...], int, int]:
    total = 0
    if byte_limit <= 0:
        raise HeaderLimitError("HTTP response headers exceed the byte limit")
    status_line = reader.readline(min(8_192, byte_limit))
    total += len(status_line) + 2
    match = _STATUS_RE.fullmatch(status_line)
    if match is None:
        raise NetworkError("HTTP status line is malformed")
    status = int(match.group(1))
    reason = (match.group(2) or b"").decode("iso-8859-1")
    headers: list[tuple[str, str]] = []
    while True:
        remaining = byte_limit - total
        if remaining <= 0:
            raise HeaderLimitError("HTTP response headers exceed the byte limit")
        line = reader.readline(remaining)
        total += len(line) + 2
        if not line:
            break
        if len(headers) >= header_limit:
            raise HeaderLimitError("HTTP response has too many headers")
        headers.append(_parse_header_line(line))
    return status, reason, tuple(headers), total, len(headers)


def _read_body(
    reader: _SocketReader,
    headers: tuple[tuple[str, str], ...],
    limits: FetchLimits,
) -> bytes:
    transfer = header_value(headers, "transfer-encoding")
    declared_length = content_length(headers)
    if transfer is not None and declared_length is not None:
        raise NetworkError("ambiguous HTTP response framing is denied")
    if transfer is not None:
        if transfer.lower().strip() != "chunked":
            raise UnsupportedMediaType("unsupported HTTP transfer encoding")
        return _read_chunked(reader, limits)
    if declared_length is not None:
        if declared_length > limits.max_raw_body_bytes:
            raise BodyLimitError("declared response body exceeds the limit")
        return reader.read_exact(declared_length)
    return reader.read_to_eof(limits.max_raw_body_bytes)


def _read_chunked(reader: _SocketReader, limits: FetchLimits) -> bytes:
    result = bytearray()
    trailer_bytes = 0
    trailers = 0
    chunks = 0
    while True:
        line = reader.readline(1_024)
        raw_size = line.split(b";", 1)[0].strip()
        if not raw_size or not re.fullmatch(rb"[0-9A-Fa-f]+", raw_size):
            raise NetworkError("chunked response has an invalid chunk size")
        size = int(raw_size, 16)
        if size == 0:
            while True:
                trailer = reader.readline(limits.max_response_header_bytes - trailer_bytes)
                trailer_bytes += len(trailer) + 2
                if not trailer:
                    return bytes(result)
                trailers += 1
                if trailers > limits.max_header_count or b":" not in trailer:
                    raise HeaderLimitError("HTTP trailers exceed their limit")
                _parse_header_line(trailer)
        chunks += 1
        if chunks > limits.max_chunk_count:
            raise BodyLimitError("chunked response has too many chunks")
        if len(result) + size > limits.max_raw_body_bytes:
            raise BodyLimitError("chunked response body exceeds the limit")
        result.extend(reader.read_exact(size))
        if reader.read_exact(2) != b"\r\n":
            raise NetworkError("chunked response delimiter is malformed")


def _decode_body(raw: bytes, encoding: str | None, limits: FetchLimits) -> bytes:
    normalized = (encoding or "identity").strip().lower()
    if normalized in {"", "identity"}:
        if len(raw) > limits.max_decoded_body_bytes:
            raise BodyLimitError("decoded response body exceeds the limit")
        return raw
    if normalized == "gzip":
        try:
            return _inflate(raw, 16 + zlib.MAX_WBITS, limits)
        except zlib.error as exc:
            raise ExtractionError("gzip response decoding failed") from exc
    if normalized == "deflate":
        try:
            return _inflate(raw, zlib.MAX_WBITS, limits)
        except zlib.error:
            try:
                return _inflate(raw, -zlib.MAX_WBITS, limits)
            except zlib.error as exc:
                raise ExtractionError("deflate response decoding failed") from exc
    raise UnsupportedMediaType("unsupported HTTP content encoding")


def _parse_header_line(line: bytes) -> tuple[str, str]:
    if line[:1] in {b" ", b"\t"} or b":" not in line:
        raise NetworkError("obsolete or malformed HTTP header is denied")
    raw_name, raw_value = line.split(b":", 1)
    if _HEADER_NAME_RE.fullmatch(raw_name) is None:
        raise NetworkError("HTTP header name is malformed")
    value = raw_value.strip(b" \t")
    if any(byte < 32 and byte != 9 for byte in value) or 127 in value:
        raise NetworkError("HTTP header value contains control characters")
    return raw_name.decode("ascii").lower(), value.decode("iso-8859-1")


def _inflate(raw: bytes, window_bits: int, limits: FetchLimits) -> bytes:
    decompressor = zlib.decompressobj(window_bits)
    result = bytearray()
    for offset in range(0, len(raw), 16 * 1024):
        remaining = limits.max_decoded_body_bytes - len(result)
        output = decompressor.decompress(raw[offset : offset + 16 * 1024], remaining + 1)
        result.extend(output)
        if decompressor.unused_data:
            raise ExtractionError("compressed response contains trailing data")
        _check_decoded_limits(len(result), len(raw), limits)
        if decompressor.unconsumed_tail:
            raise DecompressionLimitError("decoded response body exceeds the limit")
    remaining = limits.max_decoded_body_bytes - len(result)
    result.extend(decompressor.flush(remaining + 1))
    if decompressor.unused_data:
        raise ExtractionError("compressed response contains trailing data")
    _check_decoded_limits(len(result), len(raw), limits)
    if not decompressor.eof:
        raise zlib.error("compressed stream is incomplete")
    return bytes(result)


def _check_decoded_limits(decoded: int, raw: int, limits: FetchLimits) -> None:
    if decoded > limits.max_decoded_body_bytes:
        raise DecompressionLimitError("decoded response body exceeds the limit")
    if decoded > 0 and decoded / max(raw, 1) > limits.max_decompression_ratio:
        raise DecompressionLimitError("response decompression ratio exceeds the limit")


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("total fetch deadline exceeded")
    return remaining
