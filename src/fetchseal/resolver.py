"""Injectable DNS resolution with a bounded caller-facing deadline."""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from threading import BoundedSemaphore
from typing import Protocol

from .errors import ResolutionError, TimeoutError

_MAX_CONCURRENT_LOOKUPS = 4
_EXECUTOR = ThreadPoolExecutor(
    max_workers=_MAX_CONCURRENT_LOOKUPS,
    thread_name_prefix="fetchseal-dns",
)
_CAPACITY = BoundedSemaphore(_MAX_CONCURRENT_LOOKUPS)


class Resolver(Protocol):
    def resolve(self, host: str, port: int, timeout: float) -> tuple[str, ...]: ...


class SystemResolver:
    def resolve(self, host: str, port: int, timeout: float) -> tuple[str, ...]:
        deadline = time.monotonic() + timeout
        if not _CAPACITY.acquire(timeout=max(timeout, 0.0)):
            raise TimeoutError("DNS resolution timed out")
        try:
            future = _EXECUTOR.submit(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)
        except RuntimeError as exc:
            _CAPACITY.release()
            raise ResolutionError("DNS resolver is unavailable") from exc
        future.add_done_callback(lambda _: _CAPACITY.release())
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            future.cancel()
            raise TimeoutError("DNS resolution timed out")
        try:
            records = future.result(timeout=remaining)
        except FutureTimeout as exc:
            future.cancel()
            raise TimeoutError("DNS resolution timed out") from exc
        except socket.gaierror as exc:
            raise ResolutionError("DNS resolution failed") from exc
        addresses = tuple(dict.fromkeys(str(record[4][0]) for record in records))
        if not addresses:
            raise ResolutionError("DNS resolution returned no addresses")
        return addresses
