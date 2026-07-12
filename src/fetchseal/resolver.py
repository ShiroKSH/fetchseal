"""Injectable DNS resolution with a bounded caller-facing deadline."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from threading import BoundedSemaphore
from typing import Protocol

from .errors import ResolutionError, TimeoutError

_MAX_CONCURRENT_LOOKUPS = 4
_MAX_ADDRESSES = 1_024
_MAX_WORKER_RESPONSE_BYTES = 64 * 1024
_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_WORKER_COMMAND = (
    sys.executable,
    "-I",
    str(Path(__file__).with_name("_resolver_worker.py")),
)
_CAPACITY = BoundedSemaphore(_MAX_CONCURRENT_LOOKUPS)


class Resolver(Protocol):
    def resolve(self, host: str, port: int, timeout: float) -> tuple[str, ...]: ...


class SystemResolver:
    def resolve(self, host: str, port: int, timeout: float) -> tuple[str, ...]:
        deadline = time.monotonic() + timeout
        capacity = _CAPACITY
        if not capacity.acquire(timeout=max(timeout, 0.0)):
            raise TimeoutError("DNS resolution timed out")
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("DNS resolution timed out")
            request = json.dumps(
                {"host": host, "port": port},
                ensure_ascii=True,
                separators=(",", ":"),
            ).encode("ascii")
            try:
                completed = subprocess.run(
                    _WORKER_COMMAND,
                    input=request,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    timeout=remaining,
                    creationflags=_CREATE_NO_WINDOW,
                )
            except subprocess.TimeoutExpired as exc:
                raise TimeoutError("DNS resolution timed out") from exc
            except OSError as exc:
                raise ResolutionError("DNS resolver is unavailable") from exc
            if completed.returncode != 0:
                raise ResolutionError("DNS resolution failed")
            if len(completed.stdout) > _MAX_WORKER_RESPONSE_BYTES:
                raise ResolutionError("DNS resolver returned too much data")
            return _parse_worker_response(completed.stdout)
        finally:
            capacity.release()


def _parse_worker_response(raw: bytes) -> tuple[str, ...]:
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ResolutionError("DNS resolver returned malformed data") from exc
    if not isinstance(payload, dict) or set(payload) != {"addresses"}:
        raise ResolutionError("DNS resolver returned malformed data")
    values = payload["addresses"]
    if (
        not isinstance(values, list)
        or not values
        or len(values) > _MAX_ADDRESSES
        or not all(isinstance(item, str) for item in values)
    ):
        raise ResolutionError("DNS resolver returned malformed data")
    addresses = tuple(dict.fromkeys(values))
    if not addresses:
        raise ResolutionError("DNS resolution returned no addresses")
    return addresses
