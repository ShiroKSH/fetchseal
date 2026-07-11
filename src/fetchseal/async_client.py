"""Async API with strict parity to the synchronous audited core."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import TracebackType

from .client import Client
from .limits import FetchLimits
from .models import ContextArtifact
from .policy import StrictPolicy
from .resolver import Resolver
from .transport import Connector


class AsyncClient:
    def __init__(
        self,
        *,
        policy: StrictPolicy | None = None,
        limits: FetchLimits | None = None,
        resolver: Resolver | None = None,
        connector: Connector | None = None,
        cache_dir: str | Path | None = None,
    ) -> None:
        self._client = Client(
            policy=policy,
            limits=limits,
            resolver=resolver,
            connector=connector,
            cache_dir=cache_dir,
        )

    async def __aenter__(self) -> AsyncClient:
        self._client._ensure_open()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    async def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        record: bool = False,
        fail_on_http_error: bool = False,
        metadata_only: bool = False,
    ) -> ContextArtifact:
        return await asyncio.to_thread(
            self._client.fetch,
            url,
            method=method,
            record=record,
            fail_on_http_error=fail_on_http_error,
            metadata_only=metadata_only,
        )

    async def inspect(self, url: str) -> dict[str, object]:
        return await asyncio.to_thread(self._client.inspect, url)

    async def replay(self, capture_id: str) -> ContextArtifact:
        return await asyncio.to_thread(self._client.replay, capture_id)
