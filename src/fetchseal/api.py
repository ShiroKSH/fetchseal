"""Convenient one-shot FetchSeal functions."""

from __future__ import annotations

from .async_client import AsyncClient
from .client import Client
from .limits import FetchLimits
from .models import ContextArtifact
from .policy import StrictPolicy


def fetch(
    url: str,
    *,
    policy: StrictPolicy | None = None,
    limits: FetchLimits | None = None,
    record: bool = False,
) -> ContextArtifact:
    with Client(policy=policy, limits=limits) as client:
        return client.fetch(url, record=record)


async def async_fetch(
    url: str,
    *,
    policy: StrictPolicy | None = None,
    limits: FetchLimits | None = None,
    record: bool = False,
) -> ContextArtifact:
    async with AsyncClient(policy=policy, limits=limits) as client:
        return await client.fetch(url, record=record)
