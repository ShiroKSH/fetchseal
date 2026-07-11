"""Synchronous FetchSeal client."""

from __future__ import annotations

from pathlib import Path
from types import TracebackType

from .artifact import build_artifact
from .cache import CacheStore
from .errors import HTTPStatusError, PolicyDeniedError
from .limits import FetchLimits
from .models import ContextArtifact
from .policy import StrictPolicy
from .resolver import Resolver, SystemResolver
from .transport import Connector, SecureTransport
from .url import normalize_url, redact_url


class Client:
    def __init__(
        self,
        *,
        policy: StrictPolicy | None = None,
        limits: FetchLimits | None = None,
        resolver: Resolver | None = None,
        connector: Connector | None = None,
        cache_dir: str | Path | None = None,
    ) -> None:
        self.policy = StrictPolicy() if policy is None else policy
        self.limits = FetchLimits() if limits is None else limits
        self.resolver = SystemResolver() if resolver is None else resolver
        self.transport = SecureTransport(resolver=self.resolver, connector=connector)
        self.cache = CacheStore(cache_dir)
        self._closed = False

    def __enter__(self) -> Client:
        self._ensure_open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._closed = True

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        record: bool = False,
        fail_on_http_error: bool = False,
        metadata_only: bool = False,
    ) -> ContextArtifact:
        self._ensure_open()
        response = self.transport.fetch(url, method=method, policy=self.policy, limits=self.limits)
        if fail_on_http_error and response.status_code >= 400:
            raise HTTPStatusError(
                "HTTP response status is an error",
                context={"status_code": response.status_code},
            )
        artifact = build_artifact(
            response,
            method=method.upper(),
            policy_name=self.policy.name,
            limits=self.limits,
            metadata_only=metadata_only,
        )
        if record:
            self.cache.record(artifact, response.body)
        return artifact

    def inspect(self, url: str) -> dict[str, object]:
        self._ensure_open()
        normalized = normalize_url(url)
        base = {
            "normalized_url": redact_url(normalized.normalized),
            "host": normalized.host,
            "port": normalized.port,
            "dns_answers": [],
            "selected_ip": None,
            "allowed": False,
            "reasons": [],
            "warnings": ["DNS is unauthenticated; inspect performs no HTTP request"],
        }
        try:
            decisions = list(self.policy.validate_url(normalized))
        except PolicyDeniedError as exc:
            base["reasons"] = [exc.safe_message]
            return base
        addresses = self.resolver.resolve(normalized.host, normalized.port, self.limits.dns_timeout)
        classifications = []
        all_allowed = True
        for address in addresses:
            allowed, reason = self.policy.classify_ip(address)
            all_allowed &= allowed
            classifications.append(
                {
                    "address": address if allowed else "<denied>",
                    "allowed": allowed,
                    "classification": reason,
                }
            )
        base["dns_answers"] = classifications
        if all_allowed:
            selected, address_decisions = self.policy.validate_addresses(addresses)
            decisions.extend(address_decisions)
            base["selected_ip"] = selected
            base["allowed"] = True
        else:
            base["reasons"] = ["one or more DNS answers are denied"]
        base["policy_decisions"] = [decision.to_dict() for decision in decisions]
        return base

    def replay(self, capture_id: str) -> ContextArtifact:
        self._ensure_open()
        return self.cache.replay(capture_id)

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("client is closed")
