"""Opt-in content-addressed recording and offline replay."""

from __future__ import annotations

import json
import os
import re
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import Any

from .errors import CacheError, IntegrityError
from .limits import FetchLimits
from .models import ContextArtifact
from .serialization import canonical_json_bytes, check_json_nesting, sha256_hex

_CAPTURE_RE = re.compile(r"(?:sha256:)?([0-9a-f]{64})\Z")
CACHE_MAX_BODY_BYTES = FetchLimits().max_decoded_body_bytes
CACHE_MAX_MANIFEST_BYTES = 64 * 1024
_CACHE_MAX_JSON_NESTING = FetchLimits().max_json_nesting
# The model permits eight independent 2M-character aggregates. This covers their
# worst-case UTF-8/JSON representation plus bounded collection structure.
CACHE_MAX_ARTIFACT_BYTES = 128 * 1024 * 1024


def default_cache_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "fetchseal"


class CacheStore:
    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else default_cache_dir()

    def record(self, artifact: ContextArtifact, body: bytes) -> Path:
        artifact.verify()
        _ensure_size(body, CACHE_MAX_BODY_BYTES, "recorded body")
        if sha256_hex(body) != artifact.provenance.body_sha256:
            raise IntegrityError("recorded body does not match artifact content identifier")
        capture = _capture_hex(artifact.capture_id)
        directory = self.root / "captures" / capture
        try:
            artifact_bytes = artifact.canonical_json()
            _ensure_size(artifact_bytes, CACHE_MAX_ARTIFACT_BYTES, "recorded artifact")
            manifest = {
                "schema_version": "1",
                "capture_id": artifact.capture_id,
                "content_id": artifact.content_id,
                "artifact_sha256": sha256_hex(artifact_bytes),
                "body_sha256": sha256_hex(body),
            }
            manifest_bytes = canonical_json_bytes(manifest)
            _ensure_size(manifest_bytes, CACHE_MAX_MANIFEST_BYTES, "recorded manifest")
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            with suppress(OSError):
                directory.chmod(0o700)
            _atomic_write(directory / "artifact.json", artifact_bytes)
            _atomic_write(directory / "body.bin", body)
            _atomic_write(directory / "manifest.json", manifest_bytes)
            recorded_artifact, recorded_body = self._load_verified_capture(artifact.capture_id)
            if recorded_artifact != artifact or recorded_body != body:
                raise CacheError("capture verification after recording failed")
        except (OSError, ValueError) as exc:
            raise CacheError("capture recording failed") from exc
        return directory

    def replay(self, capture_id: str) -> ContextArtifact:
        artifact, _ = self._load_verified_capture(capture_id)
        return artifact

    def body(self, capture_id: str) -> bytes:
        _, body = self._load_verified_capture(capture_id)
        return body

    def _load_verified_capture(self, capture_id: str) -> tuple[ContextArtifact, bytes]:
        capture = _capture_hex(capture_id)
        directory = self.root / "captures" / capture
        manifest_bytes = _read_limited(
            directory / "manifest.json", CACHE_MAX_MANIFEST_BYTES, "cached manifest"
        )
        artifact_bytes = _read_limited(
            directory / "artifact.json", CACHE_MAX_ARTIFACT_BYTES, "cached artifact"
        )
        body = _read_limited(directory / "body.bin", CACHE_MAX_BODY_BYTES, "cached body")
        try:
            manifest_text = manifest_bytes.decode("utf-8")
            artifact_text = artifact_bytes.decode("utf-8")
            check_json_nesting(manifest_text, _CACHE_MAX_JSON_NESTING)
            check_json_nesting(artifact_text, _CACHE_MAX_JSON_NESTING)
            manifest_data = json.loads(manifest_text)
            artifact_data = json.loads(artifact_text)
        except (RecursionError, UnicodeDecodeError, ValueError) as exc:
            raise CacheError("capture could not be read") from exc
        if not isinstance(manifest_data, dict) or not isinstance(artifact_data, dict):
            raise CacheError("capture files are malformed")
        _verify_manifest(manifest_data, artifact_bytes, body)
        artifact = ContextArtifact.from_dict(artifact_data)
        expected_capture_id = f"sha256:{capture}"
        _verify_binding(manifest_data, artifact, body, expected_capture_id)
        return artifact, body


def _capture_hex(value: str) -> str:
    match = _CAPTURE_RE.fullmatch(value)
    if match is None:
        raise CacheError("capture identifier is malformed")
    return match.group(1)


def _ensure_size(data: bytes, maximum: int, subject: str) -> None:
    if len(data) > maximum:
        raise CacheError(f"{subject} exceeds the cache limit")


def _read_limited(path: Path, maximum: int, subject: str) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(maximum + 1)
    except OSError as exc:
        raise CacheError(f"{subject} could not be read") from exc
    _ensure_size(data, maximum, subject)
    return data


def _atomic_write(path: Path, data: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary)
    try:
        with suppress(OSError):
            os.chmod(temporary_path, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    except BaseException:
        with suppress(OSError):
            temporary_path.unlink(missing_ok=True)
        raise


def _verify_manifest(manifest: dict[str, Any], artifact: bytes, body: bytes) -> None:
    if manifest.get("schema_version") != "1":
        raise IntegrityError("cached manifest schema version mismatch")
    if manifest.get("artifact_sha256") != sha256_hex(artifact):
        raise IntegrityError("cached artifact hash mismatch")
    if manifest.get("body_sha256") != sha256_hex(body):
        raise IntegrityError("cached body manifest hash mismatch")


def _verify_binding(
    manifest: dict[str, Any],
    artifact: ContextArtifact,
    body: bytes,
    expected_capture_id: str,
) -> None:
    if manifest.get("capture_id") != expected_capture_id:
        raise IntegrityError("cached manifest capture identifier mismatch")
    if artifact.capture_id != expected_capture_id:
        raise IntegrityError("cached capture identifier mismatch")
    if manifest.get("content_id") != artifact.content_id:
        raise IntegrityError("cached manifest content identifier mismatch")
    if sha256_hex(body) != artifact.provenance.body_sha256:
        raise IntegrityError("cached body hash mismatch")
