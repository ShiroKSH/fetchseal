"""Canonical JSON and hashing helpers."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Literal, cast

from .limits import ARTIFACT_MAX_LINKS

# V1's worst case is 201,576 JSON values: fixed metadata plus every bounded
# redirect, section, link, warning, decision, and heading. Those values contain
# at most 17,332 objects/arrays under the same schema maxima.
_ARTIFACT_MAX_JSON_VALUES = 201_576
_ARTIFACT_MAX_JSON_CONTAINERS = 17_332


class JSONStructureError(ValueError):
    """A deterministic JSON structural preflight failure."""

    def __init__(self, message: str, *, kind: str) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(slots=True)
class _JSONFrame:
    opener: Literal["[", "{"]
    is_root: bool
    items: int = 0
    has_content: bool = False


def check_json_nesting(value: str, maximum: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in value:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > maximum:
                raise ValueError("JSON nesting exceeds the limit")
        elif character in "]}":
            depth -= 1
            if depth < 0:
                break


def check_json_structure(
    value: str,
    maximum_depth: int,
    *,
    maximum_root_items: int | None = None,
    maximum_container_items: int | None = None,
    maximum_total_values: int | None = None,
    maximum_containers: int | None = None,
    expected_root: Literal["array", "object"] | None = None,
) -> None:
    """Preflight valid JSON structure without materializing strings or values."""

    stack: list[_JSONFrame] = []
    in_string = False
    escaped = False
    root_started = False
    total_values = 0
    containers = 0

    def complete_item(frame: _JSONFrame) -> None:
        nonlocal total_values
        if not frame.has_content:
            return
        frame.items += 1
        maximum = maximum_root_items if frame.is_root else maximum_container_items
        if maximum is None:
            maximum = maximum_container_items
        if maximum is not None and frame.items > maximum:
            kind = "root_items" if frame.is_root else "container_items"
            subject = "root items" if frame.is_root else "container items"
            raise JSONStructureError(f"JSON {subject} exceed the limit", kind=kind)
        total_values += 1
        if maximum_total_values is not None and total_values > maximum_total_values:
            raise JSONStructureError("JSON values exceed the limit", kind="values")

    for character in value:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character.isspace():
            continue
        if character == '"':
            if not root_started:
                if expected_root is not None:
                    raise JSONStructureError(f"JSON root must be an {expected_root}", kind="root")
                root_started = True
                total_values = 1
            if stack:
                stack[-1].has_content = True
            in_string = True
            continue
        if character in "[{":
            is_root = not root_started
            if is_root:
                actual_root = "array" if character == "[" else "object"
                if expected_root is not None and actual_root != expected_root:
                    raise JSONStructureError(f"JSON root must be an {expected_root}", kind="root")
                root_started = True
                total_values = 1
            elif stack:
                stack[-1].has_content = True
            containers += 1
            if maximum_containers is not None and containers > maximum_containers:
                raise JSONStructureError("JSON containers exceed the limit", kind="containers")
            if len(stack) >= maximum_depth:
                raise JSONStructureError("JSON nesting exceeds the limit", kind="nesting")
            stack.append(_JSONFrame(cast(Literal["[", "{"], character), is_root))
            continue
        if character in "]}":
            if not stack:
                break
            frame = stack[-1]
            if (frame.opener == "[" and character != "]") or (
                frame.opener == "{" and character != "}"
            ):
                break
            complete_item(frame)
            stack.pop()
            if stack:
                stack[-1].has_content = True
            continue
        if character == "," and stack:
            complete_item(stack[-1])
            stack[-1].has_content = False
            continue
        if not root_started:
            if expected_root is not None:
                raise JSONStructureError(f"JSON root must be an {expected_root}", kind="root")
            root_started = True
            total_values = 1
        if stack:
            stack[-1].has_content = True


def check_artifact_json_structure(value: str, maximum_depth: int) -> None:
    """Preflight every structure that a maximum-sized ContextArtifact v1 can contain."""

    check_json_structure(
        value,
        maximum_depth,
        maximum_container_items=ARTIFACT_MAX_LINKS,
        maximum_total_values=_ARTIFACT_MAX_JSON_VALUES,
        maximum_containers=_ARTIFACT_MAX_JSON_CONTAINERS,
        expected_root="object",
    )


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_id(value: bytes) -> str:
    return f"sha256:{sha256_hex(value)}"
