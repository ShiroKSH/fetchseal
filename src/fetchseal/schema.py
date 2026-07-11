"""Access to the bundled ContextArtifact v1 JSON Schema."""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path
from typing import Any


def schema_path() -> Path:
    packaged = files("fetchseal").joinpath("schemas/context-artifact-v1.schema.json")
    if packaged.is_file():
        return Path(str(packaged))
    source = Path(__file__).resolve().parents[2] / "schemas" / "context-artifact-v1.schema.json"
    return source


def get_schema() -> dict[str, Any]:
    data = json.loads(schema_path().read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("artifact schema root is not an object")
    return data
