from __future__ import annotations

import json
import tracemalloc
from pathlib import Path

import pytest

import fetchseal.cli as cli_module
from fetchseal.cache import CacheStore
from fetchseal.cli import main


def test_inspect_blocks_loopback_without_http(capsys) -> None:
    code = main(["inspect", "http://127.0.0.1", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 3
    data = json.loads(captured.out)
    assert data["allowed"] is False
    assert data["dns_answers"][0]["address"] == "<denied>"
    assert captured.err == ""


def test_schema_stdout_is_valid_json(capsys) -> None:
    assert main(["schema", "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["$schema"].endswith("2020-12/schema")
    assert captured.err == ""


def test_replay_and_diff_are_offline(artifact_factory, tmp_path: Path, capsys) -> None:
    first = artifact_factory(b"one")
    second = artifact_factory(b"two")
    store = CacheStore(tmp_path)
    store.record(first, b"one")
    store.record(second, b"two")
    assert (
        main(["replay", first.capture_id, "--cache-dir", str(tmp_path), "--format", "jsonl"]) == 0
    )
    assert json.loads(capsys.readouterr().out)["capture_id"] == first.capture_id
    assert (
        main(
            [
                "diff",
                first.capture_id,
                second.capture_id,
                "--cache-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        == 0
    )
    assert "content_id" in json.loads(capsys.readouterr().out)["metadata"]


def test_invalid_capture_error_stays_on_stderr(capsys) -> None:
    code = main(["replay", "../../secret", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 7
    assert captured.out == ""
    assert "cache_error" in captured.err


def test_schema_can_write_output_file(tmp_path: Path, capsys) -> None:
    output = tmp_path / "schema.json"
    assert main(["schema", "--format", "json", "--output", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8"))["title"]
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"x" * 17, "input limit"),
        (b"\xff", "UTF-8 JSON"),
        (b"\xff\xfe{\x00}\x00", "UTF-8 JSON"),
    ],
)
def test_explicit_artifact_file_reads_are_bounded_and_typed(
    raw: bytes, message: str, tmp_path: Path, capsys, monkeypatch
) -> None:
    artifact_path = tmp_path / "artifact.json"
    artifact_path.write_bytes(raw)
    monkeypatch.setattr(cli_module, "CACHE_MAX_ARTIFACT_BYTES", 16)

    assert main(["diff", str(artifact_path), str(artifact_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert message in captured.err


def test_explicit_artifact_file_rejects_excessive_json_nesting(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    artifact_path = tmp_path / "artifact.json"
    artifact_path.write_bytes(b'{"x":' + b"[" * 64 + b"0" + b"]" * 64 + b"}")

    def reject_json_loads(*args, **kwargs):
        raise AssertionError("over-nested JSON must be rejected before parsing")

    monkeypatch.setattr(cli_module.json, "loads", reject_json_loads)

    assert main(["diff", str(artifact_path), str(artifact_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "nesting" in captured.err


def test_explicit_artifact_file_rejects_non_object_root_before_parsing(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    artifact_path = tmp_path / "artifact.json"
    artifact_path.write_text("[{}]", encoding="utf-8")

    def reject_json_loads(*args, **kwargs):
        raise AssertionError("non-object artifact JSON must be rejected before parsing")

    monkeypatch.setattr(cli_module.json, "loads", reject_json_loads)

    assert main(["diff", str(artifact_path), str(artifact_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "root must be an object" in captured.err


def test_explicit_artifact_file_does_not_preallocate_the_full_input_limit(
    tmp_path: Path, capsys
) -> None:
    artifact_path = tmp_path / "artifact.json"
    payload = "[" + "{}," * 348_999 + "{}]"
    artifact_path.write_text(payload, encoding="utf-8")

    tracemalloc.start()
    assert main(["diff", str(artifact_path), str(artifact_path)]) == 2
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert peak < len(payload) * 10
    assert "root must be an object" in capsys.readouterr().err
