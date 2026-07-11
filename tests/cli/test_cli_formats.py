from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

import fetchseal.cli as cli


class StubClient:
    artifact = None

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs

    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        pass

    def fetch(self, url: str, **kwargs):
        assert url == "https://example.com/"
        assert kwargs["metadata_only"] is True
        return self.artifact

    def inspect(self, url: str):
        return {"allowed": True, "items": [{"value": 1}]}


@pytest.mark.parametrize("output_format", ["text", "markdown", "json", "jsonl"])
def test_implicit_fetch_all_formats(
    output_format: str, artifact_factory, monkeypatch, capsys
) -> None:
    StubClient.artifact = artifact_factory(b"formatted")
    monkeypatch.setattr(cli, "Client", StubClient)
    code = cli.main(
        [
            "https://example.com/",
            "--format",
            output_format,
            "--metadata-only",
            "--verbose",
            "--allow-domain",
            "example.com",
            "--allow-port",
            "8443",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out
    assert "policy=custom-v1" in captured.err
    if output_format in {"json", "jsonl"}:
        assert json.loads(captured.out)["schema_version"] == "1.0"


def test_markdown_output_preserves_extracted_structure(artifact_factory, capsys) -> None:
    artifact = artifact_factory(
        b"<h1>Heading</h1><ul><li>Item</li></ul><pre>code</pre>",
        content_type="text/html; charset=utf-8",
    )

    assert cli._emit_artifact(artifact, "markdown", None) == 0
    assert capsys.readouterr().out == "# Heading\n\n- Item\n\n```\ncode\n```\n"


def test_inspect_text_flattens_nested_values(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "Client", StubClient)
    assert cli.main(["inspect", "https://example.com/", "--format", "text"]) == 0
    assert "items[0].value: 1" in capsys.readouterr().out


def test_diff_loads_artifact_paths(artifact_factory, tmp_path: Path, capsys) -> None:
    first = artifact_factory(b"a")
    second = artifact_factory(b"b")
    first_path = tmp_path / "first.json"
    second_path = tmp_path / "second.json"
    first_path.write_text(json.dumps(first.to_dict()), encoding="utf-8")
    second_path.write_text(json.dumps(second.to_dict()), encoding="utf-8")
    assert cli.main(["diff", str(first_path), str(second_path), "--format", "text"]) == 0
    assert "metadata.content_id" in capsys.readouterr().out


def test_invalid_json_file_is_usage_error(tmp_path: Path, capsys) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    assert cli.main(["diff", str(bad), str(bad)]) == 2
    assert "input_error" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [
        ["fetch", "https://example.com", "--timeout", "0"],
        ["fetch", "https://example.com", "--max-body-bytes", "0"],
        ["fetch", "https://example.com", "--allow-port", "70000"],
    ],
)
def test_argparse_rejects_invalid_limits(args: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.main(args)
    assert caught.value.code == 2


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity"])
def test_argparse_rejects_non_finite_timeout(value: str) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.main(["fetch", "https://example.com", "--timeout", value])
    assert caught.value.code == 2


def test_cli_rejects_decoded_limit_smaller_than_raw(capsys) -> None:
    code = cli.main(
        [
            "fetch",
            "https://example.com",
            "--max-body-bytes",
            "20",
            "--max-decoded-bytes",
            "10",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "max-decoded-bytes" in captured.err


@pytest.mark.parametrize("output_format", ["text", "markdown"])
def test_terminal_formats_escape_remote_control_sequences(
    output_format: str, artifact_factory, monkeypatch, capsys
) -> None:
    StubClient.artifact = artifact_factory(b"\x1b[31mred\x1b[0m\tend")
    monkeypatch.setattr(cli, "Client", StubClient)

    assert (
        cli.main(
            [
                "fetch",
                "https://example.com/",
                "--format",
                output_format,
                "--metadata-only",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "\\x1b[31mred\\x1b[0m\\x09end" in output


@pytest.mark.parametrize("output_format", ["json", "jsonl"])
def test_terminal_json_escapes_c1_controls_without_changing_data(
    output_format: str, artifact_factory, monkeypatch
) -> None:
    artifact = artifact_factory("before\u009b31mafter".encode())

    class TerminalBuffer(io.StringIO):
        def isatty(self) -> bool:
            return True

    output = TerminalBuffer()
    monkeypatch.setattr(cli.sys, "stdout", output)

    assert cli._emit_artifact(artifact, output_format, None) == 0
    rendered = output.getvalue()
    assert "\u009b" not in rendered
    assert "\\u009b" in rendered
    assert json.loads(rendered)["content"]["text"] == "before\u009b31mafter"


def test_text_output_file_preserves_artifact_bytes(
    artifact_factory, monkeypatch, tmp_path: Path, capsys
) -> None:
    StubClient.artifact = artifact_factory(b"\x1b[31mred\x1b[0m")
    monkeypatch.setattr(cli, "Client", StubClient)
    output = tmp_path / "content.txt"

    assert (
        cli.main(
            [
                "fetch",
                "https://example.com/",
                "--format",
                "text",
                "--metadata-only",
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert "\x1b[31m" in output.read_text(encoding="utf-8")
    assert capsys.readouterr().out == ""
