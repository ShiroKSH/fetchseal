"""FetchSeal command-line interface."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from .cache import CACHE_MAX_ARTIFACT_BYTES, CacheStore, _read_bounded
from .client import Client
from .diff import diff_artifacts
from .errors import FetchSealError
from .limits import FetchLimits
from .models import ContextArtifact
from .policy import CustomPolicy, StrictPolicy
from .schema import get_schema
from .serialization import JSONStructureError, canonical_json_bytes, check_artifact_json_structure

_COMMANDS = {"fetch", "inspect", "replay", "diff", "schema"}
_ARTIFACT_MAX_JSON_NESTING = FetchLimits().max_json_nesting


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fetchseal",
        description="Compile an untrusted public URL into a verifiable context artifact.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    fetch_parser = subparsers.add_parser("fetch", help="fetch and extract a public URL")
    fetch_parser.add_argument("url")
    _add_fetch_options(fetch_parser)

    inspect_parser = subparsers.add_parser(
        "inspect", help="resolve and evaluate policy without HTTP"
    )
    inspect_parser.add_argument("url")
    _add_policy_options(inspect_parser)
    _add_output_options(inspect_parser, formats=("text", "json", "jsonl"))
    inspect_parser.add_argument("--timeout", type=_positive_float, default=5.0)

    replay_parser = subparsers.add_parser(
        "replay", help="verify and print a recorded capture offline"
    )
    replay_parser.add_argument("capture_id")
    replay_parser.add_argument("--cache-dir", type=Path)
    _add_output_options(replay_parser)

    diff_parser = subparsers.add_parser("diff", help="compare two artifacts or capture IDs offline")
    diff_parser.add_argument("artifact_a")
    diff_parser.add_argument("artifact_b")
    diff_parser.add_argument("--cache-dir", type=Path)
    _add_output_options(diff_parser, formats=("text", "json", "jsonl"))

    schema_parser = subparsers.add_parser("schema", help="print ContextArtifact v1 JSON Schema")
    _add_output_options(schema_parser, formats=("json",))
    return parser


def _add_fetch_options(parser: argparse.ArgumentParser) -> None:
    _add_policy_options(parser)
    _add_output_options(parser)
    parser.add_argument("--timeout", type=_positive_float, default=30.0)
    parser.add_argument("--max-body-bytes", type=_positive_int, default=2 * 1024 * 1024)
    parser.add_argument("--max-decoded-bytes", type=_positive_int, default=8 * 1024 * 1024)
    parser.add_argument("--max-redirects", type=_positive_int, default=5)
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--fail-on-http-error", action="store_true")
    parser.add_argument(
        "--metadata-only",
        action="store_true",
        help="fetch and validate the bounded body but omit extracted content",
    )


def _add_policy_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--allow-domain", action="append", default=[])
    parser.add_argument("--allow-port", action="append", type=_port, default=[])


def _add_output_options(
    parser: argparse.ArgumentParser,
    *,
    formats: tuple[str, ...] = ("text", "markdown", "json", "jsonl"),
) -> None:
    parser.add_argument("--format", choices=formats, default=formats[0])
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="include safe error context and fetch diagnostics",
    )


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def _positive_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be finite and positive")
    return parsed


def _port(value: str) -> int:
    parsed = int(value)
    if not 1 <= parsed <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return parsed


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    values = list(argv)
    if values and values[0] not in _COMMANDS and not values[0].startswith("-"):
        values.insert(0, "fetch")
    return values


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(_normalize_argv(sys.argv[1:] if argv is None else argv))
    try:
        return _dispatch(args)
    except FetchSealError as exc:
        print(f"fetchseal: {exc.code}: {exc.safe_message}", file=sys.stderr)
        if getattr(args, "verbose", False) and exc.context:
            print(json.dumps(dict(exc.context), sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"fetchseal: input_error: {exc}", file=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace) -> int:
    command = str(args.command)
    if command == "schema":
        return _emit(
            json.dumps(get_schema(), ensure_ascii=False, indent=2, sort_keys=True), args.output
        )
    if command == "diff":
        store = CacheStore(args.cache_dir)
        before = _load_artifact(args.artifact_a, store)
        after = _load_artifact(args.artifact_b, store)
        data = diff_artifacts(before, after)
        return _emit_value(data, args.format, args.output)
    if command == "replay":
        artifact = CacheStore(args.cache_dir).replay(args.capture_id)
        return _emit_artifact(artifact, args.format, args.output)

    policy_type = CustomPolicy if args.allow_domain or args.allow_port else StrictPolicy
    policy = policy_type(
        allowed_domains=tuple(sorted(domain.lower().rstrip(".") for domain in args.allow_domain)),
        allowed_ports=tuple(sorted(set(args.allow_port))),
    )
    if command == "inspect":
        limits = replace(
            FetchLimits(), dns_timeout=args.timeout, total_timeout=max(args.timeout, 1.0)
        )
        with Client(policy=policy, limits=limits) as client:
            result = client.inspect(args.url)
        _emit_value(result, args.format, args.output)
        return 0 if result["allowed"] else 3
    if command == "fetch":
        if args.max_decoded_bytes < args.max_body_bytes:
            raise ValueError("--max-decoded-bytes must be at least --max-body-bytes")
        limits = replace(
            FetchLimits(),
            total_timeout=args.timeout,
            max_raw_body_bytes=args.max_body_bytes,
            max_decoded_body_bytes=args.max_decoded_bytes,
            max_redirects=args.max_redirects,
        )
        if args.verbose:
            print(f"fetchseal: policy={policy.name} recording={bool(args.record)}", file=sys.stderr)
        with Client(policy=policy, limits=limits, cache_dir=args.cache_dir) as client:
            artifact = client.fetch(
                args.url,
                record=args.record,
                fail_on_http_error=args.fail_on_http_error,
                metadata_only=args.metadata_only,
            )
        return _emit_artifact(artifact, args.format, args.output)
    raise AssertionError(f"unhandled command: {command}")


def _load_artifact(value: str, store: CacheStore) -> ContextArtifact:
    candidate = Path(value)
    if candidate.is_file():
        with candidate.open("rb") as handle:
            raw = _read_bounded(handle, CACHE_MAX_ARTIFACT_BYTES)
        if len(raw) > CACHE_MAX_ARTIFACT_BYTES:
            raise ValueError("artifact file exceeds the input limit")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("artifact file is not valid UTF-8 JSON") from exc
        try:
            check_artifact_json_structure(text, _ARTIFACT_MAX_JSON_NESTING)
        except JSONStructureError as exc:
            if exc.kind == "root":
                raise ValueError("artifact JSON root must be an object") from exc
            if exc.kind == "nesting":
                raise ValueError("artifact JSON nesting exceeds the input limit") from exc
            raise ValueError("artifact JSON structure exceeds the input limit") from exc
        try:
            data = json.loads(text)
        except RecursionError as exc:
            raise ValueError("artifact JSON nesting exceeds the input limit") from exc
        if not isinstance(data, dict):
            raise ValueError("artifact JSON root must be an object")
        return ContextArtifact.from_dict(data)
    return store.replay(value)


def _emit_artifact(artifact: ContextArtifact, output_format: str, path: Path | None) -> int:
    if output_format == "text":
        rendered = artifact.content.text
    elif output_format == "markdown":
        rendered = artifact.render_markdown(with_citations=False)
    elif output_format in {"json", "jsonl"}:
        rendered = artifact.canonical_json().decode("utf-8")
        if output_format == "json":
            rendered = json.dumps(artifact.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)
    else:
        raise ValueError("unsupported output format")
    return _emit(
        rendered,
        path,
        escape_terminal=output_format in {"text", "markdown"},
        escape_json_terminal=output_format in {"json", "jsonl"},
    )


def _emit_value(value: Any, output_format: str, path: Path | None) -> int:
    if output_format == "text":
        rendered = _text_value(value)
    elif output_format == "json":
        rendered = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
    elif output_format == "jsonl":
        rendered = canonical_json_bytes(value).decode("utf-8")
    else:
        raise ValueError("unsupported output format")
    return _emit(
        rendered,
        path,
        escape_terminal=output_format == "text",
        escape_json_terminal=output_format in {"json", "jsonl"},
    )


def _text_value(value: Any, prefix: str = "") -> str:
    if isinstance(value, dict):
        lines = []
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, (dict, list)):
                nested = _text_value(item, name)
                if nested:
                    lines.append(nested)
            else:
                lines.append(f"{name}: {item}")
        return "\n".join(lines)
    if isinstance(value, list):
        return "\n".join(
            _text_value(item, f"{prefix}[{index}]") for index, item in enumerate(value)
        )
    return f"{prefix}: {value}"


def _emit(
    rendered: str,
    path: Path | None,
    *,
    escape_terminal: bool = False,
    escape_json_terminal: bool = False,
) -> int:
    if path is None:
        if escape_terminal:
            rendered = _escape_terminal_controls(rendered)
        elif escape_json_terminal and sys.stdout.isatty():
            rendered = _escape_json_terminal_controls(rendered)
        sys.stdout.write(rendered)
        if not rendered.endswith("\n"):
            sys.stdout.write("\n")
    else:
        path.write_text(rendered + ("" if rendered.endswith("\n") else "\n"), encoding="utf-8")
    return 0


def _escape_terminal_controls(value: str) -> str:
    rendered: list[str] = []
    for character in value:
        codepoint = ord(character)
        if character != "\n" and (codepoint < 32 or 127 <= codepoint <= 159):
            rendered.append(f"\\x{codepoint:02x}")
        else:
            rendered.append(character)
    return "".join(rendered)


def _escape_json_terminal_controls(value: str) -> str:
    rendered: list[str] = []
    for character in value:
        codepoint = ord(character)
        if 127 <= codepoint <= 159:
            rendered.append(f"\\u{codepoint:04x}")
        else:
            rendered.append(character)
    return "".join(rendered)


if __name__ == "__main__":
    raise SystemExit(main())
