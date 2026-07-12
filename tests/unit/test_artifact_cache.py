from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import threading
import tracemalloc
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

import fetchseal.cache as cache_module
from fetchseal.cache import CacheStore, default_cache_dir
from fetchseal.diff import diff_artifacts
from fetchseal.errors import CacheError, IntegrityError
from fetchseal.limits import FetchLimits
from fetchseal.models import ContextArtifact, Link, RedirectHop
from fetchseal.schema import get_schema
from fetchseal.serialization import canonical_json_bytes, sha256_hex


def test_round_trip_schema_render_and_lookup(artifact_factory) -> None:
    artifact = artifact_factory(b"first\n\nsecond")
    artifact.verify()
    restored = ContextArtifact.from_dict(artifact.to_dict())
    assert restored == artifact
    assert restored.section(restored.sections[0].citation_id) == restored.sections[0]
    with pytest.raises(KeyError):
        restored.section("S9999-deadbeef")
    assert restored.render_markdown() == restored.content.markdown
    assert restored.render_markdown(with_citations=True).endswith(
        f"[{restored.sections[-1].citation_id}]"
    )
    assert "BEGIN UNTRUSTED" in restored.render_untrusted_context()
    Draft202012Validator(get_schema(), format_checker=FormatChecker()).validate(restored.to_dict())


def test_capture_id_excludes_fetch_timing(artifact_factory) -> None:
    first = artifact_factory(b"same")
    second = artifact_factory(b"same")
    assert first.capture_id == second.capture_id
    assert first.content_id == second.content_id
    changed_timing = replace(
        first,
        provenance=replace(
            first.provenance,
            fetched_at="2030-01-01T00:00:00.000Z",
            elapsed_ms=9_999,
        ),
    )
    changed_timing.verify()
    assert changed_timing.capture_id == first.capture_id


def test_concurrent_recording_and_reads_share_one_capture_commit(
    artifact_factory, tmp_path: Path, monkeypatch
) -> None:
    body = b"same captured body"
    first = artifact_factory(body)
    second = replace(
        first,
        provenance=replace(
            first.provenance,
            fetched_at="2030-01-01T00:00:00.000Z",
            elapsed_ms=9_999,
        ),
    )
    second.verify()
    assert second.capture_id == first.capture_id
    assert second.canonical_json() != first.canonical_json()

    original_atomic_write = cache_module._atomic_write
    first_artifact_written = threading.Event()
    release_first_writer = threading.Event()
    second_done = threading.Event()
    reader_done = threading.Event()
    errors: list[BaseException] = []
    replayed: list[ContextArtifact] = []

    def gated_atomic_write(path: Path, data: bytes) -> None:
        original_atomic_write(path, data)
        if path.name == "artifact.json" and data == first.canonical_json():
            first_artifact_written.set()
            if not release_first_writer.wait(5):
                raise AssertionError("timed out waiting to release the first cache writer")

    monkeypatch.setattr(cache_module, "_atomic_write", gated_atomic_write)
    first_store = CacheStore(tmp_path)
    second_store = CacheStore(tmp_path)

    def record(store: CacheStore, artifact: ContextArtifact, done: threading.Event) -> None:
        try:
            store.record(artifact, body)
        except BaseException as exc:
            errors.append(exc)
        finally:
            done.set()

    def replay() -> None:
        try:
            replayed.append(second_store.replay(first.capture_id))
        except BaseException as exc:
            errors.append(exc)
        finally:
            reader_done.set()

    first_done = threading.Event()
    first_thread = threading.Thread(target=record, args=(first_store, first, first_done))
    second_thread = threading.Thread(target=record, args=(second_store, second, second_done))
    reader_thread = threading.Thread(target=replay)
    first_thread.start()
    assert first_artifact_written.wait(2)
    second_thread.start()
    reader_thread.start()
    assert not second_done.wait(0.2)
    assert not reader_done.wait(0.2)

    release_first_writer.set()
    for thread in (first_thread, second_thread, reader_thread):
        thread.join(timeout=5)

    assert all(not thread.is_alive() for thread in (first_thread, second_thread, reader_thread))
    assert first_done.is_set() and second_done.is_set() and reader_done.is_set()
    assert not errors
    assert replayed == [first]
    assert second_store.replay(first.capture_id) == first
    assert second_store.body(first.capture_id) == body
    capture = first.capture_id.removeprefix("sha256:")
    assert (tmp_path / "locks" / f"{capture}.lock").stat().st_size == 1


def test_capture_lock_blocks_another_process(tmp_path: Path) -> None:
    capture = "a" * 64
    script = """
import sys
from pathlib import Path
from fetchseal.cache import _capture_lock

with _capture_lock(Path(sys.argv[1]), sys.argv[2]):
    print("locked", flush=True)
    sys.stdin.buffer.read(1)
"""
    process = subprocess.Popen(
        [sys.executable, "-c", script, str(tmp_path), capture],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    acquired = threading.Event()

    def acquire_in_parent() -> None:
        with cache_module._capture_lock(tmp_path, capture):
            acquired.set()

    thread = threading.Thread(target=acquire_in_parent)
    try:
        assert process.stdout is not None
        assert process.stdout.readline().strip() == "locked"
        thread.start()
        assert not acquired.wait(0.2)
        assert process.stdin is not None
        process.stdin.write("x")
        process.stdin.flush()
        assert process.wait(timeout=5) == 0
        assert acquired.wait(2)
        thread.join(timeout=2)
        assert not thread.is_alive()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


@pytest.mark.skipif(
    not hasattr(os, "fork") or not hasattr(os, "register_at_fork"),
    reason="requires POSIX fork handlers",
)
def test_capture_lock_registry_resets_after_fork(tmp_path: Path) -> None:
    capture = "b" * 64
    parent_locked = threading.Event()
    release_parent = threading.Event()

    def hold_parent_lock() -> None:
        with cache_module._capture_lock(tmp_path, capture):
            parent_locked.set()
            if not release_parent.wait(5):
                raise AssertionError("timed out waiting to release the parent cache lock")

    parent_thread = threading.Thread(target=hold_parent_lock)
    parent_thread.start()
    assert parent_locked.wait(2)

    read_descriptor, write_descriptor = os.pipe()
    child_pid: int | None = None
    read_open = True
    try:
        child_pid = os.fork()
        if child_pid == 0:
            os.close(read_descriptor)
            exit_code = 0
            try:
                with cache_module._capture_lock(tmp_path, capture):
                    os.write(write_descriptor, b"1")
            except BaseException:
                exit_code = 1
            finally:
                os.close(write_descriptor)
            os._exit(exit_code)

        os.close(write_descriptor)
        assert select.select([read_descriptor], [], [], 0.2)[0] == []
        release_parent.set()
        assert select.select([read_descriptor], [], [], 2)[0] == [read_descriptor]
        assert os.read(read_descriptor, 1) == b"1"
        os.close(read_descriptor)
        read_open = False
        waited_pid, status = os.waitpid(child_pid, 0)
        assert waited_pid == child_pid
        assert os.waitstatus_to_exitcode(status) == 0
        child_pid = None
    finally:
        release_parent.set()
        parent_thread.join(timeout=2)
        if read_open:
            os.close(read_descriptor)
        if child_pid is not None:
            waited_pid, _ = os.waitpid(child_pid, os.WNOHANG)
            if waited_pid == 0:
                os.kill(child_pid, signal.SIGKILL)
                os.waitpid(child_pid, 0)

    assert not parent_thread.is_alive()


def test_record_repairs_an_incomplete_first_commit(artifact_factory, tmp_path: Path) -> None:
    body = b"repairable body"
    artifact = artifact_factory(body)
    capture = artifact.capture_id.removeprefix("sha256:")
    directory = tmp_path / "captures" / capture
    directory.mkdir(parents=True)
    (directory / "artifact.json").write_bytes(artifact.canonical_json())

    store = CacheStore(tmp_path)
    assert store.record(artifact, body) == directory
    assert store.replay(artifact.capture_id) == artifact
    assert store.body(artifact.capture_id) == body


def test_verify_detects_text_section_capture_and_trust_tampering(artifact_factory) -> None:
    artifact = artifact_factory(b"hello")
    with pytest.raises(IntegrityError, match="text hash"):
        replace(artifact, content=replace(artifact.content, text="changed")).verify()
    bad_section = replace(artifact.sections[0], text="changed")
    with pytest.raises(IntegrityError, match="section hash"):
        replace(
            artifact,
            content=replace(artifact.content, sections=(bad_section,)),
        ).verify()
    with pytest.raises(IntegrityError, match="capture"):
        replace(artifact, capture_id="sha256:" + "0" * 64).verify()
    with pytest.raises(IntegrityError, match="trust"):
        replace(artifact, trust=replace(artifact.trust, active_content_executed=True)).verify()


def test_capture_binds_all_nonvolatile_semantic_groups(artifact_factory) -> None:
    artifact = artifact_factory(b"hello")
    section = artifact.sections[0]
    redirect = RedirectHop(
        from_url=artifact.request.normalized_url,
        status_code=302,
        raw_location="/next",
        normalized_to_url="https://example.com/next",
        selected_peer_ip=artifact.provenance.selected_peer_ip,
        policy_decisions=artifact.policy_decisions[:1],
    )
    link = Link(text="next", url="https://example.com/next", locator="/a[1]")
    changed_decision = replace(artifact.policy_decisions[0], reason="changed")
    changed_text = "changed"
    mutations = {
        "request": replace(
            artifact,
            request=replace(artifact.request, requested_url="https://example.com/other"),
        ),
        "response": replace(
            artifact,
            response=replace(artifact.response, reason_phrase="Changed"),
        ),
        "markdown": replace(
            artifact,
            content=replace(artifact.content, markdown="changed"),
        ),
        "extracted text": replace(
            artifact,
            provenance=replace(
                artifact.provenance,
                text_sha256=sha256_hex(changed_text.encode("utf-8")),
            ),
            content=replace(artifact.content, text=changed_text),
        ),
        "links": replace(
            artifact,
            content=replace(artifact.content, links=(link,)),
        ),
        "section metadata": replace(
            artifact,
            content=replace(
                artifact.content,
                sections=(replace(section, kind="changed"),),
            ),
        ),
        "provenance": replace(
            artifact,
            provenance=replace(artifact.provenance, selected_peer_ip="1.1.1.1"),
        ),
        "redirect chain": replace(
            artifact,
            provenance=replace(artifact.provenance, redirect_chain=(redirect,)),
        ),
        "warnings": replace(artifact, warnings=("changed",)),
        "policy decisions": replace(
            artifact,
            policy_decisions=(changed_decision, *artifact.policy_decisions[1:]),
        ),
    }
    for tampered in mutations.values():
        with pytest.raises(IntegrityError, match="capture"):
            tampered.verify()


def test_from_dict_rejects_malformed_collection_entries(artifact_factory) -> None:
    data = artifact_factory().to_dict()
    assert isinstance(data["content"], dict)
    data["content"]["sections"].append("not-a-section")
    with pytest.raises(IntegrityError, match="malformed"):
        ContextArtifact.from_dict(data)


def test_record_replay_is_offline_and_detects_body_tampering(
    artifact_factory, tmp_path: Path
) -> None:
    artifact = artifact_factory(b"record me", record=True)
    store = CacheStore(tmp_path)
    assert store.replay(artifact.capture_id) == artifact
    assert store.body(artifact.capture_id) == b"record me"
    directory = tmp_path / "captures" / artifact.capture_id.removeprefix("sha256:")
    (directory / "body.bin").write_bytes(b"tampered")
    for load in (store.replay, store.body):
        with pytest.raises(IntegrityError, match="manifest"):
            load(artifact.capture_id)


def test_cache_rejects_invalid_identifier_before_reading_and_wrong_body(
    artifact_factory, tmp_path: Path, monkeypatch
) -> None:
    store = CacheStore(tmp_path)
    with monkeypatch.context() as patcher:
        patcher.setattr(
            Path,
            "open",
            lambda *_args, **_kwargs: pytest.fail("malformed identifiers must not read files"),
        )
        for load in (store.replay, store.body):
            with pytest.raises(CacheError, match="malformed"):
                load("../../secret")
    artifact = artifact_factory()
    with pytest.raises(IntegrityError, match="does not match"):
        store.record(artifact, b"wrong")


def test_cache_limits_cover_default_body_and_bounded_artifact_model() -> None:
    assert FetchLimits().max_decoded_body_bytes == cache_module.CACHE_MAX_BODY_BYTES
    assert cache_module.CACHE_MAX_MANIFEST_BYTES == 64 * 1024
    assert cache_module.CACHE_MAX_ARTIFACT_BYTES == 128 * 1024 * 1024


def test_read_limited_accepts_exact_limit_and_rejects_one_extra(tmp_path: Path) -> None:
    path = tmp_path / "bounded.bin"
    path.write_bytes(b"1234")
    assert cache_module._read_limited(path, 4, "test file") == b"1234"

    path.write_bytes(b"12345")
    with pytest.raises(CacheError, match="test file exceeds the cache limit"):
        cache_module._read_limited(path, 4, "test file")


@pytest.mark.parametrize(
    ("filename", "constant", "subject"),
    [
        ("manifest.json", "CACHE_MAX_MANIFEST_BYTES", "manifest"),
        ("artifact.json", "CACHE_MAX_ARTIFACT_BYTES", "artifact"),
        ("body.bin", "CACHE_MAX_BODY_BYTES", "body"),
    ],
)
def test_cache_loads_reject_each_oversized_file(
    artifact_factory,
    tmp_path: Path,
    monkeypatch,
    filename: str,
    constant: str,
    subject: str,
) -> None:
    body = b"bounded cache body"
    artifact = artifact_factory(body)
    store = CacheStore(tmp_path)
    directory = store.record(artifact, body)
    file_size = (directory / filename).stat().st_size
    monkeypatch.setattr(cache_module, constant, file_size - 1)

    for load in (store.replay, store.body):
        with pytest.raises(CacheError, match=rf"cached {subject} exceeds the cache limit"):
            load(artifact.capture_id)


def test_cache_load_rejects_excessive_json_nesting_before_parsing(
    artifact_factory, tmp_path: Path, monkeypatch
) -> None:
    artifact = artifact_factory()
    store = CacheStore(tmp_path)
    directory = store.record(artifact, b"hello world")
    artifact_bytes = b'{"x":' + b"[" * 64 + b"0" + b"]" * 64 + b"}"
    (directory / "artifact.json").write_bytes(artifact_bytes)
    manifest_path = directory / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["artifact_sha256"] = sha256_hex(artifact_bytes)
    manifest_path.write_bytes(canonical_json_bytes(manifest))

    original_loads = cache_module.json.loads

    def reject_json_loads(value, *args, **kwargs):
        if value == artifact_bytes.decode():
            raise AssertionError("over-nested JSON must be rejected before parsing")
        return original_loads(value, *args, **kwargs)

    monkeypatch.setattr(cache_module.json, "loads", reject_json_loads)
    with pytest.raises(CacheError, match="could not be read"):
        store.replay(artifact.capture_id)


def test_cache_load_rejects_artifact_breadth_before_parsing(
    artifact_factory, tmp_path: Path, monkeypatch
) -> None:
    artifact = artifact_factory()
    store = CacheStore(tmp_path)
    directory = store.record(artifact, b"hello world")
    data = artifact.to_dict()
    data["provenance"]["redirect_chain"] = [{}] * 5_001
    artifact_text = json.dumps(data, separators=(",", ":"))
    (directory / "artifact.json").write_text(artifact_text, encoding="utf-8")
    manifest_path = directory / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["artifact_sha256"] = sha256_hex(artifact_text.encode())
    manifest_path.write_bytes(canonical_json_bytes(manifest))

    original_loads = cache_module.json.loads
    parsed_artifact = False

    def reject_artifact_loads(value, *args, **kwargs):
        nonlocal parsed_artifact
        if value == artifact_text:
            parsed_artifact = True
            raise AssertionError("over-broad artifact JSON must be rejected before parsing")
        return original_loads(value, *args, **kwargs)

    monkeypatch.setattr(cache_module.json, "loads", reject_artifact_loads)
    tracemalloc.start()
    with pytest.raises(CacheError, match="could not be read"):
        store.replay(artifact.capture_id)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert parsed_artifact is False
    assert peak < 10 * 1024 * 1024


def test_cache_loads_accept_files_at_each_exact_limit(
    artifact_factory, tmp_path: Path, monkeypatch
) -> None:
    body = b"exact cache body"
    artifact = artifact_factory(body)
    store = CacheStore(tmp_path)
    directory = store.record(artifact, body)
    monkeypatch.setattr(
        cache_module,
        "CACHE_MAX_MANIFEST_BYTES",
        (directory / "manifest.json").stat().st_size,
    )
    monkeypatch.setattr(
        cache_module,
        "CACHE_MAX_ARTIFACT_BYTES",
        (directory / "artifact.json").stat().st_size,
    )
    monkeypatch.setattr(
        cache_module,
        "CACHE_MAX_BODY_BYTES",
        (directory / "body.bin").stat().st_size,
    )

    assert store.replay(artifact.capture_id) == artifact
    assert store.body(artifact.capture_id) == body


def test_record_preflights_each_cache_file_limit(
    artifact_factory, tmp_path: Path, monkeypatch
) -> None:
    body = b"record cap"
    artifact = artifact_factory(body)
    cases = [
        ("CACHE_MAX_BODY_BYTES", len(body) - 1, "body"),
        ("CACHE_MAX_ARTIFACT_BYTES", len(artifact.canonical_json()) - 1, "artifact"),
        ("CACHE_MAX_MANIFEST_BYTES", 1, "manifest"),
    ]

    for constant, maximum, subject in cases:
        root = tmp_path / subject
        with monkeypatch.context() as patcher:
            patcher.setattr(cache_module, constant, maximum)
            with pytest.raises(CacheError, match=rf"recorded {subject} exceeds the cache limit"):
                CacheStore(root).record(artifact, body)
        assert not (root / "captures").exists()


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("schema_version", "2", "schema version"),
        ("capture_id", "sha256:" + "0" * 64, "manifest capture identifier"),
        ("content_id", "sha256:" + "0" * 64, "manifest content identifier"),
    ],
)
def test_replay_and_body_reject_manifest_binding_tampering(
    artifact_factory,
    tmp_path: Path,
    field: str,
    value: str,
    message: str,
) -> None:
    body = b"bound cache body"
    artifact = artifact_factory(body)
    store = CacheStore(tmp_path)
    directory = store.record(artifact, body)
    manifest_path = directory / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest[field] = value
    manifest_path.write_bytes(canonical_json_bytes(manifest))

    for load in (store.replay, store.body):
        with pytest.raises(IntegrityError, match=message):
            load(artifact.capture_id)


def test_diff_reports_metadata_and_sections(artifact_factory) -> None:
    before = artifact_factory(b"before")
    after = artifact_factory(b"after")
    result = diff_artifacts(before, after)
    assert "content_id" in result["metadata"]
    assert result["sections"] == {
        "added": [],
        "removed": [],
        "changed": [after.sections[0].citation_id],
    }


def test_fixture_artifacts_validate_against_schema(artifact_factory, tmp_path: Path) -> None:
    fixture = tmp_path / "artifact.json"
    fixture.write_text(json.dumps(artifact_factory().to_dict()), encoding="utf-8")
    validator = Draft202012Validator(get_schema(), format_checker=FormatChecker())
    for path in tmp_path.glob("*.json"):
        validator.validate(json.loads(path.read_text(encoding="utf-8")))


def test_repository_conformance_fixtures() -> None:
    root = Path(__file__).parents[1] / "conformance"
    validator = Draft202012Validator(get_schema(), format_checker=FormatChecker())
    artifacts = list(root.glob("*.json"))
    assert artifacts
    for path in artifacts:
        data = json.loads(path.read_text(encoding="utf-8"))
        validator.validate(data)
        artifact = ContextArtifact.from_dict(data)
        body = path.with_suffix(".body.txt").read_bytes()
        assert sha256_hex(body) == artifact.provenance.body_sha256


@pytest.mark.parametrize(
    "mutation",
    [
        lambda data: data["trust"].__setitem__("instructions_are_data", "yes"),
        lambda data: data["content"].__setitem__("links", ["bad"]),
        lambda data: data["provenance"].__setitem__("redirect_chain", ["bad"]),
        lambda data: data.__setitem__("policy_decisions", ["bad"]),
        lambda data: data.__setitem__("warnings", [1]),
        lambda data: data["content"].__setitem__("title", 7),
        lambda data: data.pop("warnings"),
        lambda data: data["content"].pop("sections"),
        lambda data: data.__setitem__("unexpected", True),
        lambda data: data["request"].__setitem__("unexpected", True),
        lambda data: data["response"].__setitem__("unexpected", True),
        lambda data: data["provenance"].__setitem__("unexpected", True),
        lambda data: data["trust"].__setitem__("unexpected", True),
        lambda data: data["content"].__setitem__("unexpected", True),
        lambda data: data["content"]["sections"][0].__setitem__("unexpected", True),
        lambda data: data["policy_decisions"][0].__setitem__("unexpected", True),
        lambda data: data["request"].__setitem__("requested_url", 7),
        lambda data: data["request"].__setitem__("requested_url", "x" * 8_193),
        lambda data: data["request"].__setitem__("method", "POST"),
        lambda data: data["provenance"].__setitem__("fetched_at", "yesterday"),
        lambda data: data.__setitem__("content_id", "sha256:bad"),
        lambda data: data.__setitem__("capture_id", "sha256:bad"),
        lambda data: data["response"].__setitem__("status_code", "200"),
        lambda data: data["response"].__setitem__("status_code", True),
        lambda data: data["response"].__setitem__("status_code", 200.0),
        lambda data: data["response"].__setitem__("status_code", 99),
        lambda data: data["response"].__setitem__("status_code", 600),
        lambda data: data["response"].__setitem__("received_body_bytes", -1),
        lambda data: data["response"].__setitem__("decoded_body_bytes", False),
        lambda data: data["response"].__setitem__("declared_content_length", -1),
        lambda data: data["response"]["selected_headers"].__setitem__("content-type", 7),
        lambda data: data["provenance"].__setitem__("elapsed_ms", -1),
        lambda data: data["provenance"].__setitem__("body_sha256", "A" * 64),
        lambda data: data["provenance"].__setitem__("text_sha256", "A" * 64),
        lambda data: data["content"]["sections"][0].__setitem__("order", True),
        lambda data: data["content"]["sections"][0].__setitem__("order", 0),
        lambda data: data["content"]["sections"][0].__setitem__("start_char", -1),
        lambda data: data["content"]["sections"][0].__setitem__("end_char", -1),
        lambda data: data["content"]["sections"][0].__setitem__("heading_path", ()),
        lambda data: data["content"]["sections"][0].__setitem__("citation_id", "bad"),
        lambda data: data["content"]["sections"][0].__setitem__("sha256", "bad"),
        lambda data: data["content"].__setitem__("text", 7),
        lambda data: data["content"].__setitem__("sections", ()),
        lambda data: data["content"].__setitem__("links", ()),
        lambda data: data.__setitem__("warnings", ()),
        lambda data: data.__setitem__("policy_decisions", ()),
        lambda data: data["provenance"].__setitem__("redirect_chain", ()),
        lambda data: data["response"].__setitem__("selected_headers", []),
        lambda data: data["policy_decisions"][0].__setitem__("subject", 7),
    ],
)
def test_strict_deserialization_rejects_type_confusion(artifact_factory, mutation) -> None:
    data = artifact_factory().to_dict()
    mutation(data)
    with pytest.raises(IntegrityError):
        ContextArtifact.from_dict(data)


def test_strict_deserialization_rejects_invalid_section_range(artifact_factory) -> None:
    data = artifact_factory().to_dict()
    section = data["content"]["sections"][0]
    section["start_char"] = 10
    section["end_char"] = 5
    with pytest.raises(IntegrityError, match="character range"):
        ContextArtifact.from_dict(data)


def test_link_and_redirect_deserialization_require_exact_keys() -> None:
    with pytest.raises(IntegrityError, match="link"):
        Link.from_dict(
            {
                "text": "next",
                "url": "https://example.com/next",
                "locator": "/a[1]",
                "unexpected": True,
            }
        )
    with pytest.raises(IntegrityError, match="redirect"):
        RedirectHop.from_dict(
            {
                "from_url": "https://example.com/",
                "status_code": 302,
                "raw_location": "/next",
                "normalized_to_url": "https://example.com/next",
                "selected_peer_ip": "93.184.216.34",
                "policy_decisions": [],
                "unexpected": True,
            }
        )
    with pytest.raises(IntegrityError, match="link text"):
        Link.from_dict(
            {
                "text": 7,
                "url": "https://example.com/next",
                "locator": "/a[1]",
            }
        )
    with pytest.raises(IntegrityError, match="redirect status"):
        RedirectHop.from_dict(
            {
                "from_url": "https://example.com/",
                "status_code": True,
                "raw_location": "/next",
                "normalized_to_url": "https://example.com/next",
                "selected_peer_ip": "93.184.216.34",
                "policy_decisions": [],
            }
        )
    with pytest.raises(IntegrityError, match="redirect status"):
        RedirectHop.from_dict(
            {
                "from_url": "https://example.com/",
                "status_code": 200,
                "raw_location": "/next",
                "normalized_to_url": "https://example.com/next",
                "selected_peer_ip": "93.184.216.34",
                "policy_decisions": [],
            }
        )


def test_strict_deserialization_enforces_redirect_chain_limit(artifact_factory) -> None:
    data = artifact_factory().to_dict()
    hop = {
        "from_url": "https://example.com/",
        "status_code": 302,
        "raw_location": "/next",
        "normalized_to_url": "https://example.com/next",
        "selected_peer_ip": "93.184.216.34",
        "policy_decisions": [],
    }
    data["provenance"]["redirect_chain"] = [hop] * 64
    assert len(ContextArtifact._from_dict_unverified(data).provenance.redirect_chain) == 64

    data["provenance"]["redirect_chain"].append(hop)
    with pytest.raises(IntegrityError, match=r"redirect chain.*limit"):
        ContextArtifact.from_dict(data)


def test_redirect_chain_limit_precedes_entry_scan_and_copy(artifact_factory) -> None:
    data = artifact_factory().to_dict()
    data["provenance"]["redirect_chain"] = [{}] * 500_000

    tracemalloc.start()
    with pytest.raises(IntegrityError, match=r"redirect chain.*limit"):
        ContextArtifact.from_dict(data)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert peak < 100_000


def test_cache_body_and_missing_capture(artifact_factory, tmp_path: Path) -> None:
    artifact = artifact_factory()
    store = CacheStore(tmp_path)
    store.record(artifact, b"hello world")
    assert store.body(artifact.capture_id) == b"hello world"
    with pytest.raises(CacheError, match="could not be read"):
        store.body("sha256:" + "0" * 64)
    with pytest.raises(CacheError, match="could not be read"):
        store.replay("sha256:" + "0" * 64)
    assert not (tmp_path / "locks" / f"{'0' * 64}.lock").exists()


def test_default_cache_dir_uses_platform_environment(tmp_path: Path, monkeypatch) -> None:
    cache_environment = "LOCALAPPDATA" if cache_module.os.name == "nt" else "XDG_CACHE_HOME"
    monkeypatch.setenv(cache_environment, str(tmp_path))
    assert default_cache_dir() == tmp_path / "fetchseal"
