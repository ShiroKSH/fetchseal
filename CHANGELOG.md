# Changelog

## 0.1.0a4 - Unreleased

## 0.1.0a3 - 2026-07-13

- Publish FetchSeal to PyPI through GitHub OIDC trusted publishing and document direct installation with `pip`.

## 0.1.0a2 - 2026-07-12

- Run each system DNS lookup in an isolated, four-slot-bounded worker process; after startup, a timeout kills and reaps the worker before releasing resolver capacity.
- Serialize cache reads and records across threads, processes, and POSIX forks; reuse the first verified capture and repair incomplete first writes.
- Reject non-ASCII `Content-Length` digits with a typed network error instead of leaking `ValueError`.
- Deny Azure WireServer before connection, including IPv4-mapped IPv6 and NAT64 embeddings.
- Bound HTTP chunk counts and reject over-broad JSON, artifact structures, and redirect chains before eager parsing or traversal.
- Publish PEP 639 license metadata and project links, and allow attested GitHub prereleases only from tags on the default branch without enabling PyPI publishing.

## 0.1.0a1 - 2026-07-11

- Ignore malformed HTML link authorities and translate malformed redirect authorities into typed errors instead of leaking `ValueError`.
- Bound informational HTTP responses and DNS resolver concurrency; reject ragged TLS EOF.
- Redact every query value from exported request, redirect, and HTML-link URLs without output expansion; omit a query when placeholders would make it larger.
- Bound extractor text, Markdown, heading, link-URL, locator, and render work; enforce nested v1 artifact, collection, URL, and final-status ceilings before serialization, verification, hashing, or diffing.
- Reject lossy IDNA host mappings; return typed extraction failures for invalid charsets, Unicode decoding, and non-renderable JSON numbers.
- Reject invalid Unicode scalars and post-encoding oversized URLs; preflight HTML whitespace normalization and link joining before attacker-sized allocations; escape C1 controls in interactive JSON output.
- Bound cache manifest/body/artifact reads and writes; make replay and direct body access verify the complete manifest, artifact, capture/content ID, hash, and body binding.
- Refactor transport into pinned connection orchestration and a bounded HTTP/1.1 codec; close redirect, decompression, no-body response, and total-deadline edge cases.
- Make artifact decoding schema-strict, preflight CLI and cache JSON nesting, and bind every nonvolatile field into the capture fingerprint, intentionally excluding fetch time and latency for stable IDs and regenerating pre-release capture IDs.
- Bound HTML/XML structure and aggregate extraction work before materializing attacker-controlled output.
- Harden URL/IP policy, numeric resource limits, compressed framing, terminal output, and MCP serialization limits.
- Report ordinary section edits as `changed` in offline artifact diffs instead of unrelated add/remove pairs.
- Initial FetchSeal library, CLI, artifact schema, bounded pinned transport, static extractors, offline replay, and security documentation.
