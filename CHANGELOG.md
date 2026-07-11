# Changelog

## Unreleased

## 0.1.0a1 - 2026-07-11

- Publish PEP 639 license metadata and project links, and allow GitHub prereleases without enabling PyPI publishing.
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
