# ContextArtifact v1

The schema version is `1.0`; the normative JSON Schema is
`schemas/context-artifact-v1.schema.json`.

`content_id` is `sha256:` plus the SHA-256 of exact bytes after HTTP content
decoding. `capture_id` hashes canonical JSON containing every nonvolatile
semantic field in the artifact: request and response metadata, provenance,
trust metadata, extracted content, sections, links, warnings, and policy
decisions. It excludes only `fetched_at`, `elapsed_ms`, and `capture_id` itself.
Changing any other field without updating the fingerprint makes `verify()` fail.
The fingerprint is an integrity checksum, not a signature or MAC. A party that
can rewrite an artifact can also recompute its hashes; origin authentication
requires a separate signing layer.

This full-field fingerprint replaces the earlier pre-release subset fingerprint.
Draft captures produced by older builds must be recorded again; verification
does not fall back to the weaker legacy algorithm.

Section order follows the normalized static document. Plain-text locators are
character ranges; HTML locators are deterministic paths in the parser's
normalized tree; JSON locators are JSON Pointers; XML locators are element paths
with sibling indices and leaf-value sections (or one root fallback when no leaf
has text). HTML locators are not byte offsets.

A citation ID is `S` plus zero-padded document order and the first eight hex
characters of SHA-256 over normalized section text, a NUL separator, and the
locator. Section `sha256` hashes section text alone.

Canonical serialization is UTF-8 JSON with sorted keys, no insignificant
whitespace, and non-finite numbers disabled.

ContextArtifact v1 fixes portable resource ceilings:

- final response status `200..599`;
- 8,192 characters per request or link URL;
- 2,000 sections, 5,000 links, 64 redirects, 64 selected headers, 256 warnings,
  and 4,096 top-level policy decisions;
- 64 heading items per section and 64 policy decisions per redirect;
- 2,000,000 characters each for content text, Markdown, aggregate section text,
  section locator/heading data, link text, link URLs, link locators, and all
  remaining auxiliary strings.

All artifact strings must contain Unicode scalar values; isolated surrogate
code points are rejected before hashing or UTF-8 serialization.

Import, canonical serialization, verification, capture-ID computation, and
offline diff reject artifacts above applicable ceilings before hashing,
serialization, or sequence matching. JSON Schema expresses per-field and
collection limits; model preflight additionally enforces cross-item aggregates.
