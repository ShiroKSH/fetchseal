# Architecture

The data path is intentionally linear:

```text
URL -> normalize -> policy -> resolve all -> classify all -> select IP
    -> connect to IP -> verify peer -> bounded HTTP/1.1 -> static extraction
    -> sections/citations -> hashes/provenance -> ContextArtifact
```

`SecureTransport` owns connection orchestration, DNS pinning, redirect
revalidation, TLS, and peer verification. The private `_http11` codec owns
status/header parsing, response framing, and bounded content decoding. It does
not expose arbitrary methods and opens a fresh connection for every origin and
redirect. Complete response headers stay inside the transport/extractor path;
the artifact records only a deterministic non-sensitive subset. `Client` turns
a completed bounded response into an immutable artifact. Optional recording
happens only after artifact verification. Cache writes preflight fixed size
ceilings, use atomic files, and read the complete capture back through the same
bounded verification path used by replay and direct body access.

System DNS work uses one process-wide four-slot resolver gate. A timed-out or
cancelled lookup keeps its slot until the operating-system call actually
finishes, so callers fail closed without unbounded thread growth. HTTP parsing
consumes a bounded sequence of informational responses under one aggregate
header budget and exposes only the final response. TLS requires authenticated
shutdown for close-delimited bodies.

The async API runs the same sync core in an isolated worker thread. This keeps
one security implementation and exact sync/async behavior in v0.1. Native async
sockets are a possible later backend only if they preserve all pinning and peer
verification invariants.

Core uses only the Python standard library. HTML uses `html.parser`; XML rejects
DTD/entity declarations and enforces structure limits while parsing; JSON
nesting is scanned before parsing. No extractor performs network access.
Codec, Unicode, JSON parse, and JSON render failures are mapped to typed
`ExtractionError` values. HTML collapsed and preserved whitespace normalization
streams input and charges output before retaining substrings; oversized link
targets are rejected before URL joining. Text, Markdown, heading paths, link
URLs, and locator construction spend aggregate character budgets before
retaining output.
ContextArtifact v1 import, canonical serialization, verification, hashing, and
offline diff also enforce fixed collection, URL, final-status, and nested
aggregate ceilings, including valid Unicode scalar values.
