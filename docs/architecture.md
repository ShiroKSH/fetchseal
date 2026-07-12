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
ceilings and hold a cross-process per-capture lock shared by replay and direct
body access. A verified existing capture wins without being rewritten; an
incomplete first write is replaced and read back through the same bounded
verification path. After a POSIX fork, the child resets the inherited
process-local lock registry before acquiring the filesystem lock.

System DNS work uses one process-wide four-slot gate and one isolated worker
process per lookup. After worker startup, a timeout kills and reaps it before
its slot is released, preventing abandoned operating-system calls from starving
unrelated requests. HTTP parsing bounds chunk records as well as informational
responses, aggregate headers, and bodies, and exposes only the final response.
TLS requires authenticated shutdown for close-delimited bodies.

The async API runs the same sync core in an isolated worker thread. This keeps
one security implementation and exact sync/async behavior in v0.1. Native async
sockets are a possible later backend only if they preserve all pinning and peer
verification invariants.

Core uses only the Python standard library. HTML uses `html.parser`; XML rejects
DTD/entity declarations and enforces structure limits while parsing; JSON depth,
root cardinality, and total node count are scanned before eager parsing. CLI and
cache artifact JSON additionally preflight the object root, container breadth
and count, and total values; model import rejects oversized redirect chains
before traversing entries. No extractor performs network access.
Codec, Unicode, JSON parse, and JSON render failures are mapped to typed
`ExtractionError` values. HTML collapsed and preserved whitespace normalization
streams input and charges output before retaining substrings; oversized link
targets are rejected before URL joining. Text, Markdown, heading paths, link
URLs, and locator construction spend aggregate character budgets before
retaining output.
ContextArtifact v1 import, canonical serialization, verification, hashing, and
offline diff also enforce fixed collection, URL, final-status, and nested
aggregate ceilings, including valid Unicode scalar values.
