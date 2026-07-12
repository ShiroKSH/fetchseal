# Security guarantees

Strict mode allows only absolute HTTP(S) GET/HEAD requests. It rejects control
characters, whitespace, invalid Unicode scalar values, userinfo, backslash
authorities, encoded hosts, zone IDs, malformed or lossy IDNA mappings,
ambiguous numeric IPv4, dotless/local names, special IP ranges, cloud metadata
and platform-service addresses including Azure WireServer, mixed public/private
DNS answers, and unapproved ports. IPv4-mapped IPv6 and well-known NAT64
embeddings repeat the IPv4 classification. Unicode hosts are NFC-normalized and
must survive a lowercase IDNA encode/decode round trip unchanged. The
8,192-character URL limit is checked again after non-ASCII path and query
characters are percent-encoded.

The connector receives the selected numeric address, never the hostname, and
opens a family-specific IPv4 or IPv6 socket without a resolver call. HTTPS
wraps that connected socket using the original hostname for SNI and certificate
verification. The actual peer address must equal the selected address before
the request is sent. Redirects reject raw whitespace/control characters, close
the old socket, and repeat every check.
Strict TLS loads an explicit policy CA file or the operating-system/compiled CA
store directly; `SSL_CERT_FILE` and `SSL_CERT_DIR` do not alter that choice.

HTTP/1.1 parsing rejects conflicting framing, malformed or non-ASCII
`Content-Length`, unsupported transfer/content encodings, obsolete header
folding, excessive chunks or headers, oversized bodies, trailing compressed
data, TLS truncation, and decoded-size or compression-ratio violations.
Informational responses are bounded and share the final response's aggregate
header budget; protocol switching is denied. Static extractors enforce JSON
root/node ceilings before eager parsing and structural, text, Markdown,
heading-path, link-URL, locator, whitespace-normalization, and rendering limits
before retaining attacker-controlled output. Oversized `href` values are
rejected before URL joining. Charset, invalid Unicode scalar, JSON parse, and
JSON render failures surface as typed `ExtractionError` values.

At most four isolated system-resolver workers can be active. After worker
startup, its subprocess timeout kills and reaps it before returning the slot to
unrelated callers. Exported
request, redirect, and HTML-link URLs replace every query value with `REDACTED`
only when doing so cannot expand the URL; otherwise they omit the query. Only
the in-memory wire request keeps original values. Imported v1 artifacts enforce
fixed collection, URL, text, nested aggregate, and final status ceilings before
canonical serialization, verification, hashing, or offline diffing.

Cache record and read paths cap manifests at 64 KiB, decoded bodies at 8 MiB,
and artifact JSON at 128 MiB. Before parsing, CLI and cache artifact inputs
require an object root and bound depth, per-container breadth, total containers,
and total values. Model import enforces redirect-chain length before traversing
entries. Replay and direct body reads use the same cross-process per-capture lock
and bounded loader. The first complete, verified record for a stable capture ID
is retained; later records do not replace its volatile fetch timing. Every read
verifies the manifest, hashes, capture/content identifiers, artifact, and body
binding before returning data.

CLI text and Markdown escape terminal controls. Interactive JSON/JSONL output
escapes C1 controls with JSON-valid `\u` sequences; file and pipe output keeps
the deterministic serialized form.

No ordinary CLI option disables certificate validation, IP policy, peer checks,
or redirect revalidation. A platform that cannot provide peer verification
fails with `transport_security_unavailable`.
