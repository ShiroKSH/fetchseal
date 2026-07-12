# FetchSeal implementation plan

## Scope

FetchSeal v0.1 compiles an untrusted public `http` or `https` URL into a bounded,
deterministically serialized, citation-ready `ContextArtifact`. Remote content
always remains untrusted data. The core does not execute active content, follow
document links, read ambient credentials, or use a browser, proxy, LLM, or
telemetry service.

## Architecture

1. `url.py` parses and normalizes a URL before DNS or network activity.
2. `resolver.py` resolves through an injectable resolver; each system lookup runs
   in an isolated worker behind one process-wide four-slot gate. `policy.py`
   classifies every answer, and one denied answer denies the request.
3. `transport.py` opens a fresh TCP connection directly to one validated IP;
   `_http11.py` owns bounded HTTP parsing, framing, and content decoding.
   For HTTPS it uses the original host for SNI and certificate verification.
   It checks `getpeername()` against the pinned address before sending the
   request, speaks bounded HTTP/1.1, handles redirects manually, and closes the
   origin connection after each response.
4. `extractors/` statically extract bounded text, HTML, JSON, and XML into
   deterministic sections and links. No subresources or active content run.
5. `artifact.py` builds and verifies immutable ContextArtifact v1 values using
   canonical JSON and SHA-256 fingerprints.
6. `cache.py` optionally records exact decoded bytes and artifact JSON using
   content-addressed paths, a cross-process per-capture lock, and atomic
   restricted-permission writes. It applies fixed read/write caps and one shared
   manifest/artifact/body verification path, preserves the first complete
   verified record, repairs incomplete first writes, and performs post-write
   readback. A POSIX child resets inherited process-local lock state before it
   enters the filesystem lock.
7. `client.py`, `async_client.py`, `api.py`, and `cli.py` expose sync, async,
   Python, and command-line interfaces. Async uses an isolated worker thread
   around the same audited sync core for strict behavioral parity in v0.1.

## Threat model

### Adversary controls

- the input URL, DNS answers and changes, redirect responses, status line,
  headers, compressed body, media type, and document structure;
- document text containing malicious model instructions;
- timing intended to exhaust sockets, CPU, memory, or storage;
- query values intended to leak through errors, logs, artifacts, or cache.

### Assets and trust boundaries

- protected assets: local/internal network reachability, cloud metadata and
  platform-service endpoints, process memory, local files, secrets,
  CPU/memory/time, artifact integrity;
- untrusted boundary: every URL, DNS answer, response byte, redirect, and
  extracted string;
- trusted in v0.1: local process, Python runtime, OS resolver/socket/TLS stack,
  explicitly supplied policy and cache directory;
- out of primary runtime scope: compromised OS, CA store, dependency, or local
  caller; supply-chain checks and minimal dependencies reduce but do not remove
  those risks.

## HTTP transport decision

Use a small standard-library HTTP/1.1 backend rather than a general client. A
family-specific socket connects directly to the already parsed numeric IP, so
the connection path cannot perform hostname resolution. An explicit verified
TLS client context uses the original host for SNI and certificate hostname
validation while ignoring ambient CA override variables. `getpeername()` is
normalized and compared with the pin before request bytes are written. A
bounded codec enforces status/header/body limits, rejects ambiguous framing,
and decodes only identity, gzip, or deflate with decoded-size and ratio limits.

This avoids unstable private resolver hooks and ambient proxy/netrc behavior.
HTTP/2 is not negotiated, connections are not pooled or reused across origins,
and redirects repeat normalization, resolution, validation, pinning, TLS, and
peer verification from scratch. If these socket guarantees are unavailable,
strict mode raises `TransportSecurityUnavailable`; it never falls back to a
preflight-only hostname request.

## Security invariants

- only absolute `http`/`https` URLs and `GET`/`HEAD`;
- no userinfo, control characters, backslash authority, encoded host, zone ID,
  ambiguous numeric address, invalid or lossy IDNA mapping, dotless/local host,
  invalid Unicode scalar, or URL overlong before or after percent encoding;
- only default ports unless the policy explicitly allows another;
- every DNS answer must be public and non-special; cloud platform-service
  addresses such as Azure WireServer and mixed answers fail closed;
- direct IP connection, original Host/SNI, verified certificate, exact peer pin;
- fresh connection and full policy evaluation for every redirect;
- no HTTPS downgrade, redirect loop, cookies, auth, proxy, netrc, or environment
  trust; no HTTP/2 coalescing or cross-origin connection reuse;
- bounded DNS concurrency, DNS/connect/first-byte/total time, informational
  responses, HTTP chunk records, aggregate headers, raw and decoded bytes,
  decompression ratio, JSON nodes, text, Markdown, heading paths, link URLs,
  locators, sections, links, and nesting; JSON/artifact structure is preflighted
  before eager parsing, redirect cardinality before traversal, and HTML
  normalization and URL joining before retaining output; parser/codec failures
  remain typed;
- no JS, CSS, SVG script, XSLT, external XML entity, browser, or subresource load;
- URLs in diagnostics, links, and stored metadata redact every query value
  without expanding output, omitting the query when necessary;
- persistent storage is opt-in, content-addressed, process-serialized,
  first-writer-wins, permission-limited, size-capped, and fully integrity-bound
  on both replay and direct body reads;
- CLI terminal rendering escapes text controls and emits JSON-valid escapes for
  C1 controls without changing file or pipe serialization;
- the capture hash binds every nonvolatile artifact field; `fetched_at` and
  `elapsed_ms` are intentional stable-ID exclusions; body, text, and section
  hashes are independently verified.

## Implementation stages

1. Packaging, error model, frozen models, URL normalization, IP policy.
2. Resolver and bounded pinned transport with redirect handling.
3. Static extractors and deterministic artifact construction.
4. Sync/async clients, top-level API, inspect and CLI.
5. Record/replay/diff, JSON Schema, conformance fixture, optional MCP adapter.
6. Security/unit/integration/CLI tests and coverage gates.
7. Documentation, CI matrix, release build, dependency audit, and attestation.
8. Lint, strict typing, test, schema, wheel/sdist, and package-content checks.

## Residual risks

- DNSSEC is not performed; DNS answers are constrained, pinned, and recorded but
  not authenticated. A public attacker-controlled IP remains permitted.
- Resolver process startup is not interruptible on every platform and adds to
  lookup latency; at most four isolated workers can be active.
- Async cancellation does not immediately stop its synchronous resolver thread;
  after worker startup, the subprocess timeout kills and reaps the isolated
  worker before releasing capacity.
- Certificate trust inherits the explicitly selected/default OS CA store; CA or
  OS compromise is out of scope.
- Public IP classification cannot determine whether unusual routing, NAT, or a
  local transparent proxy reaches a protected service. Peer pinning detects
  address changes, not routing-layer deception.
- HTTP/1.1 interoperability is intentionally narrow. Obsolete framing, unknown
  content encodings, protocol upgrades, trailers with unsafe syntax, and folded
  headers fail closed.
- Extraction is deterministic and bounded, not semantic truth preservation;
  HTML locators describe the normalized static parse, not original byte ranges.
- Cache serialization relies on ordinary local filesystem locking; network or
  userspace filesystems with weaker lock semantics are outside the v0.1 contract.
- Delimiters and advisory prompt-injection signals are annotations, not a model
  security boundary. Consumers must keep artifact content untrusted.
- Cache confidentiality depends on the trusted local account and filesystem;
  recording a URL/body is an explicit user decision.
