# Residual risks

- DNS is not authenticated with DNSSEC. Pinning prevents a hostname re-resolution
  window, but an attacker-selected globally routed address is still public and
  permitted.
- OS resolver cancellation is not immediate on every platform. FetchSeal bounds
  caller-visible wait and process-wide concurrency, but up to four resolver
  workers may finish later. If all four remain blocked, later lookups fail
  closed until a slot returns.
- Cancelling an async fetch cannot forcibly stop its underlying synchronous
  worker. Resolver capacity remains reserved until DNS finishes; socket
  operations still use deadlines.
- OS routing, NAT, VPNs, transparent proxies, and unusual address translation can
  make a globally classified peer reach something unexpected. The peer check
  verifies the socket address, not the physical route.
- TLS trust inherits the selected/default CA store. A compromised CA, OS, or
  runtime is outside the primary threat model.
- HTTP/1.1 support is deliberately narrow. Some unusual but valid servers may be
  rejected rather than handled with a permissive fallback.
- Static extraction can omit layout or interactive content and HTML locators
  refer to the normalized parse, not byte-perfect source ranges.
- JSON, HTML, and XML parsing occurs only after decoded-body limits and adds
  structure/output-work budgets, but pathological inputs within every limit can
  still consume CPU.
- Offline diff uses repetition heuristics to bound ambiguous repeated sections;
  for such inputs alignment may be less precise while remaining deterministic.
- Delimiters, citations, and trust metadata do not enforce model behavior and do
  not solve prompt injection.
- Opt-in recordings contain remote body content. Filesystem permissions reduce
  exposure but do not protect against a compromised local account.
- Cache hashes and `capture_id` are integrity checks, not a MAC or signature. A
  local writer that can replace every bound file can recompute them.
- `capture_id` intentionally excludes `fetched_at` and `elapsed_ms`; those
  volatile fields do not prove freshness and require an external trusted record
  if their authenticity matters.
