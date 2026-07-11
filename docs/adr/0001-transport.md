# ADR 0001: direct-IP standard-library HTTP/1.1 transport

## Decision

Use a narrow custom HTTP/1.1 transport over `socket` and `ssl`. Resolve through
an injectable resolver, validate all answers, connect directly to the selected
numeric IP with a family-specific socket, preserve the origin hostname for
Host/SNI/certificate verification, and compare `getpeername()` before sending
the request.

## Consequences

There is no hostname re-resolution inside a general HTTP client and no ambient
proxy/netrc behavior. HTTP/2 coalescing and cross-origin pooling do not exist.
The cost is a deliberately smaller HTTP compatibility surface that fails closed
on unsupported framing and encodings.
