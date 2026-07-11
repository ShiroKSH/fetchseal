# Policies

`StrictPolicy` is the default. `CustomPolicy` can narrow domains and explicitly
add non-default ports; it does not turn off public-address enforcement.

```python
from fetchseal import Client, CustomPolicy

policy = CustomPolicy(
    allowed_domains=("example.com",),
    allowed_ports=(8443,),
)
with Client(policy=policy) as client:
    artifact = client.fetch("https://docs.example.com:8443/")
```

Domain entries are NFC-normalized, lowercased, IDNA-encoded, deduplicated, and
match the exact domain plus its subdomains. A Unicode domain must survive the
IDNA encode/decode round trip unchanged; lossy mappings are rejected rather
than silently aliased to another allowlist entry. Ports are validated and
deduplicated. A port is implicit only for its scheme (`80` for HTTP, `443` for
HTTPS); every other port requires an explicit allowlist entry. Every resolved
answer must pass address classification. Custom CA files are explicit Python
policy; the ordinary CLI does not offer CA or TLS-disable arguments. Strict
mode ignores ambient `SSL_CERT_FILE` and `SSL_CERT_DIR` overrides.

`FetchLimits` can narrow ContextArtifact v1 output ceilings but cannot raise
them above 2,000,000 extracted characters, 2,000 sections, or 5,000 links.
