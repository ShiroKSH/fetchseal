# Security policy

## Supported versions

Security fixes target the default branch and the latest pre-1.0 release line.
Older alpha releases may require upgrading.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use the repository's
private security-advisory reporting channel. Include affected version or commit,
impact, reproduction steps, and any suggested mitigation. Do not include live
credentials or third-party data.

The maintainer will acknowledge a usable report, investigate it, coordinate a
fix and disclosure where warranted, and credit reporters who want attribution.
Response and release timing depends on severity, reproducibility, and maintainer
availability; this policy does not promise a fixed deadline.

Only test systems and URLs you own or are explicitly authorized to assess.

## Scope

Especially useful reports include URL-parser confusion, SSRF bypasses, DNS or
peer-pin failures, TLS-hostname mistakes, request smuggling, limit bypasses,
decompression bombs, XML entity behavior, cache traversal or disclosure, and
artifact-integrity gaps. Remote content remaining malicious or misleading after
correct classification as untrusted is not, by itself, a FetchSeal vulnerability.
