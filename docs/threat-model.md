# Threat model

## Adversary

The attacker may control the submitted URL, DNS answers and rebinding attempts,
redirect status and Location values, response status/headers/body, transfer and
chunk framing, compression, media type, markup depth, JSON/artifact cardinality,
and embedded model instructions. The attacker seeks internal, metadata, or cloud
platform-service access, resource exhaustion, secret disclosure via
diagnostics/cache, parser confusion, or an artifact that passes verification
after tampering.

## Assets

- local and private network boundaries;
- cloud metadata, platform-service endpoints, and local services;
- process availability and bounded CPU/memory/time;
- local files, environment credentials, cookies, and proxy credentials;
- recorded content confidentiality and artifact integrity.

## Trust boundaries

Every URL component, DNS result, redirect, HTTP byte, compressed stream,
document node, extracted string, and cached file read is untrusted. The local
caller, configured policy/cache directory, Python process, operating system,
resolver, socket stack, TLS implementation, and CA store are trusted for v0.1.

Compromised dependencies, Python, OS, CA store, or local account are outside the
primary runtime threat model. Minimal dependencies, CI scanning, dependency
audits, and release attestations are supply-chain mitigations, not proof against
those compromises.

Remote text can contain instructions intended for an AI consumer. FetchSeal
preserves that text and labels it as untrusted data. It does not decide whether
the text is benign and does not grant trust based on content scanning.
