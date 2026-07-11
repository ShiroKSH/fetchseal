# ADR 0002: frozen dataclasses and canonical JSON

## Decision

Represent ContextArtifact v1 with frozen, slotted dataclasses and explicit
serialization. Use standard-library canonical JSON and SHA-256. Keep Pydantic
and model SDKs out of the core API.

## Consequences

Artifacts are portable and deterministic without runtime framework coupling.
Schema evolution must be explicit; new incompatible fields require a new schema
version and conformance fixtures.
