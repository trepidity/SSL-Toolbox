---
id: ARC-SPEC-006
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture, ca]
depends_on: [ARC-SPEC-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo crate (`ssl-toolbox-ca-sectigo`) boundary

## Scope
- Included: crate `ssl-toolbox-ca-sectigo`.
- Excluded: The Sectigo API contracts (CA-SPEC-004 .. CA-SPEC-012).

## Governing Records
- CA-SPEC-004 — authentication (credentials are handed in).
- ARC-SPEC-008 — feature gate matrix.

## Inputs and Outputs
The crate is handed a client ID and secret by `ssl-toolbox-ops`; it does not resolve credentials itself. It implements `CaPlugin` against the Sectigo Certificate Manager REST API. Depends on `reqwest` (blocking, JSON) and `dotenvy`.

## States and Transitions
None.

## Interfaces
Compiled only when the `sectigo` feature is enabled on the CLI crate (the flag is re-exported onto `ssl-toolbox-ops`; ARC-SPEC-008).

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify by building with `--no-default-features`; expected result: the crate is not built and `reqwest` is not compiled.

## Evidence
Source: ARCHITECTURE.md §2.4. at commit 067d558.

## Open Questions
The legacy text says the feature is "enabled on the CLI crate" here and "on either front-end" in §2.6; ARC-SPEC-008 keeps the §2.6 wording.
