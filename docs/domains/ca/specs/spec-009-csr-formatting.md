---
id: CA-SPEC-009
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# CSR formatting for Sectigo

## Scope
- Included: the `csr` field of the enroll request.
- Excluded: None.

## Governing Records
- CA-SPEC-006 — submit endpoint.

## Inputs and Outputs
The CSR PEM passed to `submit_csr` has its `-----BEGIN`/`-----END` lines stripped and all body lines concatenated into a single base64 blob before being placed in the JSON payload. This matches the Sectigo API contract (`csr` is a plain base64 string, not PEM).

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify against fixtures that the `csr` field in the enroll body has no armor and no line breaks; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §9.6. at commit 067d558.

## Open Questions
None.
