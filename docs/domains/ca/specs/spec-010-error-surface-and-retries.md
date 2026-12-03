---
id: CA-SPEC-010
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [ARC-REQ-010]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo error surface and retries

## Scope
- Included: error handling of Sectigo calls.
- Excluded: None.

## Governing Records
- ARC-REQ-010 — no retry.

## Inputs and Outputs
There is no automatic retry.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
| Condition | Observable response | Recovery |
| --- | --- | --- |
| Any non-2xx response | `anyhow::Error` with status and body text (status and body also printed on submit errors; body only printed on list/collect errors when `--debug` is set) | Re-run |
| Bearer token 401 | Propagates as an error | The caller re-runs the command to get a fresh token |

## Verification Obligations
1. V-1 — Verify against fixtures that a non-2xx response yields an error with status and body; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §9.7. at commit 067d558.

## Open Questions
None.
