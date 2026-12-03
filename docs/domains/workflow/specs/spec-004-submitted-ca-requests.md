---
id: WFL-SPEC-004
type: specification
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow, ca]
depends_on: [WFL-ADR-002, WFL-ADR-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Submitted CA requests list

## Scope
- Included: `UiState.ca_requests`, `push_ca_request`, `CaListRequests`.
- Excluded: None.

## Governing Records
- WFL-REQ-002 — retain request IDs.
- WFL-ADR-002 — persistence failure swallowed.
- WFL-ADR-003 — known seam gap.

## Inputs and Outputs
`UiState.ca_requests` keeps the last 50 submissions — ID, subject CN, description, profile, CSR path, timestamp — newest first, so the collect step can offer them back rather than sending the user to the CA console.

Recording happens in `ssl-toolbox-ops`, not in a front-end, which is why an ID submitted from the desktop app is visible to `ssl-toolbox ca requests` and vice versa. Re-submitting a CSR after a CA-side error can return an ID already on the list; `push_ca_request` refreshes that entry in place rather than duplicating it.

## States and Transitions
None.

## Interfaces
Read path: `CaListRequests` (`ssl-toolbox ca requests`).

## Error Behavior
A persistence failure is swallowed (WFL-ADR-002).

## Verification Obligations
1. V-1 — Verify at the ops-executor seam the list ordering, dedup and truncation rules and the read path `CaListRequests`; expected result: yes. The write path runs only after a successful CA submission and is a known seam gap (WFL-ADR-003).

## Evidence
Source: ARCHITECTURE.md §10.3a. at commit 067d558.

## Open Questions
None.
