---
id: WFL-SPEC-003
type: specification
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Active profile

## Scope
- Included: `workflow.active_profile`.
- Excluded: None.

## Governing Records
- WFL-SPEC-002 — state.

## Inputs and Outputs
A profile is a named configuration bundle for a specific cert subject (the value of `workflow.active_profile`). Selecting a profile scopes prompts to that profile's recent artifacts. Profile names are free-form strings; there is no registry of profile names outside what has been stored in state.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify at the persisted-state seam that selecting a profile scopes the recent artifacts offered; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §10.3. at commit 067d558.

## Open Questions
None.
