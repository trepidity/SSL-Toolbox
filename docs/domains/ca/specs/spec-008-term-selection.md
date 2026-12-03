---
id: CA-SPEC-008
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-ADR-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo term selection

## Scope
- Included: `submit_csr` term selection.
- Excluded: None.

## Governing Records
- CA-ADR-002 — longest term by default.

## Inputs and Outputs
`submit_csr` fetches the profile list, finds the profile whose ID matches `options.product_code` (or the configured default), and selects a term:

- If `options.term_days` is `Some(t)`, that value is sent as-is.
- Otherwise, the largest value in `profile.terms` is selected.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
| Condition | Observable response |
| --- | --- |
| Missing profile, or an empty `terms` list | Hard error |

## Verification Obligations
1. V-1 — Verify against fixtures that an explicit `term_days` is sent unchanged and `None` selects the maximum; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §9.5. at commit 067d558.

## Open Questions
None.
