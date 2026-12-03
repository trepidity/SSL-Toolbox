---
id: EPV-SPEC-106
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-102]
external_dependencies: []
supersedes: []
superseded_by: []
---
# `--no-verify` semantics

## Scope
- Included: the `--no-verify` flag on verify commands.
- Excluded: None.

## Governing Records
- EPV-SPEC-102 — validation fields.

## Inputs and Outputs
`--no-verify` disables chain validation only. Hostname match, expiry, negotiated cipher, version probing, and chain extraction are all still performed and reported.

## States and Transitions
None.

## Interfaces
The `validation` field is `None` when `--no-verify` is passed; otherwise it contains all three sub-checks (EPV-SPEC-102).

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify against a real endpoint (ARC-ADR-010) that with `--no-verify` the cipher, version probing and chain are reported and `validation` is `None`; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §6.6. at commit 067d558.

## Open Questions
The legacy text says `--no-verify` disables chain validation only yet sets the whole `validation` field to `None` (hostname and expiry are then also not reported as a validation result). Kept as written; EPV-ADR-012 (validation failures in the verdict) interacts with this.
