---
id: PFX-SPEC-003
type: specification
domain: pfx
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [pfx]
depends_on: [PFX-SPEC-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# PFX modern-to-legacy conversion

## Scope
- Included: `create_pfx_legacy_3des`.
- Excluded: A dedicated legacy-to-modern operation (not provided).

## Governing Records
- PFX-SPEC-001 — profiles.

## Inputs and Outputs
`create_pfx_legacy_3des(input_pfx_bytes, input_password, output_file, output_password)` parses an existing PFX, extracts the private key and leaf cert (plus any CA chain), and rebuilds a fresh PKCS#12 container under the legacy profile.

The reverse direction (legacy to modern) is not a dedicated operation; re-running `pfx` with the unpacked key and cert produces a modern PFX.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
| Condition | Observable response |
| --- | --- |
| Input PFX has no private key (chain-only) | Hard error |

## Verification Obligations
1. V-1 — Verify at the ops-executor seam that a chain-only PFX is rejected and a key-bearing PFX is rebuilt with the legacy profile; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §5.3. at commit 067d558.

## Open Questions
None.
