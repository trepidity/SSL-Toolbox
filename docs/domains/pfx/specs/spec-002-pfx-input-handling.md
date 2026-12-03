---
id: PFX-SPEC-002
type: specification
domain: pfx
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [pfx]
depends_on: [PFX-ADR-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# PFX input handling

## Scope
- Included: inputs to `create_pfx` and the legacy builders.
- Excluded: None.

## Governing Records
- PFX-ADR-002 — no chain re-ordering.

## Inputs and Outputs
| Input | Rule |
| --- | --- |
| Private key | PEM, unencrypted or encrypted. If parsing unencrypted fails, a passphrase is required |
| Certificate | PEM. `X509::stack_from_pem` is used so concatenated PEM bundles are handled as chains. If multiple certs are present, the last cert in the file is treated as the leaf and all prior certs become the CA chain; the `--chain` argument is ignored in that case |
| Chain | Optional separate PEM file, used only when the cert file contains exactly one certificate |

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
| Condition | Observable response |
| --- | --- |
| Encrypted key and no password | Error: "Private key is encrypted but no password was provided" |

## Verification Obligations
1. V-1 — Verify at the ops-executor seam: a bundle with the leaf last builds a correct PFX and ignores `--chain`; an encrypted key without a password returns the quoted error; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §5.2. at commit 067d558.

## Open Questions
None.
