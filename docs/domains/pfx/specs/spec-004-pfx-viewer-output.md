---
id: PFX-SPEC-004
type: specification
domain: pfx
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [pfx]
depends_on: [PFX-REQ-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# PFX viewer output contract

## Scope
- Included: `view-pfx` (`extract_pfx_bundle_details`).
- Excluded: None.

## Governing Records
- PFX-REQ-001 — profiles and viewer outcomes.

## Inputs and Outputs
For each certificate in the bundle `view-pfx` reports:

- Common Name
- Subject Alternative Names (DNS, IP, Email, URI)
- Not-before / not-after
- Issuer CN (or Organization if no CN)
- Signature algorithm
- Public key bits
- Serial number (hex)
- SHA-1 and SHA-256 fingerprints (colon-delimited)

Plus a `PrivateKeySummary` block containing `present`, `algorithm` (`RSA`/`DSA`/`DH`/`EC`/`Unknown`), `key_size_bits`, `security_bits`, and `matches_leaf_certificate` (determined by comparing the PFX private key's public part against the leaf cert's public key).

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
| Condition | Observable response |
| --- | --- |
| Empty cert list | Hard error: "No certificates found in PFX file" |
| PFX with no private key | Permitted; `present` is `false` |

## Verification Obligations
1. V-1 — Verify at the ops-executor seam that every listed field is present for a multi-cert PFX, that `matches_leaf_certificate` reflects the key/leaf comparison, and that the two error/edge rows hold; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §5.4. at commit 067d558.

## Open Questions
None.
