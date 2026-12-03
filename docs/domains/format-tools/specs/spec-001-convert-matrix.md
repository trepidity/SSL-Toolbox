---
id: FMT-SPEC-001
type: specification
domain: format-tools
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [format-tools]
depends_on: []
external_dependencies: []
supersedes: []
superseded_by: []
---
# Convert matrix

## Scope
- Included: the `convert` subcommand (`ssl-toolbox-core::convert`).
- Excluded: Conversion of PKCS#12 and PKCS#7.

## Governing Records
- FMT-SPEC-002 — format detection.

## Inputs and Outputs
| From -> To | PEM | DER | Base64 (raw) |
| --- | --- | --- | --- |
| PEM | — | `pem_to_der` | `pem_to_base64` (76-char wrap) |
| DER | `der_to_pem` | — | (use DER -> PEM -> Base64) |
| Base64 | (use Base64 -> DER manually) | (decode Base64) | — |

The `convert` subcommand accepts `--format pem|der|base64`.

## States and Transitions
None.

## Interfaces
All conversions operate on X.509 certificates; PKCS#12 and PKCS#7 are inspected by `identify` but not converted by `convert`.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify at the CLI seam that each directly supported cell converts and round-trips an X.509 certificate; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §7.1. at commit 067d558.

## Open Questions
None.
