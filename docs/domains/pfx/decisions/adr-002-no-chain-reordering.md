---
id: PFX-ADR-002
type: decision
domain: pfx
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [pfx, format-tools]
depends_on: [PFX-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Do not re-order certificate chains at build or view time

## Scope
`create_pfx` chain handling and `view-cert` ordering.

## Question and Context
`create_pfx` treats the last PEM in a multi-cert file as the leaf and every earlier cert as a chain entry — a positional convention, not a graph walk. A user who concatenates the chain bottom-up ends up with an inverted bundle. Should the tool re-order?

## Decision
No re-ordering. "Leaf is last" is a positional rule. `view-cert` follows the same principle: `extract_cert_chain_details` preserves PEM bundle order exactly as loaded from disk. The display layer may annotate roles (leaf/intermediate/root) when the adjacent issuer relationships make the direction obvious, but it must not reorder the certificates to force a preferred orientation.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Positional, no re-ordering (chosen) | Predictable; matches `cat leaf.crt chain.crt > bundle.pem`; responsibility on the file's author | Inverted bundles stay inverted |
| Smart re-order | Fixes some inputs | Would silently fix some inputs and subtly corrupt others (intermediate with matching CN but different serial, cross-signed CAs) |

## Rationale
Accepted because: certificate files are already ambiguous enough; a "smart" re-order would silently fix some inputs and subtly corrupt others. The rule "leaf is last" matches every `cat leaf.crt chain.crt > bundle.pem` convention in the wild, is easy to document, and puts responsibility on the file's author rather than a heuristic.

## Consequences
- Positive: No heuristic corruption.
- Negative: User-supplied order errors persist.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (No certificate chain re-ordering at build time). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
The `view-cert` ordering rule is not a PFX behavior; it is recorded here because the legacy text states it under the same tradeoff. No other domain record covers `view-cert`.
