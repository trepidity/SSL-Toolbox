---
id: ARC-ADR-012
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture]
depends_on: [ARC-PLAN-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Legacy sections are placed in the domain of the capability they describe

## Scope
ARC-PLAN-001 records migration.

## Question and Context
Where ARCHITECTURE.md sections straddle domains (§3 credentials and vault, §3.1/§10.2 state.json, §2.3/§2.4 crate surfaces), which domain owns the record.

## Decision
§3 in full, including credential resolution and the vault, goes to key-csr (as ARC-PLAN-001 lists it), with CA records citing it; state.json (§3.1, §10.2) goes to workflow (WFL-SPEC-002); crate surfaces (§2.3, §2.4) go to architecture (ARC-SPEC-005/006).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Follows ARC-PLAN-001 | See Consequences |
| Split §3 across key-csr and ca | Closer to CA consumers | Splits one cohesive contract across two domains |

## Rationale
The plan's domain list governs; one contract stays in one file.

## Consequences
- Positive: migration complete without owner input.
- Negative: Records about CA credentials live in key-csr; CA readers follow the citation.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Sonnet implementer, recorded by the Opus controller) on Jared's behalf on 2026-12-03 while executing ARC-PLAN-001 (commits 24dcc13..2a30860); not reviewed by the owner. Conflicts: none found; read the architecture decision index and ARC-PLAN-001.

## Open Questions
None.
