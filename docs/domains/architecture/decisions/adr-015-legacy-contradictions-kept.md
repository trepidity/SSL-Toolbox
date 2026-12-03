---
id: ARC-ADR-015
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
# Contradictions inside ARCHITECTURE.md are kept verbatim as open questions, not resolved

## Scope
ARC-PLAN-001 records migration.

## Question and Context
ARCHITECTURE.md contradicts itself and the repo in places (CA token cache vs no cache; CollectFormat 3 vs 7 variants; five vs six config layers; trait lacking `test_auth`; module table predating vault/ldap/assessment; `--no-verify` vs `validation: None`; CLI-only releases vs published Windows installers).

## Decision
Each contradicting statement is migrated verbatim and raised as an Open Question in its record (CA-SPEC-001/002/004/007/012, CSR-SPEC-001, ARC-SPEC-004, ARC-REQ-007, ARC-ADR-009, EPV-SPEC-106, WFL-SPEC-005/006) for Jared; the migration resolves none.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Follows ARC-PLAN-001 | See Consequences |
| Resolve each against the code | Records match the code now | Agent decides product behaviour without the owner; larger, riskier migration |

## Rationale
A migration moves knowledge; resolving conflicts is the owner's call.

## Consequences
- Positive: migration complete without owner input.
- Negative: Several records carry known-stale or conflicting text until Jared rules.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Sonnet implementer, recorded by the Opus controller) on Jared's behalf on 2026-12-03 while executing ARC-PLAN-001 (commits d8432a6..cf10547); not reviewed by the owner. Conflicts: none found; read the architecture decision index and ARC-PLAN-001.

## Open Questions
None.
