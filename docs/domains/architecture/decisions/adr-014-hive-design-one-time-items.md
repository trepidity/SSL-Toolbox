---
id: ARC-ADR-014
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
# The hive design's deliverables, execution order and success criteria map to no ongoing record

## Scope
ARC-PLAN-001 records migration.

## Question and Context
The adoption design's one-time task list has no ongoing obligation.

## Decision
Only the hive design's ongoing rules become records (ARC-REQ-001..006, ARC-ADR-002/003); its Deliverables, Execution Order and Success Criteria stay in the history copy, noted in its `## Records` table.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Follows ARC-PLAN-001 | See Consequences |
| Record them as requirements | Nothing dropped | Creates requirements already satisfied and never re-checked |

## Rationale
A completed one-time task governs nothing.

## Consequences
- Positive: migration complete without owner input.
- Negative: None beyond the history copy.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Sonnet implementer, recorded by the Opus controller) on Jared's behalf on 2026-12-03 while executing ARC-PLAN-001 (commits 24dcc13..2a30860); not reviewed by the owner. Conflicts: none found; read the architecture decision index and ARC-PLAN-001.

## Open Questions
None.
