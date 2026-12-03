---
id: EPV-ADR-011
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Deliver EPV-PLAN-001 Tasks 2 and 3 inside EPV-PLAN-002

## Scope
Plan structure of effort EPV-EFF-001.

## Question and Context
After EPV-PLAN-001 Task 1, Jared asked for an at-risk verdict and CLI PQ support. PLAN-001 Tasks 2 (ops/CLI/docs) and 3 (GUI) touch the same files the new work touches. Also, the document migration Jared ordered moves ARCHITECTURE.md to history, so PLAN-001 Task 2's ARCHITECTURE.md edit is void.

## Decision
EPV-PLAN-001 ends after Task 1. EPV-PLAN-002 delivers the PLAN-001 Task 2/3 scope (per EPV-SPEC-001) together with EPV-SPEC-002; ARCHITECTURE.md is not edited — the records are the spec, and the migration (ARC-PLAN-001) retires ARCHITECTURE.md.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Fold into PLAN-002 | Each file changed once; one CLI/GUI pass | PLAN-001 closes partial |
| Run PLAN-001 T2/T3, then PLAN-002 | Plans stay as written | CLI/GUI/audit edited twice |

## Rationale
Avoids double work on the same rendering and audit code.

## Consequences
- Positive: one pass per front-end.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while writing EPV-SPEC-002 / EPV-PLAN-002; not reviewed by the owner. Conflicts: amends EPV-ADR-001 (proposed) where noted; read EPV-ADR-001..009, EPV-SPEC-001.

## Open Questions
None.
