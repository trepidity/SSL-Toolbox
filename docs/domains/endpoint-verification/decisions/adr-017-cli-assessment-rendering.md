---
id: EPV-ADR-017
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# CLI assessment rendering details

## Scope
Observable CLI layout EPV-SPEC-001/002 left open.

## Question and Context
The spec fixed box titles and line formats but not: a header inside the PQ box, colouring extent, status labels, the blank separator.

## Decision
The `Post-Quantum Key Exchange` box starts with `│  PQ key exchange groups:` and follows `TLS Version Support`; verdict, PQ-safe and CRITICAL/WARNING lines are coloured whole-line; `<Status>` prints the enum variant name (`Hybrid`, `Vulnerable`, `PostQuantum`, `Unknown`); the separator inside the assessment box is a bare `│`.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As implemented | Tested; consistent with existing boxes | None |
| Re-spec each string | Owner-visible | Churn |

## Rationale
Matches the existing display.rs conventions.

## Consequences
- Positive: consistent terminal output.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-002 Task 2 (commit 8061685; live output in docs/evidence/EPV-PLAN-002/, untracked); not reviewed by the owner. Conflicts: EPV-SPEC-002 Error Behavior assumed exit 1 on a failed connection — corrected in the same commit; read EPV-ADR-004, EPV-SPEC-001/002.

## Open Questions
None.
