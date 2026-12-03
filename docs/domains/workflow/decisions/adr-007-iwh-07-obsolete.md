---
id: WFL-ADR-007
type: decision
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: []
external_dependencies: []
supersedes: []
superseded_by: []
---
# The `NewConfig` replay fallback item is obsolete

## Scope
Workflow records reconciled after ARC-PLAN-001.

## Question and Context
WFL-SPEC-005 kept an open question for the board's IWH-07 fix (`NewConfig` replay falls back for jobs without `replay_data`), but nothing reads `replay_data` since the interactive menu was removed in 2.1 (WFL-ADR-001) and `NewConfig` jobs record none.

## Decision
IWH-07 is not part of the contract: there is no replay consumer to fall back. WFL-SPEC-005 keeps only the implemented behaviours (format stored for convert jobs, profile copied on apply, old jobs load). A future replay consumer gets its own specification.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Contract matches what a user expects | See Consequences |
| Keep the open question | Nothing dropped | An open question about code that does not exist |

## Rationale
Root-cause fix over documenting a defect.

## Consequences
- Positive: no open question left on the contract.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating ARC-PLAN-001 reconciliation findings (.superpowers/sdd/plan-001-records-migration/reconcile-report.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: amends WFL-ADR-004 (proposed); read WFL-SPEC-005, WFL-ADR-001.

## Open Questions
None.
