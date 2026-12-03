---
id: WFL-ADR-006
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
# The workspace scan stops at 200 files

## Scope
Workflow records reconciled after ARC-PLAN-001.

## Question and Context
WFL-SPEC-006 states the scan is capped at 200 files, but the code checks the cap only between directories, so one directory can push a result past 200.

## Decision
The workspace scan never returns more than 200 files: the cap is checked before each file is added, and descent stops when it is reached. A test covers the cap and the depth limit (WFL-SPEC-006 V-1).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Contract matches what a user expects | See Consequences |
| Document the soft cap | No code change | A large directory makes the scan unbounded |

## Rationale
Root-cause fix over documenting a defect.

## Consequences
- Positive: no open question left on the contract.
- Negative: A directory with more than 200 files is truncated at 200.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating ARC-PLAN-001 reconciliation findings (.superpowers/sdd/plan-001-records-migration/reconcile-report.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: amends WFL-ADR-005 (proposed); read WFL-SPEC-006.

## Open Questions
None.
