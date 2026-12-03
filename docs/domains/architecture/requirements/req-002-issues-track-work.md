---
id: ARC-REQ-002
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Every feature and bug report is tracked as an issue before work begins

## Scope
- Included: all features and bug reports.
- Excluded: None.

## Business Requirements
1. BR-1 — Issues are the authoritative record of intent: a PR without a corresponding issue is not merged.

## Functional Requirements
1. FR-1 — All features and bug reports are tracked as GitHub Issues before any work begins.
2. FR-2 — An issue identifies what tests are missing or need updating (the "issues identify test gaps" rule).
3. FR-3 — An issue identifies what behavior the fix or feature should produce, as testable acceptance criteria.
4. FR-4 — An issue identifies whether the governing records need updating: any feature or behavioral change not already described in the records includes a record update in the same PR. (Original wording named ARCHITECTURE.md; records replace it, see ARC-REQ-003.)

## Acceptance Criteria
1. AC-1 — Given a new feature or bug report, when work is about to start, then a GitHub Issue exists that lists missing/changed tests, testable acceptance criteria and any record update needed; verified by issue review.
2. AC-2 — Given a PR without a corresponding issue, when merge is requested, then it is not merged; verified by PR review.

## Dependencies
None.

## Evidence
Source: CONTRIBUTING.md (Issues) at commit 067d558; hive design docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (moved there by ARC-PLAN-001; approved 2026-04-17).

## Open Questions
The legacy text calls issues "the authoritative record of intent"; under the project-records layout requirement records govern intent. How an issue and its requirement record relate is not stated by the legacy text and is left to the owner.
