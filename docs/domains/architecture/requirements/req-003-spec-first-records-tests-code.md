---
id: ARC-REQ-003
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-ADR-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Behavior is defined by records first, then tests, then code

## Scope
- Included: all code and behavior changes.
- Excluded: None.

## Business Requirements
1. BR-1 — Behavior is defined by a human-readable contract before it exists in code. Original aphorism: "If it's not in ARCHITECTURE.md, it doesn't have a spec. If it doesn't have a spec, it can't have tests. If it can't have tests, it doesn't ship." Read "ARCHITECTURE.md" as the governing records under docs/domains/.

## Functional Requirements
1. FR-1 — The flow is one-directional: records (define behavior) -> tests (encode behavior) -> code (satisfies tests).
2. FR-2 — The spec is authoritative: if the code and the spec conflict, the spec wins and the code is updated to match. If the spec is wrong or incomplete, update the spec first, then the tests, then the code.
3. FR-3 — Tests are written to the spec, not the implementation. If a test fails, either the spec is wrong or the code is wrong — never silently relax the test to match the code.
4. FR-4 — Never modify a test to make code pass. If a test fails, fix the code; if the test was written incorrectly against the spec, fix the test to match the spec, not the code.
5. FR-5 — Every feature or behavioral change updates its governing records in the same PR. No feature merges without a matching spec update.
6. FR-6 — A contributor changing any recorded known tradeoff (ARC-ADR-006, -007, -009; CSR-ADR-002; EPV-ADR-101..104; PFX-ADR-001, -002; CA-ADR-002) updates that decision record in the same PR. (Original: "Every tradeoff listed below is deliberate. Contributors changing any of these must update this section in the same PR.")

## Acceptance Criteria
1. AC-1 — Given a behavior change, when the PR is reviewed, then the matching record edit is in the same PR and the tests were written against it; verified by PR review.
2. AC-2 — Given a failing test, when it is resolved, then either the code or the test-versus-spec mismatch was fixed and no assertion was weakened to match the code; verified by PR review of the test diff.

## Dependencies
None.

## Evidence
Source: CONTRIBUTING.md (Test-Driven Development, Rules 4, Pull Requests) at commit 067d558; hive design docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (moved there by ARC-PLAN-001; approved 2026-04-17). Also Source: ARCHITECTURE.md §12 principle 8, §13 intro at commit 067d558. Also the hive design Methodology Contract.

## Open Questions
The legacy text names ARCHITECTURE.md as the single spec; ARC-PLAN-001 replaces it with the records under docs/domains/. This record restates the rule against the records. The aphorism is kept as quoted for fidelity.
