---
id: ARC-REQ-005
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Tests use exact assertions and fail when the guarded behavior breaks

## Scope
- Included: all automated tests.
- Excluded: None.

## Business Requirements
1. BR-1 — A passing suite means the behavior holds; a test that cannot fail is not evidence.

## Functional Requirements
1. FR-1 — Tests use exact assertions, not weak upper-bound checks. Prefer `assert_eq!(result, Ok(expected))` over `assert!(result.is_ok())`.
2. FR-2 — Do not assert `count > 0` when the exact count is known.
3. FR-3 — Every test must fail if the behavior it guards breaks.
4. FR-4 — Tests are reviewed for false-passing patterns before submitting.

## Acceptance Criteria
1. AC-1 — Given a test, when the behavior it guards is broken, then the test fails; verified by mutation of the behavior or review.
2. AC-2 — Given a PR with tests, when it is reviewed, then no test uses a weak upper-bound check where an exact value is known; verified by diff review.

## Dependencies
None.

## Evidence
Source: CONTRIBUTING.md (Test-Driven Development, Rules 3) at commit 067d558; hive design docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (moved there by ARC-PLAN-001; approved 2026-04-17).

## Open Questions
None.
