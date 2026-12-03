---
id: ARC-REQ-004
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-003, ARC-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# All code changes follow red-green-refactor TDD

## Scope
- Included: all code changes.
- Excluded: None.

## Business Requirements
1. BR-1 — Tests demonstrably guard the behavior they claim to.

## Functional Requirements
1. FR-1 — Red — write tests that describe the expected behavior per the spec/issue. Run them. They must fail. If they pass, either the behavior already exists or the test is not testing what you think.
2. FR-2 — Green — write the minimum implementation code to make the tests pass. Do not change tests during this phase.
3. FR-3 — Refactor — clean up code while keeping tests green. Do not change test assertions.

## Acceptance Criteria
1. AC-1 — Given a new behavior, when its tests are first run before the implementation, then they fail; verified by the red run recorded in the PR or commit history.
2. AC-2 — Given the green and refactor phases, when the diff is reviewed, then test assertions are unchanged within those phases; verified by diff review.

## Dependencies
None.

## Evidence
Source: CONTRIBUTING.md (Test-Driven Development, TDD Red-Green-Refactor cycle) at commit 067d558; hive design docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (moved there by ARC-PLAN-001; approved 2026-04-17).

## Open Questions
None.
