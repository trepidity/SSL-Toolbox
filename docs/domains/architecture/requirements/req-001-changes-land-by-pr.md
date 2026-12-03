---
id: ARC-REQ-001
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-002, ARC-REQ-003, ARC-REQ-006, ARC-SPEC-010]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Changes land by pull request with an issue reference and a CHANGELOG entry

## Scope
- Included: every change that reaches the `main` branch of the repository.
- Excluded: None.

## Business Requirements
1. BR-1 — Every change is reviewed and traceable to an issue before it reaches `main`.

## Functional Requirements
1. FR-1 — All changes require a pull request against `main`. Direct commits to `main` are not permitted.
2. FR-2 — The PR description references the issue (`Closes #N` or `Ref #N`).
3. FR-3 — The PR includes a `CHANGELOG.md` entry under `[Unreleased]` — one entry per issue, referencing the issue number for full context, in the format of ARC-SPEC-010.
4. FR-4 — If the PR introduces or changes behavior, the governing records are updated in the same PR (ARC-REQ-003).
5. FR-5 — All code review comments are acknowledged and addressed before merge — no unresolved items at merge time.
6. FR-6 — CI is green before merge (ARC-REQ-006).

## Acceptance Criteria
1. AC-1 — Given a change destined for `main`, when it is proposed, then it is a pull request and not a direct commit; verified by branch protection or PR history review.
2. AC-2 — Given an open PR, when it is ready to merge, then its description carries `Closes #N` or `Ref #N`, `CHANGELOG.md` has an `[Unreleased]` entry for it, no review comment is unresolved and CI is green; verified by PR review.

## Dependencies
None.

## Evidence
Source: CONTRIBUTING.md (Pull Requests) at commit 6ac9c30; hive design docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (moved there by ARC-PLAN-001; approved 2026-04-17). The AGENTS.md standing constraint cites this record.

## Open Questions
None.
