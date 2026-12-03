---
id: ARC-REQ-006
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-SPEC-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# CI gates pass on every PR, including the sans-Sectigo build

## Scope
- Included: the GitHub Actions workflow and the merge gate.
- Excluded: None.

## Business Requirements
1. BR-1 — `main` always builds and tests clean in every supported feature configuration.

## Functional Requirements
1. FR-1 — The GitHub Actions workflow runs on every push and PR. PRs with failing checks are not merged.
2. FR-2 — Required gates: `cargo test --workspace`; `cargo clippy --workspace -- -D warnings`; `cargo fmt --all --check`; `cargo check -p ssl-toolbox --no-default-features` (sans-Sectigo build).
3. FR-3 — `cargo check -p ssl-toolbox --no-default-features` passes on every commit that lands on `main`.
4. FR-4 — Feature-flag rule: any PR touching `ssl-toolbox-ca-sectigo` or the `sectigo` feature also passes `cargo check -p ssl-toolbox --no-default-features`. The sans-Sectigo build is a first-class target, not an afterthought.

## Acceptance Criteria
1. AC-1 — Given a PR, when CI runs, then all four gates pass before merge; verified by the CI result.
2. AC-2 — Given a PR touching the Sectigo crate or the `sectigo` feature, when CI runs, then the no-default-features check passes; verified by the CI result.

## Dependencies
None.

## Evidence
Source: CONTRIBUTING.md (Test-Driven Development, Rules 2; Pull Requests, Feature-flag rule) at commit 067d558; hive design docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (moved there by ARC-PLAN-001; approved 2026-04-17). Also Source: ARCHITECTURE.md §2.6 last line. at commit 067d558.

## Open Questions
None.
