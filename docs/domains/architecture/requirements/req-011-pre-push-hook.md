---
id: ARC-REQ-011
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# A local pre-push hook runs fmt and clippy

## Scope
- Included: the repository `.githooks/pre-push` hook and contributor setup.
- Excluded: None.

## Business Requirements
1. BR-1 — Formatting and lint failures are caught before they reach CI.

## Functional Requirements
1. FR-1 — Contributors enable the hook with `git config core.hooksPath .githooks`.
2. FR-2 — The `.githooks/pre-push` hook runs `cargo fmt --all -- --check` followed by `cargo clippy --workspace -- -D warnings` and aborts the push on any failure.
3. FR-3 — Tests are run locally with `cargo test --workspace`.

## Acceptance Criteria
1. AC-1 — Given hooks enabled, when `git push` is run with a formatting or clippy failure, then the push is aborted; verified by running the hook.

## Dependencies
None.

## Evidence
Source: CONTRIBUTING.md (Local pre-push) at commit 6ac9c30; hive design docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (moved there by ARC-PLAN-001; approved 2026-04-17).

## Open Questions
The root README.md describes the hook as running only `cargo clippy`; CONTRIBUTING.md and the hook script run fmt then clippy. The hook script is the observed behavior.
