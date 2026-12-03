---
id: WFL-REQ-001
type: requirement
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-SPEC-002, WFL-SPEC-005]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Front-ends pre-fill from remembered workflow context

## Scope
- Included: workflow memory, active profile, recent paths and recent jobs.
- Excluded: None.

## Business Requirements
1. BR-1 — Operators do not retype paths and hosts they just used; any front-end can pre-fill and suggest.

## Functional Requirements
1. FR-1 — `WorkflowMemory` holds the active artifacts (config, key, csr, cert, chain, pfx, legacy_pfx), endpoint hosts (https_host, ldaps_host, smtp_host, sql_server_host) and the active profile; both front-ends pre-fill from it and from the last-used value in `recent_paths` (WFL-SPEC-002).
2. FR-2 — Every successful action appends a `JobRecord` that can restore the artifact map and pre-fill a rerun (WFL-SPEC-005).
3. FR-3 — The workflow model is front-end agnostic: it records what the user has been working on (WFL-ADR-001).

## Acceptance Criteria
1. AC-1 — Given a prior successful action, when a front-end opens the same operation, then fields are pre-filled from workflow memory; verified at the persisted-state seam (`state.json`).

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §10 (intro note), §10.2, §10.4. at commit 067d558.

## Open Questions
None.
