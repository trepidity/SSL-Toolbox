---
id: WFL-REQ-002
type: requirement
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow, ca]
depends_on: [WFL-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Retain submitted CA request IDs

## Scope
- Included: in-flight certificate order IDs submitted from this workspace.
- Excluded: None.

## Business Requirements
1. BR-1 — A request ID is the only handle on an in-flight certificate order, it is long, and it arrives when the operator is least likely to be writing things down; the operator must not have to go to the CA console to recover it.

## Functional Requirements
1. FR-1 — `UiState.ca_requests` keeps the last 50 submissions (ID, subject CN, description, profile, CSR path, timestamp), newest first (WFL-SPEC-004).
2. FR-2 — Recording happens in `ssl-toolbox-ops`, so an ID submitted from the desktop app is visible to `ssl-toolbox ca requests` and vice versa.

## Acceptance Criteria
1. AC-1 — Given a CSR submitted from one front-end, when `ssl-toolbox ca requests` runs, then the ID is listed; verified at the persisted-state seam (read path; the write is a known gap, WFL-ADR-003).

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §10.3a. at commit 067d558.

## Open Questions
None.
