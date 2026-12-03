---
id: CA-REQ-001
type: requirement
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-001, CA-SPEC-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Submit a CSR to a CA and collect the issued certificate

## Scope
- Included: listing profiles, submitting a CSR, collecting the signed certificate through the `CaPlugin` trait (Sectigo is the reference implementation).
- Excluded: Adding other vendors (CA-SPEC-003 describes how).

## Business Requirements
1. BR-1 — Operators can obtain a signed certificate from the CA without leaving the toolbox.

## Functional Requirements
1. FR-1 — `list_profiles`, `submit_csr` and `collect_cert` are available through the `CaPlugin` trait (CA-SPEC-001) and the ops executor.
2. FR-2 — Submission uses the term selection of CA-SPEC-008 and the CSR formatting of CA-SPEC-009.
3. FR-3 — Collection offers the formats of CA-SPEC-007 and returns bytes (CA-ADR-001).
4. FR-4 — Authentication and configuration follow CA-SPEC-004 and CA-SPEC-005.

## Acceptance Criteria
1. AC-1 — Given configured credentials, when a CSR is submitted, then a CA-assigned request ID is returned and recorded (WFL-SPEC-004); verified by manual verification against a live CA (ARC-ADR-010 style gap; WFL-ADR-003).
2. AC-2 — Given a request ID, when `ca collect` runs with a format token, then the file written is the requested artifact and parses; verified at the on-disk-artifact seam.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §1, §8, §9.1, §9.4, §9.5, §9.6. at commit 067d558.

## Open Questions
None.
