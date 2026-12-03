---
id: CA-REQ-002
type: requirement
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-011, CA-ADR-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Search issued certificates and find the live one

## Scope
- Included: `ca search` and `ca show` against the Sectigo list/details endpoints.
- Excluded: None.

## Business Requirements
1. BR-1 — A search answers "is this the live certificate?" rather than only listing identifiers.

## Functional Requirements
1. FR-1 — A search result row carries status and both dates by default (`CertificateFilter::include_dates`), filled in per row (CA-SPEC-011).
2. FR-2 — Pagination is `size` + `position`, capped at 200, and "there may be more" is reported as a maybe (CA-SPEC-011).
3. FR-3 — `sslId` doubles as the collect identifier so a search result flows into `collect_cert` without transcription.

## Acceptance Criteria
1. AC-1 — Given a search, when results are returned, then each row has status and dates unless `--no-dates` is passed; verified against committed fixtures (`crates/ssl-toolbox-ca-sectigo/tests/fixtures/`).
2. AC-2 — Given a result row, when `ca collect --id <sslId>` runs, then it collects that certificate; verified at the CLI seam.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §9.8. at commit 067d558.

## Open Questions
None.
