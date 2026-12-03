---
id: CA-SPEC-011
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-ADR-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo search, enrichment and pagination

## Scope
- Included: `CertificateFilter`, search and certificate-details behavior.
- Excluded: None.

## Governing Records
- CA-REQ-002 — find the live certificate.
- CA-ADR-004 — dates by default.
- CA-SPEC-006 — endpoints.

## Inputs and Outputs
The list endpoint returns identifiers only — no status, no expiry. `CertificateFilter::include_dates` (on by default) fills status and both dates in per row via `certificate_details`, in batches of `ENRICH_CONCURRENCY`, skipping any row whose fields the list already supplied. Opening a row still fetches the full record for the fields the summary does not carry.

Pagination is `size` + `position`, capped at 200 by the plugin because the API rejects a larger page rather than truncating one. No total count is returned, so "there may be more" is inferred from a full page and reported as a maybe, never as a fact.

`sslId` doubles as the collect identifier, which lets a search result flow directly into `collect_cert`.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
A row whose detail lookup fails is left partly blank rather than failing the search. The enrichment costs one extra request per result, which is why it is a flag and why the page size is the operator's lever over it.

## Verification Obligations
1. V-1 — Verify response parsing against the committed fixtures in `crates/ssl-toolbox-ca-sectigo/tests/fixtures/`; expected result: parsing matches. The request shape has been exercised against a live tenant (legacy text; not re-verified here).

## Evidence
Source: ARCHITECTURE.md §9.8 (first four paragraphs and Verification status). at commit 067d558.

## Open Questions
None.
