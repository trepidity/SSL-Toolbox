---
id: CA-SPEC-006
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo REST endpoints

## Scope
- Included: the Sectigo endpoints in `ssl-toolbox-ca-sectigo`.
- Excluded: Format tokens (CA-SPEC-007), pagination (CA-SPEC-011).

## Governing Records
- CA-SPEC-004 — bearer auth.

## Inputs and Outputs
| Operation | Method | Path | Auth | Notes |
| --- | --- | --- | --- | --- |
| List profiles | `GET` | `/api/ssl/v2/types?organizationId=<org_id>` | Bearer | Returns array of `{id, name, description?, terms[], keyTypes?, useSecondaryOrgName}` |
| Submit CSR | `POST` | `/api/ssl/v1/enroll` | Bearer | JSON body: `{certType, csr (stripped), orgId, term}`. Response: `{sslId: i64}` |
| Attach description | `PUT` | `/api/ssl/v1` | Bearer | JSON body: `{sslId, comments}`. Failure is warned, not fatal |
| Collect | `GET` | `/api/ssl/v1/collect/<id>?format=<fmt>` | Bearer | Format token per CA-SPEC-007 |
| Search | `GET` | `/api/ssl/v1?commonName=&subjectAlternativeName=&serialNumber=&status=&sslTypeId=&orgId=&size=&position=` | Bearer | Returns lean rows: `{sslId, commonName, subjectAlternativeNames?, serialNumber}` |
| Certificate details | `GET` | `/api/ssl/v1/<sslId>` | Bearer | Full record: status, expiry, `certType`, term, requester, comments |

## States and Transitions
None.

## Interfaces
All HTTP requests disable automatic redirects (`reqwest::redirect::Policy::none()`) to prevent silent base-URL drift.

## Error Behavior
Attach-description failure is warned, not fatal; other errors per CA-SPEC-010.

## Verification Obligations
1. V-1 — Verify request shapes against the committed fixtures `crates/ssl-toolbox-ca-sectigo/tests/fixtures/`; expected result: parsing matches (CA-SPEC-011 notes the live-tenant exercise).

## Evidence
Source: ARCHITECTURE.md §9.3. at commit 067d558.

## Open Questions
None.
