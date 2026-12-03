---
id: CA-ADR-005
type: decision
domain: ca
status: accepted
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-ADR-003, ARC-REQ-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo access tokens are cached in memory for reuse

## Scope
The Sectigo CA plugin (`ssl-toolbox-ca-sectigo`) only; other CA plugins decide for themselves.

## Question and Context
The migrated legacy text contradicted itself: §9.1 said the token "is fetched fresh on every API call — there is no in-memory cache", §9.8 said it is cached for 4 minutes (CA-SPEC-004, CA-SPEC-012). The code caches (`crates/ssl-toolbox-ca-sectigo/src/lib.rs`, `TOKEN_LIFETIME`).

## Decision
`ssl-toolbox-ca-sectigo` holds a bearer token in memory for `TOKEN_LIFETIME` (4 minutes) so a burst of CA calls authenticates once; the token is never persisted to disk. `test_auth` always bypasses the cache and fetches a fresh token (CA-ADR-003). ARC-REQ-008 still holds: tokens never reach logs or error output.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| In-memory cache, 4 minutes | One authentication per burst; matches the code | A revoked credential keeps working for up to 4 minutes within a process |
| Fetch a fresh token on every call | Revocation takes effect immediately | One extra round trip per request; slower searches |
| Persist tokens to disk | Survives restarts | A bearer token at rest; violates the secret-handling posture |

## Rationale
Owner ruling; the lifetime is part of the decision so a change to it is a visible decision, not an implementation detail.

## Consequences
- Positive: the legacy contradiction is resolved; CA-SPEC-012 governs.
- Negative: credential revocation lags by up to 4 minutes within a running process.
- Follow-up: None.

## Dependencies
CA-ADR-003, ARC-REQ-008.

## Evidence
Owner ruling. Jared, 2026-12-03: "CA cache is allowed." Confirmed after read-back, 2026-12-03: "Go with your recommendations" (lifetime part of the decision; Sectigo only). The wording is Claude's. Conflicts: CA-SPEC-004 and CA-SPEC-012 open questions, resolved by this record; read the ca decision index, CA-SPEC-004, CA-SPEC-012, CA-ADR-003, ARC-REQ-008.

## Open Questions
None.
