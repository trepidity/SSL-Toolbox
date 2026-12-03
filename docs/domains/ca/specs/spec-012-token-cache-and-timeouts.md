---
id: CA-SPEC-012
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [ARC-REQ-010]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo token reuse and request timeouts

## Scope
- Included: token caching and request timeouts in `ssl-toolbox-ca-sectigo`.
- Excluded: None.

## Governing Records
- ARC-REQ-010 — timeouts.
- CA-SPEC-004 — authentication.

## Inputs and Outputs
A bearer token is cached for `TOKEN_LIFETIME` (4 minutes) so a burst of calls costs one authentication rather than one per request. `test_auth` deliberately bypasses the cache, since answering "do these credentials work?" with a cached answer would defeat it. Every CA request carries `REQUEST_TIMEOUT` (30 s).

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
A timed-out request returns an error (CA-SPEC-010).

## Verification Obligations
1. V-1 — Verify that two calls within 4 minutes authenticate once and that `test_auth` always fetches a token; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §9.8 (Token reuse and timeouts). at commit 067d558.

## Open Questions
Conflicts with the legacy §9.1 sentence "fetched fresh on every API call — there is no in-memory cache" (see CA-SPEC-004).
