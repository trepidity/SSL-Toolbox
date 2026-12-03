---
id: CA-SPEC-004
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-ADR-003, CSR-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo authentication

## Scope
- Included: Sectigo authentication in `ssl-toolbox-ca-sectigo/src/lib.rs`.
- Excluded: Credential source resolution (CSR-SPEC-004).

## Governing Records
- ARC-REQ-008 — tokens never reach logs.
- CA-ADR-003 — test_auth is a token fetch only.
- CA-SPEC-012 — token cache and timeouts.

## Inputs and Outputs
OAuth 2.0 client credentials grant, `application/x-www-form-urlencoded`:

```
POST <token_url>
grant_type=client_credentials
client_id=<resolved client id>
client_secret=<resolved client secret>
```

Response: `{ "access_token": "..." }`.

`CaPlugin::test_auth` fetches a token and stops there.

## States and Transitions
None.

## Interfaces
Tokens never reach logs or error output; only `client_id.len()` and the token URL appear under `--debug`. `ssl-toolbox-ca-sectigo` does not read the environment for credentials; it is handed a client ID and secret and uses them. Deciding where they come from is orchestration policy and lives in `ssl-toolbox-ops::credentials`, which is what lets the credential source change without the vendor client knowing.

## Error Behavior
Bearer token 401s propagate as errors (CA-SPEC-010).

## Verification Obligations
1. V-1 — Verify against committed fixtures and the live-tenant exercise noted in CA-SPEC-011 that the grant request shape is as above; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §9.1. at commit 067d558.

## Open Questions
The legacy text says the token "is fetched fresh on every API call — there is no in-memory cache", while §9.8 says a bearer token is cached for `TOKEN_LIFETIME` (4 minutes). §9.8 reads as the later text; both are kept (CA-SPEC-012).
