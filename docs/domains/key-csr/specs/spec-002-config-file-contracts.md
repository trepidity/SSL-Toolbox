---
id: CSR-SPEC-002
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca]
depends_on: [CSR-SPEC-001, CSR-ADR-007, CSR-ADR-009]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Configuration file contracts (config.json, sectigo.json, .env)

## Scope
- Included: the user/project JSON files and `.env`.
- Excluded: The vault file (CSR-SPEC-003) and state.json (WFL-SPEC-002).

## Governing Records
- CSR-SPEC-001 — layering.
- ARC-REQ-008 — secrets are never in JSON.
- CSR-ADR-007 — half-set override is an error.
- CSR-ADR-009 — the compiled `api_base` default.

## Inputs and Outputs
| File | Schema | Rules |
| --- | --- | --- |
| `.ssl-toolbox/config.json` | `CsrDefaults` in `ssl-toolbox-core`: `country`, `state`, `locality`, `organization`, `org_unit`, `email` | CSR defaults consumed by interactive prompts. All fields optional, default to empty strings. Only non-empty fields overlay the layer below (`merge_csr_defaults`) |
| `.ssl-toolbox/sectigo.json` | `SectigoConfig`: `api_base`, `org_id`, `product_code`, `token_url` | Sectigo plugin settings. `api_base` defaults to `https://admin.enterprise.sectigo.com` (CSR-ADR-009, proposed) |
| `.env` | Environment variables | Secrets only, and optional rather than required. `SCM_CLIENT_ID` / `SCM_CLIENT_SECRET` override the vault when both are set. `SCM_TOKEN_URL` is sourced from either env or `sectigo.json` |

## States and Transitions
None.

## Interfaces
- Secrets must never appear in any `*.json` file.
- The CLI loads `.env` via `dotenvy`; the desktop app does not and never could (it is launched from Finder or the Start menu and inherits no shell environment — CSR-ADR-004).

## Error Behavior
Setting only one of `SCM_CLIENT_ID` / `SCM_CLIENT_SECRET` is an error rather than a silent fallthrough (CSR-ADR-007).

## Verification Obligations
1. V-1 — Verify at the ops-executor seam that saving endpoint settings writes no credential into any `*.json`; expected result: none present.
2. V-2 — Verify that a half-set `SCM_*` override returns an error; expected result: error, no fallthrough to the vault.

## Evidence
Source: ARCHITECTURE.md §3.1 (config.json, sectigo.json, .env) at commit 067d558.

## Open Questions
None.
