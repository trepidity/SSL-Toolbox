---
id: CA-SPEC-005
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CSR-SPEC-004, CSR-ADR-009]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo configuration sources

## Scope
- Included: Sectigo settings and credentials.
- Excluded: None.

## Governing Records
- CSR-SPEC-001 — layering.
- CSR-SPEC-004 — credential resolution.
- CSR-SPEC-002 — file contracts.
- CSR-ADR-009 — the compiled `api_base` default.

## Inputs and Outputs
| Setting | Env variable | JSON key | Required |
| --- | --- | --- | --- |
| API base URL | `SECTIGO_API_BASE` | `api_base` | No (defaults to `https://admin.enterprise.sectigo.com`; CSR-ADR-009, proposed) |
| Organisation ID | `SECTIGO_ORG_ID` | `org_id` | Yes for submit/list |
| Default product code | `SECTIGO_PRODUCT_CODE` | `product_code` | No |
| Token URL | `SCM_TOKEN_URL` | `token_url` | Yes |
| Client ID | `SCM_CLIENT_ID` | never — vault | Yes |
| Client secret | `SCM_CLIENT_SECRET` | never — vault | Yes |

Environment variables override JSON, and override the vault.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
| Condition | Observable response |
| --- | --- |
| Credentials resolve to nothing | Plugin construction aborts, with an error that distinguishes: no credentials configured, a vault present but locked, a half-set environment override |
| Token URL missing (neither env nor JSON) | Plugin construction aborts |

## Verification Obligations
1. V-1 — Verify at the ops-executor seam (`ca_credentials` tests) that each abort case yields its distinct error; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §9.2 at commit 067d558.

## Open Questions
None.
