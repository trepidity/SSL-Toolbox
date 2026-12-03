---
id: CSR-SPEC-004
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca]
depends_on: [CSR-ADR-004, CSR-ADR-007, CSR-ADR-010]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Credential resolution order

## Scope
- Included: where a CA client ID and secret come from.
- Excluded: The vault file format (CSR-SPEC-003).

## Governing Records
- CSR-ADR-004 — env then vault, no JSON layer.
- CSR-ADR-007 — half-set override is an error.
- CSR-ADR-010 — the resolution function.
- CA-SPEC-005 — Sectigo configuration sources.

## Inputs and Outputs
Credentials resolve through two layers and no others: environment variables first, then the vault. There is no JSON layer for a credential and no project scope for the vault.

Resolution order lives in exactly one function, `credentials::availability` (in `ssl-toolbox-ops::credentials`; CSR-ADR-010, proposed). The resolver used by a CA call (`credentials::resolve`), the status a settings screen displays (`credentials::status`) and the CLI's passphrase-prompt decision all read from it, so what the UI reports and what the network call uses cannot drift apart.

## States and Transitions
None.

## Interfaces
Environment overrides the vault when both `SCM_CLIENT_ID` and `SCM_CLIENT_SECRET` are set. `CredentialStatus` carries `client_id_length` and no value (ARC-REQ-008 FR-6).

## Error Behavior
| Condition | Observable response |
| --- | --- |
| Only one of `SCM_CLIENT_ID` / `SCM_CLIENT_SECRET` set | Error (CSR-ADR-007) |
| No credentials configured, a vault present but locked, or a half-set environment override | Plugin construction aborts with an error that distinguishes these three cases (CA-SPEC-005) |

## Verification Obligations
1. V-1 — Verify at the ops-executor seam (`ca_credentials` tests) that env beats vault, vault is used when env is unset, and the status source matches the resolved source; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §3 (Credentials specifically), §11.1 last row, §9.2 at commit 6ac9c30.

## Open Questions
None.
