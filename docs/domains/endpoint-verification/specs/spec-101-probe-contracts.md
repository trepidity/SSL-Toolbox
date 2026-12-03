---
id: EPV-SPEC-101
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [ARC-REQ-010]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Probe contracts per protocol

## Scope
- Included: `verify-https`, `verify-ldaps`, `verify-smtp`, `verify-sql-server` in `ssl-toolbox-core::{tls,smtp,mssql}`.
- Excluded: Report fields (EPV-SPEC-102).

## Governing Records
- ARC-REQ-010 — timeouts.

## Inputs and Outputs
| Command | Default port | Transport | Upgrade |
| --- | --- | --- | --- |
| `verify-https` | 443 | Direct TLS | — |
| `verify-ldaps` | 636 | Direct TLS | Optional anonymous or authenticated RootDSE base search over the selected LDAPS port (636 by default) |
| `verify-smtp` | 587 | Plaintext SMTP -> STARTTLS | EHLO -> STARTTLS -> TLS handshake |
| `verify-sql-server` | 1433 | TDS PRELOGIN -> TLS | Requests encryption in TDS PRELOGIN, then inspects the presented TLS certificate |

Implementation: `ssl-toolbox-core::tls` (HTTPS/LDAPS), `ssl-toolbox-core::smtp` (SMTP STARTTLS), `ssl-toolbox-core::mssql` (SQL Server).

## States and Transitions
None.

## Interfaces
All probes use a 10-second TCP connect timeout and 10-second read/write timeouts.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify default ports and timeouts by manual verification against real endpoints (no transport seam, ARC-ADR-010); expected result: the table values.

## Evidence
Source: ARCHITECTURE.md §6 (header), §6.1. at commit 067d558.

## Open Questions
None.
