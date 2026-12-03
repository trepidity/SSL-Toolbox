---
id: EPV-SPEC-105
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-ADR-103]
external_dependencies: []
supersedes: []
superseded_by: []
---
# SQL Server probe

## Scope
- Included: `connect_and_check_sql_server`.
- Excluded: Per-version probing and full scan (EPV-ADR-103).

## Governing Records
- EPV-ADR-103 — no version probing or cipher scan for SQL Server.

## Inputs and Outputs
`connect_and_check_sql_server` first attempts the direct TLS form used by SQL Server 2022 TDS 8.0 strict mode. For compatible TDS 7.x endpoints, it reconnects, sends a PRELOGIN message with `ENCRYPT_ON`, requires the server to negotiate encryption, and carries the TLS handshake in TDS `0x12` packets.

## States and Transitions
None.

## Interfaces
The check does not authenticate or send a LOGIN7 message. SQL Server does not populate `version_support` or `cipher_scan`.

## Error Behavior
A server that does not negotiate encryption in PRELOGIN is a failure (the legacy text says "requires" and does not define the error text).

## Verification Obligations
1. V-1 — Verify against a real SQL Server (ARC-ADR-010) that no LOGIN7 is sent and `version_support`/`cipher_scan` are empty; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §6.5. at commit 067d558.

## Open Questions
The legacy text does not name the error messages for a failed negotiation.
