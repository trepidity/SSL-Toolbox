---
id: EPV-ADR-103
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-105]
external_dependencies: []
supersedes: []
superseded_by: []
---
# SQL Server has no version probing or cipher scan

## Scope
`verify-sql-server` coverage.

## Question and Context
`verify-sql-server` reports the negotiated cipher and certificate data after TDS 8.0 direct TLS or TDS 7.x PRELOGIN. `version_support` and `cipher_scan` are empty. Accept?

## Decision
No version probing or cipher scan for SQL Server.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| No probing/scan (chosen) | Inspects a certificate without credentials or database side effects | Less coverage |
| Probe versions/ciphers | Coverage parity | Each probe needs a fresh TCP connection and TDS encryption negotiation |

## Rationale
Accepted because: each probe needs a fresh TCP connection and TDS encryption negotiation. The check deliberately stops before LOGIN7, so it can inspect a certificate without credentials or database side effects.

## Consequences
- Positive: No credentials needed.
- Negative: No per-version/cipher data.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (SQL Server has no version probing or cipher scan), §6.5. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
