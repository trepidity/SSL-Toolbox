---
id: EPV-ADR-003
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-001, EPV-REQ-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Run probe handshakes at OpenSSL security level 0 with a permissive cipher list

## Scope
Version probe, full-scan cipher probes and group probes. Not the default handshake.

## Question and Context
OpenSSL 3.x disables TLS 1.0/1.1 and SHA-1/weak suites at its default security level 1, and `SslConnector`'s default cipher list excludes 3DES, RC4 and others. The existing probe therefore reports TLS 1.0/1.1 as unsupported even when a server accepts them: a false negative for exactly the weakness this feature reports.

## Decision
Probe handshakes call `set_security_level(0)`; version probes use cipher list `ALL:COMPLEMENTOFALL:@SECLEVEL=0` for TLS ≤ 1.2. The locally-testable check also runs at level 0. The default handshake keeps library defaults.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Level 0 on probes only | Detects what the server really accepts; default handshake still reflects a normal client | Probes speak legacy crypto (no data is sent) |
| Keep defaults | No change | Weak-protocol check would be wrong |
| Level 0 everywhere | Simple | Negotiated connection would no longer reflect a normal client |

## Rationale
A scanner must be willing to speak what it is looking for; the reported negotiated connection must still be what a real client gets.

## Consequences
- Positive: TLS 1.0/1.1 and weak suites are detected.
- Negative: `tested_cipher_count` and version results can change versus earlier runs; the audit diff will show it once.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while specifying EPV-SPEC-001; not reviewed by the owner. Conflicts: none found; read docs/domains (new), ARCHITECTURE.md §6, §10.6, §13, CONTRIBUTING.md.

## Open Questions
None.
