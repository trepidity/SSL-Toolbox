---
id: EPV-ADR-001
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
# Detect PQ key exchange from the negotiated group plus full-scan group probes

## Scope
How ssl-toolbox learns whether an endpoint uses ML-KEM key exchange. Excludes certificate authentication.

## Question and Context
The negotiated cipher suite name does not reveal the TLS 1.3 key exchange group. The vendored OpenSSL is 3.5.5 (openssl-src 300.5.5), which supports ML-KEM hybrid and pure groups and `SSL_get0_group_name`; the openssl crate wraps neither the group name nor a getter.

## Decision
Read the negotiated group after every default handshake with `openssl_sys::SSL_get0_group_name` (one documented unsafe call; adds `openssl-sys` and `foreign-types` 0.3 as direct core dependencies, both already in Cargo.lock). In full scan, additionally probe each ML-KEM group alone. Amended by EPV-ADR-010: the group probes run on every HTTPS/LDAPS verification; EPV-ADR-022: the negotiated group governs the status.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Negotiated group via FFI + full-scan per-group probes | Works for SMTP/SQL with no extra handshakes; full scan shows every accepted PQ group | One small unsafe block |
| Group-restricted probe handshakes only | No unsafe | Extra handshakes on every check; no data for SMTP/SQL; does not show what a default client gets |
| `peer_tmp_key()` | Safe API | Hybrid ML-KEM keys are provider keys without a stable id; unreliable |

## Rationale
Shows what a client on the same OpenSSL actually negotiates (the toolbox's stated scan philosophy, EPV-ADR-101) at zero extra cost, and covers all four protocols.

## Consequences
- Positive: PQ readiness on every protocol.
- Negative: relies on OpenSSL ≥ 3.2 (cfg ossl320); vendored build guarantees it.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while specifying EPV-SPEC-001; not reviewed by the owner. Conflicts: none found; read docs/domains (new), ARCHITECTURE.md §6, §10.6, §13, CONTRIBUTING.md.

## Open Questions
None.
