---
id: EPV-SPEC-103
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-ADR-101, EPV-ADR-003, EPV-ADR-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Full-scan model

## Scope
- Included: `--full-scan` on `verify-https` and `verify-ldaps`.
- Excluded: SMTP and SQL Server (no scan; EPV-ADR-102, EPV-ADR-103).

## Governing Records
- EPV-ADR-101 — locally testable only.
- EPV-ADR-003 — probe handshakes at security level 0.
- EPV-ADR-006 — suites the vendored OpenSSL cannot load.

## Inputs and Outputs
When `--full-scan` is passed to `verify-https` or `verify-ldaps`, the tool runs protocol-pinned handshakes for each locally testable cipher suite, per protocol version:

| Protocol | Candidate ciphers (`crates/ssl-toolbox-core/src/tls.rs`) |
| --- | --- |
| TLS 1.0 / TLS 1.1 | 27: 11 standard (ECDHE/DHE + RSA/DSA + AES-128/256 + DES-CBC3) plus 16 weak suites per EPV-SPEC-001 (RC4, DES, 3DES variants, IDEA, SEED, NULL, EXPORT, anonymous) |
| TLS 1.2 | 44: 26 standard (GCM + CBC + CHACHA20-POLY1305) plus 18 weak suites per EPV-SPEC-001 |
| TLS 1.3 | 5 (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`, `TLS_AES_128_CCM_SHA256`, `TLS_AES_128_CCM_8_SHA256`) |

A cipher is locally testable when the vendored OpenSSL accepts it via `set_cipher_list` (non-1.3) or `set_ciphersuites` (1.3). The report's `tested_cipher_count` reflects the locally testable subset for each protocol — not the superset.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
| Condition | Observable response |
| --- | --- |
| A cipher the vendored build cannot load (e.g. EXPORT/NULL suites) | Silently skipped; no attempt to reach suites unavailable locally |
| Protocol rejected in the version probe | Ciphers on it are not tested; `supported_ciphers` is empty for that protocol, not one failure per cipher |

## Verification Obligations
1. V-1 — Verify against a real endpoint (ARC-ADR-010) that the counts equal the locally testable subset and that a protocol the server rejects reports an empty `supported_ciphers`; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §6.3 at commit 067d558. Overlaps with EPV-SPEC-001 / EPV-SPEC-002 are cited, not restated.

## Open Questions
None. Candidate counts reconciled with the code on 2026-12-03 after EPV-PLAN-001 Task 1 added the weak suites; which of them are locally testable is EPV-ADR-006.
