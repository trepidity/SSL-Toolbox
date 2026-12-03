# endpoint-verification

Prefix `EPV`. TLS endpoint verification (HTTPS, LDAPS, SMTP, SQL Server): probes, scans and their assessment.

## Requirements

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-REQ-001](requirements/req-001-weak-crypto-detection.md) | Detect weak protocols, cipher suites and certificate crypto on verified endpoints | proposed | Findings for TLS 1.0/1.1, weak/CBC/non-PFS suites, weak keys and signatures |
| [EPV-REQ-002](requirements/req-002-rsa-ec-exposure-and-pq-readiness.md) | Report RSA and elliptic-curve exposure and post-quantum readiness of verified endpoints | proposed | Key exchange and authentication PQ status, PQ-safe verdict |

## Decisions

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-ADR-001](decisions/adr-001-pq-key-exchange-detection.md) | Detect PQ key exchange from the negotiated group plus full-scan group probes | proposed | `SSL_get0_group_name` after every handshake; ML-KEM group probes in full scan |
| [EPV-ADR-002](decisions/adr-002-rsa-ec-severity.md) | Report all RSA, elliptic-curve and finite-field key exchange and RSA/EC/EdDSA/DSA certificate keys as Critical | proposed | Follows the 2026-12-02 "assume anything RSA or EC" guidance |
| [EPV-ADR-003](decisions/adr-003-probe-security-level.md) | Run probe handshakes at OpenSSL security level 0 with a permissive cipher list | proposed | Fixes false negatives for TLS 1.0/1.1 and weak suites |
| [EPV-ADR-004](decisions/adr-004-exit-codes-unchanged.md) | Security findings do not change process exit codes | proposed | No caller breakage; `--fail-on` later if wanted |
| [EPV-ADR-005](decisions/adr-005-assessment-in-core-result.md) | Compute the assessment in core and carry it inside TlsCheckResult | proposed | Pure `assess` in core; parity by construction |
| [EPV-ADR-006](decisions/adr-006-unloadable-weak-suites.md) | Accept that the vendored OpenSSL cannot probe RC4, DES, 3DES, IDEA, SEED or EXPORT suites | proposed | Known limit; names kept inert |
| [EPV-ADR-007](decisions/adr-007-cbc-finding-scope.md) | CBC_MODE_CIPHER fires only for CBC-mode suites | proposed | No duplicate warning on stream/NULL suites |
| [EPV-ADR-008](decisions/adr-008-legacy-only-endpoint.md) | Assess endpoints a default client cannot reach, and flag them LEGACY_ONLY_ENDPOINT | proposed | Probe-profile fallback + Critical finding |
| [EPV-ADR-009](decisions/adr-009-finding-wording.md) | Finding messages, subjects and verdict details are as implemented in assessment.rs | proposed | Front-ends render strings verbatim |

## Specifications

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-SPEC-001](specs/spec-001-crypto-assessment.md) | Endpoint crypto assessment: weak crypto, RSA/EC exposure and PQ readiness | proposed | Types, classification table, probes, audit, CLI and GUI contract |

## Plans

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-PLAN-001](plans/plan-001-crypto-assessment.md) | Weak-crypto, RSA/EC exposure and PQ-readiness assessment for endpoint verification | proposed | Core, ops/CLI, GUI tasks |

## Efforts

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-EFF-001](efforts/eff-001-crypto-assessment.md) | Weak-crypto and post-quantum readiness checks for endpoint verification | building | Weak-cipher and PQ checks in verify-* |
