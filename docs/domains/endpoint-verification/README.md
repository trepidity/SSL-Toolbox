# endpoint-verification

Prefix `EPV`. TLS endpoint verification (HTTPS, LDAPS, SMTP, SQL Server): probes, scans and their assessment.

## Requirements

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-REQ-001](requirements/req-001-weak-crypto-detection.md) | Detect weak protocols, cipher suites and certificate crypto on verified endpoints | proposed | Findings for TLS 1.0/1.1, weak/CBC/non-PFS suites, weak keys and signatures |
| [EPV-REQ-002](requirements/req-002-rsa-ec-exposure-and-pq-readiness.md) | Report RSA and elliptic-curve exposure and post-quantum readiness of verified endpoints | proposed | Key exchange and authentication PQ status, PQ-safe verdict |
| [EPV-REQ-003](requirements/req-003-endpoint-risk-verdict.md) | Identify whether a verified endpoint is at risk | proposed | At risk / Interim / Not at risk verdict; `--fail-on` |
| [EPV-REQ-101](requirements/req-101-verify-tls-endpoints.md) | Verify TLS endpoints over HTTPS, LDAPS, SMTP STARTTLS and SQL Server | proposed | verify-https/ldaps/smtp/sql-server report cipher, chain and certificate validation |

## Decisions

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-ADR-001](decisions/adr-001-pq-key-exchange-detection.md) | Detect PQ key exchange from the negotiated group plus full-scan group probes | proposed | `SSL_get0_group_name` after every handshake; group probes amended by EPV-ADR-010 |
| [EPV-ADR-002](decisions/adr-002-rsa-ec-severity.md) | Tier RSA, elliptic-curve and finite-field findings by the NSA December 2026 advisory | proposed | Critical: 256-bit EC, EdDSA, DSA, small DH; Warning: RSA ≥2048, P-384/P-521 |
| [EPV-ADR-003](decisions/adr-003-probe-security-level.md) | Run probe handshakes at OpenSSL security level 0 with a permissive cipher list | proposed | Fixes false negatives for TLS 1.0/1.1 and weak suites |
| [EPV-ADR-004](decisions/adr-004-exit-codes-unchanged.md) | Security findings change exit codes only on the opt-in --fail-on flag | proposed | Exit 3 at/above threshold |
| [EPV-ADR-005](decisions/adr-005-assessment-in-core-result.md) | Compute the assessment in core and carry it inside TlsCheckResult | proposed | Pure `assess` in core; parity by construction |
| [EPV-ADR-006](decisions/adr-006-unloadable-weak-suites.md) | Accept that the vendored OpenSSL cannot probe RC4, DES, 3DES, IDEA, SEED or EXPORT suites | proposed | Known limit; names kept inert |
| [EPV-ADR-007](decisions/adr-007-cbc-finding-scope.md) | CBC_MODE_CIPHER fires only for CBC-mode suites | proposed | No duplicate warning on stream/NULL suites |
| [EPV-ADR-008](decisions/adr-008-legacy-only-endpoint.md) | Assess endpoints a default client cannot reach, and flag them LEGACY_ONLY_ENDPOINT | proposed | Probe-profile fallback + Critical finding |
| [EPV-ADR-009](decisions/adr-009-finding-wording.md) | Finding messages, subjects and verdict details are as implemented in assessment.rs | proposed | Front-ends render strings verbatim |
| [EPV-ADR-010](decisions/adr-010-default-pq-group-probes.md) | Probe ML-KEM groups on every HTTPS/LDAPS verification | proposed | Amends EPV-ADR-001 |
| [EPV-ADR-011](decisions/adr-011-fold-plan-001-tasks.md) | Deliver EPV-PLAN-001 Tasks 2 and 3 inside EPV-PLAN-002 | proposed | One pass per front-end |
| [EPV-ADR-012](decisions/adr-012-validation-in-verdict.md) | Certificate validation failures count toward the risk verdict | proposed | `CERTIFICATE_INVALID` Critical |
| [EPV-ADR-013](decisions/adr-013-sub-2048-rsa-critical-tier.md) | RSA keys below 2048 bits carry both WEAK_RSA_KEY and RSA_EC_CERTIFICATE_KEY | proposed | Complete RSA/EC inventory |
| [EPV-ADR-014](decisions/adr-014-cnsa-note-scope.md) | The CNSA 2.0 note on PQ_KEY_EXCHANGE covers probe-accepted groups | proposed | Shows CNSA-capable servers |
| [EPV-ADR-015](decisions/adr-015-interim-group-aliases.md) | Interim group matching is case-insensitive and accepts P-384/P-521 aliases | proposed | Robust naming |
| [EPV-ADR-016](decisions/adr-016-verify-error-exit-code.md) | Deferred: verify-* exits 0 on a failed connection unless --fail-on is given | superseded | Superseded by EPV-ADR-021 |
| [EPV-ADR-017](decisions/adr-017-cli-assessment-rendering.md) | CLI assessment rendering details | proposed | PQ box header, colours, labels |
| [EPV-ADR-018](decisions/adr-018-auth-detail-curve.md) | Authentication detail names the EC curve | proposed | `EC P-256` not `EC 256` |
| [EPV-ADR-019](decisions/adr-019-gui-assessment-layout.md) | GUI assessment layout and tones | proposed | Banner first; CLI wording verbatim |
| [EPV-ADR-020](decisions/adr-020-no-verify-skips-all-validation.md) | `--no-verify` skips all three validation checks, not chain validation only | superseded | Historical pre-remediation observation, superseded by EPV-ADR-030; chain-only bypass is implemented. Owner review/UAT remain pending |
| [EPV-ADR-021](decisions/adr-021-verify-failure-exit-1.md) | A failed verification exits 1 by default | proposed | Supersedes EPV-ADR-016 |
| [EPV-ADR-022](decisions/adr-022-negotiated-group-governs-status.md) | The negotiated group governs key-exchange status; probe-accepted PQ groups are capability | proposed | Classical session is never reported Hybrid |
| [EPV-ADR-023](decisions/adr-023-legacy-only-requires-default-retry.md) | `LEGACY_ONLY_ENDPOINT` requires the default profile to fail twice | proposed | No false legacy finding on a transient error |
| [EPV-ADR-024](decisions/adr-024-negotiated-tls13-proves-support.md) | A negotiated TLS 1.3 session proves TLS 1.3 support | proposed | No NO_TLS13 beside TLSv1.3; no redundant probes |
| [EPV-ADR-025](decisions/adr-025-dhe-size-tiers-groupless-dhe.md) | TLS 1.2 DHE key exchange is tiered by the server's DH size | proposed | DHE ≥ 3072 is Interim |
| [EPV-ADR-026](decisions/adr-026-tls-protocol-labels.md) | Finding subjects use `TLS 1.x` protocol labels | proposed | One label per protocol |
| [EPV-ADR-027](decisions/adr-027-out-files-without-ansi.md) | Report files written with `--out` carry no ANSI colour codes | proposed | Plain-text report files |
| [EPV-ADR-028](decisions/adr-028-unsent-root-not-examined.md) | Deferred: a root the server does not send is not examined | proposed | Presented certificates only |
| [EPV-ADR-029](decisions/adr-029-self-signed-heuristic.md) | Declined: the self-signed heuristic stays `common_name == issuer` | proposed | Spec-mandated; rare trigger |
| [EPV-ADR-030](decisions/adr-030-no-verify-skips-chain-only.md) | `--no-verify` skips chain trust validation only | proposed | Implemented in PR #2; hostname and expiry still checked. Owner review/UAT remain pending |
| [EPV-ADR-031](decisions/adr-031-negotiated-box-dhe-size.md) | The Negotiated Connection box names groupless DHE with its size | proposed | Closure remediation |
| [EPV-ADR-032](decisions/adr-032-chain-validation-label.md) | Audit and report labels say "Chain validation" | proposed | Closure remediation |
| [EPV-ADR-033](decisions/adr-033-pq-not-selected-suffix-wording.md) | Wording of the PQ-accepted-but-not-selected suffix | proposed | Closure remediation |
| [EPV-ADR-034](decisions/adr-034-dhe-subject-stays-dhe.md) | The groupless DHE finding subject stays `DHE` | proposed | Closure remediation |
| [EPV-ADR-035](decisions/adr-035-group-probes-for-non-target-negotiated-group.md) | All ML-KEM group probes run when the negotiated group is not a probe target | proposed | Closure remediation |
| [EPV-ADR-101](decisions/adr-101-cipher-scan-locally-testable-only.md) | The cipher scan covers only locally testable suites | proposed | --full-scan probes ciphers the vendored OpenSSL can load, not everything a server might offer |
| [EPV-ADR-102](decisions/adr-102-smtp-no-version-probe-or-scan.md) | SMTP STARTTLS has no version probing or cipher scan | proposed | Each extra handshake costs a full EHLO->STARTTLS preamble and a new connection |
| [EPV-ADR-103](decisions/adr-103-sql-server-no-version-probe-or-scan.md) | SQL Server has no version probing or cipher scan | proposed | Each probe needs a fresh connection and TDS negotiation; the check stops before LOGIN7 |
| [EPV-ADR-104](decisions/adr-104-chain-validation-system-trust-store.md) | Chain validation uses the host system trust store | proposed | validate_chain uses X509StoreBuilder::set_default_paths even though OpenSSL is vendored |

## Specifications

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-SPEC-001](specs/spec-001-crypto-assessment.md) | Endpoint crypto assessment: weak crypto, RSA/EC exposure and PQ readiness | proposed | Types, classification table, probes, audit, CLI and GUI contract |
| [EPV-SPEC-002](specs/spec-002-endpoint-risk-verdict.md) | Endpoint risk verdict, NSA-tiered RSA/EC findings and CLI PQ checks | proposed | Verdict, tiering, default PQ probes, `--fail-on` |
| [EPV-SPEC-101](specs/spec-101-probe-contracts.md) | Probe contracts per protocol | proposed | Default ports, transports, upgrades and the 10 s connect/read/write timeouts |
| [EPV-SPEC-102](specs/spec-102-tls-check-report-fields.md) | TLS check report fields and certificate validation | proposed | TlsCheckResult fields and the three CertValidation checks (hostname, expiry, chain) |
| [EPV-SPEC-103](specs/spec-103-full-scan-model.md) | Full-scan model | proposed | Protocol-pinned handshakes per locally testable cipher suite; untested when the protocol is rejected |
| [EPV-SPEC-104](specs/spec-104-smtp-starttls-probe.md) | SMTP STARTTLS probe | proposed | connect_and_check_smtp: greeting, EHLO, STARTTLS, TLS upgrade; no version probing or scan |
| [EPV-SPEC-105](specs/spec-105-sql-server-probe.md) | SQL Server probe | proposed | connect_and_check_sql_server: TDS 8.0 direct TLS then TDS 7.x PRELOGIN; never sends LOGIN7 |
| [EPV-SPEC-106](specs/spec-106-no-verify-semantics.md) | `--no-verify` semantics | proposed | Chain-only bypass; validation remains present, chain_valid is None, and failed hostname/expiry checks still produce CERTIFICATE_INVALID |

## Plans

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-PLAN-001](plans/plan-001-crypto-assessment.md) | Weak-crypto, RSA/EC exposure and PQ-readiness assessment for endpoint verification | proposed | Core task done; Tasks 2–3 moved to PLAN-002 |
| [EPV-PLAN-002](plans/plan-002-endpoint-risk-verdict.md) | Endpoint risk verdict, NSA tiering, and CLI/GUI delivery of the crypto assessment | proposed | Core, ops/CLI, GUI tasks |

## Efforts

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [EPV-EFF-001](efforts/eff-001-crypto-assessment.md) | Weak-crypto and post-quantum readiness checks for endpoint verification | closing | Weak-cipher and PQ checks in verify-* |

## Guides

- [Chain-only `--no-verify` owner UAT checklist](../../guides/NO_VERIFY_UAT.md) — executable verification cases and evidence template; manual execution and owner acceptance remain pending.
