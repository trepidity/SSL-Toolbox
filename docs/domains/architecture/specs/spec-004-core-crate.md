---
id: ARC-SPEC-004
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture]
depends_on: [ARC-SPEC-007, ARC-ADR-017]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Core crate (`ssl-toolbox-core`) module surface

## Scope
- Included: crate `ssl-toolbox-core`.
- Excluded: Behavior of the functions (domain records).

## Governing Records
- ARC-SPEC-007 — dependency rules (core never depends on CA or vendor crates).
- ARC-ADR-017 — the table lists every module `lib.rs` declares.

## Inputs and Outputs
The crate declares thirteen public modules (`crates/ssl-toolbox-core/src/lib.rs`) and re-exports `cert_types::*` at the crate root — ARC-ADR-017, proposed.

| Module | Responsibility |
| --- | --- |
| `assessment` | `assess`: pure function over a `TlsCheckResult` producing the weak-crypto, RSA/EC and post-quantum findings and the endpoint risk verdict (EPV-SPEC-001, EPV-SPEC-002); performs no I/O |
| `cert_types` | All shared data shapes: `CertDetails`, `PfxDetails`, `ConfigInputs`, `ConfigSummary`, `SanKind`, `SanName`, `CertValidation`, `CipherInfo`, `TlsCheckResult`, `CertFormat`, `CsrDefaults`, the assessment types (`CryptoAssessment`, `SecurityFinding`, `PqReadiness`, `EndpointRisk`, `RiskLevel`) and the LDAP result types |
| `config` | `generate_conf_from_inputs`, `generate_conf_from_cert_or_csr`, `summarize_conf` (OpenSSL config text to and from structure) |
| `convert` | `detect_format`, `pasted_to_bytes`, `pem_to_der`, `der_to_pem`, `pem_to_base64`, `format_description` |
| `key_csr` | `generate_private_key`, `generate_csr`, `generate_key_and_csr`, `extract_csr_details`, `extract_csr_details_from_bytes`, `csr_to_pem_text` |
| `ldap` | `LdapBindConfig`, `check_base_config`, `check_unauthenticated_base_config`: LDAPS RootDSE base search over a TLS stream |
| `mssql` | `connect_and_check_sql_server`: TDS PRELOGIN / TDS 8.0 negotiation, then certificate and cipher inspection |
| `pfx` | `create_pfx`, `create_pfx_legacy`, `create_pfx_legacy_3des`, `extract_pfx_details`, `extract_pfx_bundle_details` |
| `smtp` | `connect_and_check_smtp`: STARTTLS negotiation, then certificate and cipher inspection |
| `tls` | `perform_tls_handshake`, `probe_tls_versions`, `probe_pq_groups`, `probe_protocol_cipher_support`, `connect_and_check` |
| `validation` | `validate_peer_cert` (hostname, expiry, chain) |
| `vault` | `seal`, `open`, `SealedBlob`, `VaultError`: passphrase-sealed storage (scrypt, AES-256-GCM via the vendored OpenSSL); knows nothing about what it protects |
| `x509_utils` | `x509_to_cert_details`, `x509_to_pem_string`, `extract_sans`, `extract_cert_details`, `extract_cert_chain_details`, `collect_peer_chain`, `collect_peer_chain_report`, `collect_peer_untrusted_chain`, `extract_chain_from_ssl` |

Depends on: `anyhow`, `foreign-types`, `openssl` (vendored), `openssl-probe`, `openssl-sys`, `serde`, `serde_json`.

## States and Transitions
None.

## Interfaces
No awareness of any CA vendor. No reqwest, no tokio, no async.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify by reading `crates/ssl-toolbox-core/Cargo.toml`; expected result: only the dependencies listed, no `reqwest`/`tokio`/CA crates; and that `lib.rs` declares exactly the modules in the table.

## Evidence
Source: ARCHITECTURE.md §2.2 at commit 067d558; reconciled to `crates/ssl-toolbox-core/src/lib.rs` and `Cargo.toml` (ARC-ADR-017).

## Open Questions
None.
