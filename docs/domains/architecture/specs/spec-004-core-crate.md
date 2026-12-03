---
id: ARC-SPEC-004
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture]
depends_on: [ARC-SPEC-007]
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

## Inputs and Outputs
| Module | Responsibility |
| --- | --- |
| `cert_types` | `CertDetails`, `PfxDetails`, `ConfigInputs`, `ConfigSummary`, `SanKind`, `SanName`, `CertValidation`, `CipherInfo`, `TlsCheckResult`, `CertFormat`, `CsrDefaults` — all shared data shapes |
| `key_csr` | `generate_key_and_csr`, `extract_csr_details` |
| `pfx` | `create_pfx`, `create_pfx_legacy`, `create_pfx_legacy_3des`, `extract_pfx_details`, `extract_pfx_bundle_details` |
| `tls` | `perform_tls_handshake`, `probe_tls_versions`, `connect_and_check` |
| `smtp` | `connect_and_check_smtp` |
| `mssql` | `connect_and_check_sql_server` |
| `validation` | `validate_peer_cert` (hostname, expiry, chain) |
| `x509_utils` | `x509_to_cert_details`, `extract_cert_chain_details`, `collect_peer_chain`, `extract_chain_from_ssl` |
| `convert` | `detect_format`, `pem_to_der`, `der_to_pem`, `pem_to_base64`, `format_description` |
| `config` | `generate_conf_from_inputs`, `generate_conf_from_cert_or_csr`, `summarize_conf` |

Depends on: `anyhow`, `openssl` (vendored), `serde`, `serde_json`.

## States and Transitions
None.

## Interfaces
No awareness of any CA vendor. No reqwest, no tokio, no async.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify by reading `crates/ssl-toolbox-core/Cargo.toml`; expected result: only the dependencies listed, no `reqwest`/`tokio`/CA crates.

## Evidence
Source: ARCHITECTURE.md §2.2. at commit 067d558.

## Open Questions
The module table is from the legacy text and predates the `vault`, `ldap` and `assessment` modules (referenced by ARCHITECTURE.md §2.7, §3.1 and by EPV-SPEC-001). The table is kept as written; whether it should list them is for the owner.
