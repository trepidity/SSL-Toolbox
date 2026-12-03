---
id: CA-SPEC-001
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca, architecture]
depends_on: [ARC-SPEC-005, CA-ADR-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# `CaPlugin` trait contract

## Scope
- Included: `ssl-toolbox-ca/src/lib.rs`: the `CaPlugin` trait.
- Excluded: Shared type shapes (CA-SPEC-002).

## Governing Records
- ARC-SPEC-005 — the trait crate.
- ARC-ADR-011 — ops wires the plugin.
- CA-ADR-001 — collection returns bytes.
- CA-ADR-003 — `test_auth` is a token fetch.
- CA-ADR-006 — the trait is specified as the code defines it.

## Inputs and Outputs
```rust
pub trait CaPlugin: Send + Sync {
    fn name(&self) -> &str;
    fn list_profiles(&self, debug: bool) -> Result<Vec<CertProfile>>;
    fn submit_csr(&self, csr_pem: &str, options: &SubmitOptions, debug: bool) -> Result<String>;
    fn collect_cert(&self, request_id: &str, format: CollectFormat, debug: bool) -> Result<Vec<u8>>;
    fn search_certificates(&self, filter: &CertificateFilter, debug: bool) -> Result<Vec<CertificateSummary>>;
    fn certificate_details(&self, certificate_id: &str, debug: bool) -> Result<CertificateDetails>;
    fn test_auth(&self, debug: bool) -> Result<()>;
}
```

All seven methods are required (the trait has no default bodies). `Result` is `anyhow::Result`. The parameter types are in CA-SPEC-002 — CA-ADR-006, proposed.

| Method | Input | Output | Error surface |
| --- | --- | --- | --- |
| `name()` | — | Human-readable plugin name | Infallible |
| `list_profiles(debug)` | debug flag | Vector of `CertProfile` | Network, auth, parse errors |
| `submit_csr(csr_pem, options, debug)` | PEM CSR, options, debug flag | CA-assigned request/order ID as `String` | Submission failure or missing ID |
| `collect_cert(request_id, format, debug)` | ID from `submit_csr` or from a search result, target format | Certificate payload as `Vec<u8>` — raw bytes, because `Pkcs7Der` is binary (CA-ADR-001) | Not-ready, auth, format errors |
| `search_certificates(filter, debug)` | `CertificateFilter` (CA-SPEC-011) | `Vec<CertificateSummary>`, one page | Network, auth, parse errors |
| `certificate_details(certificate_id, debug)` | Certificate ID from a `CertificateSummary` | `CertificateDetails` for that one certificate | Network, auth, parse errors (failure of the lookup) |
| `test_auth(debug)` | debug flag | `()` when the CA accepted the credentials | Authentication failure. Performs the minimum needed to prove the credentials, with no CA-side effects, and does not depend on a valid organisation ID (CA-ADR-003) |

## States and Transitions
None.

## Interfaces
The `CaPlugin` trait is the single extension seam (ARC-SPEC-001).

## Error Behavior
See the Error surface column.

## Verification Obligations
1. V-1 — Verify by reading the trait and the Sectigo implementation; expected result: the seven methods and result types above.

## Evidence
Source: ARCHITECTURE.md §8 (code block), §8.1 at commit 6ac9c30; reconciled to `crates/ssl-toolbox-ca/src/lib.rs` (CA-ADR-006).

## Open Questions
None.
