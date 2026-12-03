---
id: CA-SPEC-002
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-001, CA-ADR-006, CA-ADR-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Shared CA types (`CertProfile`, `SubmitOptions`, `CollectFormat`, search types)

## Scope
- Included: types exported by `ssl-toolbox-ca`.
- Excluded: The Sectigo token mapping (CA-SPEC-007).

## Governing Records
- CA-SPEC-001 — trait.
- CA-ADR-006 — search types added to match the trait.
- CA-ADR-007 — `CollectFormat` has seven variants.

## Inputs and Outputs
```rust
pub struct CertProfile { id: String, name: String, description: Option<String>, terms: Vec<i32> }
pub struct SubmitOptions { description: Option<String>, product_code: Option<String>, term_days: Option<i32> }
pub enum CollectFormat {
    CertificateOnlyPem, CertificateIssuerAfterPem, CertificateChainPem,
    Pkcs7Der, Pkcs7Pem, IntermediatesRootPem, RootIntermediatesPem,
}
pub struct CertificateFilter {
    common_name: Option<String>, subject_alternative_name: Option<String>, serial_number: Option<String>,
    status: Option<String>, profile_id: Option<String>, size: Option<u32>, position: Option<u32>,
    include_dates: bool, // Default: true
}
pub struct CertificateSummary {
    id: String, common_name: String, subject_alternative_names: Vec<String>, serial_number: String,
    status: Option<String>, requested: Option<String>, expires: Option<String>,
}
pub struct CertificateDetails {
    id: String, common_name: String, subject_alternative_names: Vec<String>, serial_number: String,
    status: Option<String>, profile: Option<String>, term_days: Option<i32>, requested: Option<String>,
    expires: Option<String>, requester: Option<String>, comments: Option<String>, key_algorithm: Option<String>,
}
```

- `CertProfile::id` is an opaque string — any CA may use numeric IDs, GUIDs, or slugs.
- `CertProfile::terms` is the list of validity lengths in days the CA offers for that profile.
- `SubmitOptions::product_code` matches a `CertProfile::id`. If `None`, the plugin may pick a vendor default.
- `CollectFormat` has exactly these seven variants, in this order (`CollectFormat::ALL`, the order a UI offers them); each maps to a CLI/IPC token and a vendor token (CA-SPEC-007) — CA-ADR-007, proposed. `CollectFormat::is_binary` is true only for `Pkcs7Der`.
- `CertificateFilter`: every field is optional and empty means "do not filter"; `size` is capped by the plugin to what its API allows; `include_dates` fills status and dates per row (CA-SPEC-011, CA-ADR-004). `CertificateSummary::id` is the identifier `collect_cert` takes. Status and date fields of the summary, and the optional fields of `CertificateDetails`, are `None` when the CA does not return them; a gap renders blank rather than failing the lookup — CA-ADR-006, proposed.
- `SubmitOptions::term_days` must be one of the profile's supported terms, or `None` to let the plugin pick (typically the longest available; CA-ADR-002).

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify by reading `crates/ssl-toolbox-ca/src/lib.rs`; expected result: the shapes above and exactly seven `CollectFormat` variants.

## Evidence
Source: ARCHITECTURE.md §8.2 at commit 6ac9c30; reconciled to `crates/ssl-toolbox-ca/src/lib.rs` (CA-ADR-006, CA-ADR-007).

## Open Questions
None.
