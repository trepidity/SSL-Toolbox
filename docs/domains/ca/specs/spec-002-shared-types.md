---
id: CA-SPEC-002
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Shared CA types (`CertProfile`, `SubmitOptions`, `CollectFormat`)

## Scope
- Included: types exported by `ssl-toolbox-ca`.
- Excluded: The Sectigo token mapping (CA-SPEC-007).

## Governing Records
- CA-SPEC-001 — trait.

## Inputs and Outputs
```rust
pub struct CertProfile { id: String, name: String, description: Option<String>, terms: Vec<i32> }
pub struct SubmitOptions { description: Option<String>, product_code: Option<String>, term_days: Option<i32> }
pub enum CollectFormat { PemCert, PemChain, Pkcs7 }
```

- `CertProfile::id` is an opaque string — any CA may use numeric IDs, GUIDs, or slugs.
- `CertProfile::terms` is the list of validity lengths in days the CA offers for that profile.
- `SubmitOptions::product_code` matches a `CertProfile::id`. If `None`, the plugin may pick a vendor default.
- `SubmitOptions::term_days` must be one of the profile's supported terms, or `None` to let the plugin pick (typically the longest available; CA-ADR-002).

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify by reading `crates/ssl-toolbox-ca/src/lib.rs`; expected result: the shapes above.

## Evidence
Source: ARCHITECTURE.md §8.2. at commit 067d558.

## Open Questions
`CollectFormat` here lists three variants; §9.4 lists seven (CA-SPEC-007). The legacy text does not reconcile them.
