---
id: ARC-SPEC-005
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture, ca]
depends_on: [ARC-SPEC-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# CA trait crate (`ssl-toolbox-ca`) public surface

## Scope
- Included: crate `ssl-toolbox-ca`, file `crates/ssl-toolbox-ca/src/lib.rs`.
- Excluded: The trait contract and shared type shapes (CA-SPEC-001, CA-SPEC-002).

## Governing Records
- CA-SPEC-001 — `CaPlugin` trait.
- CA-SPEC-002 — shared types.
- ARC-SPEC-007 — dependency rules.

## Inputs and Outputs
The crate is a single file and exports only:

- `trait CaPlugin: Send + Sync`
- `struct CertProfile { id, name, description, terms }`
- `struct SubmitOptions { description, product_code, term_days }`
- `enum CollectFormat { PemCert, PemChain, Pkcs7 }`

Depends on: `anyhow`, `serde`.

## States and Transitions
None.

## Interfaces
No HTTP, no JSON, no crypto. This crate is always compiled, regardless of features.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify by reading `crates/ssl-toolbox-ca/Cargo.toml`; expected result: only `anyhow` and `serde`.

## Evidence
Source: ARCHITECTURE.md §2.3. at commit 067d558.

## Open Questions
The `CollectFormat` listed here (`PemCert`, `PemChain`, `Pkcs7`) is superseded in ARCHITECTURE.md §9.4 by seven variants (CA-SPEC-007); the two sections disagree in the legacy text and both are kept.
