---
id: CA-SPEC-001
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca, architecture]
depends_on: [ARC-SPEC-005]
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

## Inputs and Outputs
```rust
pub trait CaPlugin: Send + Sync {
    fn name(&self) -> &str;
    fn list_profiles(&self, debug: bool) -> Result<Vec<CertProfile>>;
    fn submit_csr(&self, csr_pem: &str, options: &SubmitOptions, debug: bool) -> Result<String>;
    fn collect_cert(&self, request_id: &str, format: CollectFormat, debug: bool) -> Result<String>;
}
```

| Method | Input | Output | Error surface |
| --- | --- | --- | --- |
| `name()` | — | Human-readable plugin name | Infallible |
| `list_profiles(debug)` | debug flag | Vector of `CertProfile` | `anyhow::Result` — network, auth, parse errors |
| `submit_csr(csr_pem, options, debug)` | PEM CSR, options, debug flag | CA-assigned request/order ID as `String` | `anyhow::Result` — submission failure or missing ID |
| `collect_cert(request_id, format, debug)` | ID from `submit_csr`, target format | Certificate payload as `String` (PEM or base64 PKCS#7) | `anyhow::Result` — not-ready, auth, format errors |

## States and Transitions
None.

## Interfaces
The `CaPlugin` trait is the single extension seam (ARC-SPEC-001).

## Error Behavior
See the Error surface column.

## Verification Obligations
1. V-1 — Verify by reading the trait and the Sectigo implementation; expected result: the four methods and result types above.

## Evidence
Source: ARCHITECTURE.md §8 (code block), §8.1. at commit 067d558.

## Open Questions
The legacy §8 trait predates `CaPlugin::test_auth` (§9.1, CA-SPEC-004) and says `collect_cert` returns `String`, while §9.4 says collection returns `Vec<u8>` (CA-ADR-001, CA-SPEC-007). The §8 text is kept as written; the later sections show the observed shape.
