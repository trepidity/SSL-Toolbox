---
id: ARC-SPEC-001
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-ADR-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Workspace and crate roles

## Scope
- Included: the workspace layout and the role of each member crate.
- Excluded: The detailed contract of each crate (ARC-SPEC-002 .. 006).

## Governing Records
- ARC-SPEC-002 .. ARC-SPEC-006 — per-crate contracts.
- ARC-SPEC-007 — dependency rules.
- ARC-ADR-006 — vendored OpenSSL.

## Inputs and Outputs
The workspace is defined in `Cargo.toml` under `[workspace]`. All six member crates share one `version` and `edition = "2024"` via `[workspace.package]`. Shared dependencies are declared once in `[workspace.dependencies]`.

| Concern | Crate | Role |
| --- | --- | --- |
| Command-line interface | `ssl-toolbox` | clap subcommands, passphrase entry, terminal rendering |
| Desktop interface | `ssl-toolbox-gui` | Tauri v2 + React front-end |
| Headless orchestration | `ssl-toolbox-ops` | `OpRequest` / `OpResult` executor, workflow memory, settings, audit — the single engine both front-ends drive |
| Cryptographic primitives | `ssl-toolbox-core` | RSA/CSR generation, PFX build/inspect, TLS probing, format conversion, CSR config contracts |
| CA abstraction | `ssl-toolbox-ca` | `CaPlugin` trait, `CertProfile`, `SubmitOptions`, `CollectFormat` |
| Reference CA impl | `ssl-toolbox-ca-sectigo` | Sectigo Certificate Manager plugin, feature-gated |

The workspace is structured around a hard separation of concerns.

## States and Transitions
None.

## Interfaces
- The `CaPlugin` trait is the single extension seam. Adding a new CA vendor means implementing one trait in a new crate (CA-SPEC-003). The core library has no awareness of any CA vendor.
- All cryptography runs against a vendored OpenSSL 0.10 (the `openssl` crate with the `vendored` feature; ARC-ADR-006). There is no runtime dependency on a system OpenSSL, a system libcrypto, or a system trust store for operations that build artifacts. Chain validation during TLS verification still loads the platform's default trust paths (EPV-ADR-104).

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify the member list, shared `version`/`edition = "2024"` and `[workspace.dependencies]` by reading `Cargo.toml`; expected result: six members, one version, one edition.

## Evidence
Source: ARCHITECTURE.md §1, §2 intro. at commit 067d558.

## Open Questions
None.
