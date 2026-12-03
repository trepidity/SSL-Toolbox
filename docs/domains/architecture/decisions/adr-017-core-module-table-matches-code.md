---
id: ARC-ADR-017
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture]
depends_on: [ARC-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# ARC-SPEC-004 lists every module `ssl-toolbox-core` declares

## Scope
The module table and dependency list of ARC-SPEC-004. Not the behavior of any module (domain records).

## Question and Context
The migrated module table (legacy §2.2) predates the `vault`, `ldap` and `assessment` modules, which other records and the code use (EPV-SPEC-001, ARC-REQ-009, ARC-ADR-006). ARC-ADR-015 kept the table as written and asked whether it should list them.

## Decision
ARC-SPEC-004 lists all thirteen modules declared in `crates/ssl-toolbox-core/src/lib.rs`, in that order, one line of purpose each, including `assessment`, `ldap` and `vault`. The dependency list is corrected to the crate's actual manifest (it also depends on `foreign-types`, `openssl-probe` and `openssl-sys`). The rule that core has no CA, `reqwest`, `tokio` or async dependency is unchanged and still holds.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| List every module (chosen) | The record matches `lib.rs`; V-1 verifiable | Table must change when a module is added |
| Keep the legacy ten-row table | Faithful to the migrated text | A governing surface description that omits three modules |

## Rationale
No product choice is open; a module list is a fact about the code.

## Consequences
- Positive: ARC-SPEC-004 is complete.
- Negative: None.
- Follow-up: None.

## Dependencies
ARC-SPEC-004.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox-core/src/lib.rs` lines 1-13 (thirteen `pub mod`, plus `pub use cert_types::*`), the public functions of each module, and `crates/ssl-toolbox-core/Cargo.toml` (dependencies: anyhow, foreign-types, openssl, openssl-probe, openssl-sys, serde, serde_json). Conflicts: none found; read the architecture decision index, ARC-SPEC-004, ARC-SPEC-007, ARC-ADR-006, ARC-ADR-015.

## Open Questions
None.
