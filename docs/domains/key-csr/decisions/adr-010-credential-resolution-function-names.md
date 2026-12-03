---
id: CSR-ADR-010
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca]
depends_on: [CSR-SPEC-001, CSR-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Credential resolution is `credentials::availability`, read by `resolve` and `status`

## Scope
The name of the single credential-resolution function cited in CSR-SPEC-001 and CSR-SPEC-004.

## Question and Context
Both specs say resolution lives in `credentials::resolve_with_source`. No such function exists in the workspace. Found while reconciling CSR-SPEC-001 (CSR-ADR-008); not in the ARC-ADR-015 list.

## Decision
Both specs name `credentials::availability()` in `ssl-toolbox-ops` as the single place the order is decided (environment, then the unlocked vault, returning `Ready`, `Locked`, `Missing` or `Misconfigured`), read by `credentials::resolve()` (what a CA call uses), `credentials::status()` (what a settings screen shows) and the CLI's passphrase-prompt decision. The behavior the specs describe (one decision point, no drift between UI and network call) is unchanged.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Correct the name to the code (chosen) | A verifier can find the function | None |
| Rename the function in code to match the spec | Specs untouched | Code change for a documentation defect |

## Rationale
The module comment and `availability` docs state the same one-decision-point intent under the current name.

## Consequences
- Positive: V-1 in CSR-SPEC-004 points at real symbols.
- Negative: None.
- Follow-up: None.

## Dependencies
CSR-SPEC-001, CSR-SPEC-004.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox-ops/src/credentials.rs` lines 154 (`availability`), 179 (`resolve`), 305-306 (`status` calls `availability`) and `crates/ssl-toolbox/src/main.rs` line 1470 (CLI calls `availability`); `grep -rn resolve_with_source crates` finds nothing. Conflicts: none found; read the key-csr decision index, CSR-SPEC-001, CSR-SPEC-004, CSR-ADR-004, CSR-ADR-007.

## Open Questions
None.
