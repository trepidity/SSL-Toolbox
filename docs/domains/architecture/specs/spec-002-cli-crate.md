---
id: ARC-SPEC-002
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
# CLI crate (`ssl-toolbox`) contract

## Scope
- Included: crate `ssl-toolbox`, entry point `crates/ssl-toolbox/src/main.rs`.
- Excluded: The content of individual subcommands (see the domain records).

## Governing Records
- ARC-REQ-007 — front-end parity.
- ARC-ADR-011 — ops is the single engine.
- WFL-ADR-001 — subcommand-only CLI.

## Inputs and Outputs
The CLI is a thin front-end over `ssl-toolbox-ops`. It parses arguments, collects passphrases, hands one `OpRequest` to the ops crate, and renders the structured result for a terminal. It performs no orchestration of its own.

Depends on: `ssl-toolbox-ops`, `ssl-toolbox-core`, `ssl-toolbox-ca`, and `ssl-toolbox-ca-sectigo` (optional, via the `sectigo` feature).

## States and Transitions
None.

## Interfaces
- `clap` (derive) provides all subcommands. A subcommand is required; a bare `ssl-toolbox` prints help.
- `cliclack` is used only for secret entry and the `new-config` wizard — never for navigation. There is no interactive menu, dashboard, or command palette.
- `dotenvy::dotenv()` is called at startup; a missing `.env` is non-fatal.
- `crossterm` is used by `display.rs` for terminal-width-aware rendering.

## Error Behavior
A bare `ssl-toolbox` prints help (not an error path beyond that).

## Verification Obligations
1. V-1 — Verify by running the built binary with no arguments at the CLI seam (ARC-SPEC-009); expected result: help text.
2. V-2 — Verify by reading `crates/ssl-toolbox/Cargo.toml`; expected result: the dependency list above.

## Evidence
Source: ARCHITECTURE.md §2.1. at commit 067d558.

## Open Questions
"No interactive menu" duplicates the removal note in §10; WFL-ADR-001 holds the decision and this record holds the crate contract.
