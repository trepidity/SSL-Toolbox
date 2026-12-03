---
id: ARC-SPEC-003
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
# Ops crate (`ssl-toolbox-ops`) contract

## Scope
- Included: crate `ssl-toolbox-ops`, entry point `crates/ssl-toolbox-ops/src/lib.rs`.
- Excluded: Behavior of the individual operations (domain records).

## Governing Records
- ARC-REQ-007 — front-end parity.
- ARC-SPEC-007 — dependency rules.
- ARC-ADR-011 — ops is the single engine.

## Inputs and Outputs
It owns everything the toolbox does between the crypto primitives in `ssl-toolbox-core` and a user interface. It never prompts, never prints, and never touches a terminal. Every operation is expressed as one `OpRequest` in and one `OpResult` out, with results returned as structured, serde-serializable data.

| Module | Responsibility |
| --- | --- |
| `ops` | `OpRequest`, `OpOutcome`, `OpResult`, `run` — the single executor every front-end drives, including CA submit/collect/profiles |
| `secret` | `Secret` — passphrase wrapper: zeroizes on drop, refuses `Serialize`, redacts under `Debug` |
| `endpoint` | `EndpointProtocol`, target parsing (`normalize_target`), certificate-chain PEM export |
| `workflow` | `ActionKind`, `JobRecord`, `WorkspaceSnapshot`, profiles, previews, validation steps |
| `settings` | `AppConfig`, `UiState`, `~/.ssl-toolbox/` persistence |
| `audit` | Validation audit entries and run-over-run comparison |

Depends on: `ssl-toolbox-core`, `ssl-toolbox-ca`, `anyhow`, `serde`, `serde_json`, `zeroize`.

## States and Transitions
None.

## Interfaces
- Adding a capability means adding an `OpRequest` variant, which both front-ends then expose (ARC-REQ-007).
- No `cliclack`, no `crossterm`, no terminal I/O of any kind — this is a compile-enforced boundary, not a convention.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify by reading `crates/ssl-toolbox-ops/Cargo.toml`; expected result: no `cliclack`, `crossterm` or front-end crate dependency.
2. V-2 — Verify that a front-end operation is reachable via `ssl_toolbox_ops::run(OpRequest)` at the ops-executor seam (ARC-SPEC-009).

## Evidence
Source: ARCHITECTURE.md §2.1a. at commit 067d558.

## Open Questions
The legacy module table lists `credentials` only indirectly (CSR-SPEC-004 and ARCHITECTURE.md §9.1 name `ssl-toolbox-ops::credentials`); the table is kept as written.
