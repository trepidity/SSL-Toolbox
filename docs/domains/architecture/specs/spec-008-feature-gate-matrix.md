---
id: ARC-SPEC-008
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture, ca]
depends_on: [ARC-ADR-005]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Feature gate matrix for the `sectigo` feature

## Scope
- Included: the `sectigo` Cargo feature across the workspace.
- Excluded: None.

## Governing Records
- ARC-ADR-005 — feature-gate all CA dependencies.
- ARC-REQ-006 — CI gate `cargo check --no-default-features`.

## Inputs and Outputs
| Crate | `sectigo` on (default) | `sectigo` off |
| --- | --- | --- |
| `ssl-toolbox` | Full CLI, `ca` subcommand wired to Sectigo | Full CLI, `ca` subcommand returns "No CA plugin compiled. Build with --features sectigo" |
| `ssl-toolbox-gui` | Full GUI, CA screens reach Sectigo | Full GUI, CA screens surface the same "No CA plugin compiled" error |
| `ssl-toolbox-ops` | `ca_plugin` constructs the Sectigo plugin | `ca_plugin` returns the "No CA plugin compiled" error |
| `ssl-toolbox-core` | Always built | Always built |
| `ssl-toolbox-ca` | Always built | Always built |
| `ssl-toolbox-ca-sectigo` | Built | Not built, not linked, no `reqwest` compiled |

## States and Transitions
None.

## Interfaces
Both front-ends re-export the flag onto `ssl-toolbox-ops`, so enabling `sectigo` on either one enables the same plugin in the same place.

## Error Behavior
With `sectigo` off, CA operations return the error "No CA plugin compiled. Build with --features sectigo" (the GUI surfaces the same error).

## Verification Obligations
1. V-1 — Verify `cargo check -p ssl-toolbox --no-default-features` passes; expected result: success, `ssl-toolbox-ca-sectigo` not built.
2. V-2 — Verify a `ca` subcommand on a `--no-default-features` build; expected result: the "No CA plugin compiled" error.

## Evidence
Source: ARCHITECTURE.md §2.6. at commit 067d558.

## Open Questions
None.
