---
id: ARC-SPEC-007
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture]
depends_on: []
external_dependencies: []
supersedes: []
superseded_by: []
---
# Crate dependency rules

## Scope
- Included: dependencies between workspace crates.
- Excluded: None.

## Governing Records
- ARC-ADR-011 — ops is the single engine and the only CA wiring point.
- ARC-REQ-007 — front-end parity.

## Inputs and Outputs
```
ssl-toolbox (CLI) ──┐
                    ├──▶ ssl-toolbox-ops ──▶ ssl-toolbox-core
ssl-toolbox-gui ────┘         │
     (Tauri)                  ├──▶ ssl-toolbox-ca
                              │
                              └──(feature sectigo)──▶ ssl-toolbox-ca-sectigo ──▶ ssl-toolbox-ca
```

## States and Transitions
None.

## Interfaces
- `ssl-toolbox-core` must never depend on `ssl-toolbox-ca` or any vendor crate (design principle 9: `ssl-toolbox-core` must compile without `ssl-toolbox-ca` in its dependency graph).
- `ssl-toolbox-ca` must never depend on `ssl-toolbox-core` or any vendor crate.
- Vendor plugin crates depend only on `ssl-toolbox-ca` (plus their HTTP/serde stack).
- `ssl-toolbox-ops` must never depend on a terminal or UI crate (`cliclack`, `crossterm`) or on any front-end crate.
- Front-end crates must never call `ssl-toolbox-core` directly for anything that has an `OpRequest` variant. Bypassing `ops` is how the two front-ends drift apart.
- `ssl-toolbox-ops` is the only crate that wires a CA plugin into the `CaPlugin` trait. Front-ends select the vendor feature; they never construct a plugin.

## Error Behavior
A violating dependency fails the build or review; no runtime error behavior is defined.

## Verification Obligations
1. V-1 — Verify each rule by reading the crate manifests; expected result: no edge outside the diagram.
2. V-2 — Verify that core compiles with `ssl-toolbox-ca` absent from its dependency graph (`cargo tree -p ssl-toolbox-core`); expected result: no CA crate.

## Evidence
Source: ARCHITECTURE.md §2.5, §12 principle 9. at commit 067d558.

## Open Questions
The legacy sentence "Front-end crates must never call `ssl-toolbox-core` directly for anything that has an `OpRequest` variant" is at odds with the CLI listing `ssl-toolbox-core` as a dependency (ARC-SPEC-002); kept as written.
