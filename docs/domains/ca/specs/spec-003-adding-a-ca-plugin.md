---
id: CA-SPEC-003
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca, architecture]
depends_on: [ARC-ADR-011]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Adding a new CA plugin crate

## Scope
- Included: the steps and constraints for a new vendor plugin.
- Excluded: None.

## Governing Records
- ARC-ADR-011 — only ops wires a plugin.
- ARC-ADR-005 — feature-gated.
- CSR-SPEC-004 — credential resolution.

## Inputs and Outputs
1. Create a new crate `ssl-toolbox-ca-<vendor>` that depends on `ssl-toolbox-ca`.
2. Define a config struct (`Serialize + Deserialize + Default`) — mirror `SectigoConfig`'s shape.
3. Define a plugin struct and implement `CaPlugin` for it. Keep `Send + Sync`.
4. Provide a `configure_with_config(&Config, debug) -> Result<Box<dyn CaPlugin>>` constructor that reads any required secrets from environment variables (never from the JSON config).
5. Add a feature flag `<vendor>` on `ssl-toolbox-ops`, gate the dependency behind `dep:ssl-toolbox-ca-<vendor>`, and wire `ops::ca_plugin` behind `#[cfg(feature = "<vendor>")]`. Front-end crates re-export the flag (`sectigo = ["ssl-toolbox-ops/sectigo", ...]`) but never construct a plugin themselves — wiring it in a front-end would give that front-end a CA the other one lacks.
6. Update the governing records and `CHANGELOG.md` (original text: "Update this document and `CHANGELOG.md`").

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify a new plugin against each step by review; expected result: all six steps satisfied.

## Evidence
Source: ARCHITECTURE.md §8.3. at commit 067d558.

## Open Questions
Step 4 says the plugin reads secrets from environment variables; §9.1 and §2.4 say the Sectigo plugin is handed credentials by `ssl-toolbox-ops` and does not read the environment. The legacy text does not reconcile them; both are kept.
