---
id: ARC-SPEC-009
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Declared L0 test seams

## Scope
- Included: the test seams for automated tests in this repository.
- Excluded: None.

## Governing Records
- ARC-ADR-001 — hybrid verification mode.
- ARC-REQ-004, ARC-REQ-005 — TDD and exact assertions.
- ARC-ADR-010 — known seam gap: network-dependent verification.

## Inputs and Outputs
Tests are owed to behaviors, not to functions, and are written at the highest level that can express the behavior. These are the consumer seams a test may drive and the artifacts it may assert against. A test that reaches below these seams must name why.

| Seam | Drive it by | Assert against |
| --- | --- | --- |
| Ops executor | `ssl_toolbox_ops::run(OpRequest)` | The returned `OpOutcome` / `JobRecord`, and files written to disk |
| CLI | Invoking the built binary with subcommand + args | Exit status, stdout/stderr text, files written |
| GUI command layer | Invoking a `#[tauri::command]` handler directly | Its serialized return value |
| On-disk artifacts | Any op that writes | `.key` / `.csr` / `.pfx` / `.cnf` / exported `.pem` — validated with the system `openssl` where available |
| Persisted state | Ops that record | `~/.ssl-toolbox/state.json`, `validation-log.jsonl`, `credentials.vault` |
| Committed fixtures | Chain-order and parsing behavior | `samples/*.pem` golden files |

## States and Transitions
None.

## Interfaces
The seams above are the declared consumer seams for ARC-ADR-001 hybrid verification.

## Error Behavior
A test below these seams must name why. The network-dependent verification gap is ARC-ADR-010.

## Verification Obligations
1. V-1 — Verify that a new automated test drives one of the seams above or names why not; expected result: stated in the test or PR.

## Evidence
Source: ARCHITECTURE.md §2.7 (table and intro). at commit 067d558.

## Open Questions
None.
