---
id: CSR-SPEC-005
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# `init` command

## Scope
- Included: the `ssl-toolbox init` command.
- Excluded: None.

## Governing Records
- CSR-SPEC-001 — layering.
- CSR-SPEC-002 — file contracts.

## Inputs and Outputs
| Invocation | Effect |
| --- | --- |
| `ssl-toolbox init` | Creates `./.ssl-toolbox/config.json` and `./.ssl-toolbox/sectigo.json` with template values if they do not already exist |
| `ssl-toolbox init --global` | Writes to `~/.ssl-toolbox/` instead |

Either invocation returns the list of files actually written.

## States and Transitions
None.

## Interfaces
CLI subcommand `init` (`--global` flag).

## Error Behavior
Existing files are never overwritten.

## Verification Obligations
1. V-1 — Verify at the CLI seam that a second `init` writes nothing and returns an empty list; expected result: existing files untouched.

## Evidence
Source: ARCHITECTURE.md §3.2. at commit 067d558.

## Open Questions
None.
