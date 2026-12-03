---
id: CSR-ADR-003
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-SPEC-010]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Editing an existing config edits the text and never regenerates it

## Scope
how `LoadConfig` / `SaveConfig` treat configs written by someone else.

## Question and Context
Should the editor round-trip an existing `.cnf` through `ConfigInputs`?

## Decision
The file text is the source of truth. `LoadConfig` returns the file byte-for-byte and `SaveConfig` writes the submitted text byte-for-byte. Neither passes through `generate_conf_from_inputs`. This is a deliberate asymmetry with the round-trip of CSR-SPEC-009.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Edit the text (chosen) | Preserves comments, `req_extensions` stanzas, custom OID sections and hand-tuning | The tool cannot normalise a file |
| Regenerate via `ConfigInputs` | Uniform output | `ConfigInputs` is a complete description only of configs this tool generates; round-tripping through its 11 fields would silently discard everything else |

## Rationale
`ConfigInputs` is a complete description of a config this tool generates; a real config additionally carries comments, `req_extensions` stanzas, custom OID sections, and hand-tuning that `ConfigInputs` cannot express. So the editor never regenerates — it edits.

## Consequences
- Positive: Nothing silently discarded.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §4.5 (The file text is the source of truth). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
