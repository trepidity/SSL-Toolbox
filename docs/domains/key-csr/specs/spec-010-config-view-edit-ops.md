---
id: CSR-SPEC-010
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-ADR-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# LoadConfig / SaveConfig and save safety

## Scope
- Included: `OpRequest::LoadConfig` / `OpRequest::SaveConfig`.
- Excluded: Parsing of the config text for the summary (CSR-SPEC-011).

## Governing Records
- CSR-REQ-002 — view and edit.
- CSR-ADR-003 — edit, do not regenerate.

## Inputs and Outputs
| Operation | Contract |
| --- | --- |
| `LoadConfig` | Returns the file byte-for-byte |
| `SaveConfig` | Writes the submitted text byte-for-byte; copies the outgoing contents to `<path>.bak` before writing; reports that path in `OpOutcome::ConfigSaved.backup` |

Neither passes through `generate_conf_from_inputs`.

## States and Transitions
None.

## Interfaces
CLI: `view-config`, `save-config`; GUI: Create -> Edit config.

## Error Behavior
| Condition | Observable response | Recovery |
| --- | --- | --- |
| Backup fails | The save aborts rather than proceeding | Fix the cause and retry |
| Path does not exist yet | The file is created; no `.bak` | — |

Order matters: backing up after the write would produce a `.bak` byte-identical to the new file — a backup that cannot restore anything.

## Verification Obligations
1. V-1 — Verify at the ops-executor seam that `.bak` holds the pre-save contents, is created before the write, and is absent when saving a new path; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §4.5 (intro, Save safety). at commit 067d558.

## Open Questions
None.
