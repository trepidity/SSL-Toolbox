---
id: WFL-SPEC-006
type: specification
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-REQ-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Workspace scanning

## Scope
- Included: `WorkspaceSnapshot::scan(root)`.
- Excluded: None.

## Governing Records
- WFL-REQ-001 — workflow context.

## Inputs and Outputs
`WorkspaceSnapshot::scan(root)` walks up to 4 directory levels below `root`, skipping `.git`, `target`, `.ssl-toolbox`, `.claude`, and `node_modules`, and classifies files by extension and filename:

| Extension | `ArtifactKind` |
| --- | --- |
| `.cnf` / `.conf` | `Config` |
| `.key` | `Key` |
| `.csr` | `Csr` |
| `.crt` / `.cer` | `Cert` (or `Chain` if name contains `chain`) |
| `.pem` | `Key` / `Csr` / `Cert` depending on filename suffix |
| `.pfx` / `.p12` | `Pfx` (or `LegacyPfx` if name contains `legacy`) |
| `.p7b` / `.p7c` (with `chain` in name) | `Chain` |

The scan is capped at 200 files. The detected workflow is the family (by file stem) with the highest score, with a bonus for having both a cert and a key.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify with the workflow unit tests the extension table, the 200-file cap and the depth limit; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §10.5. at commit 067d558. The symlink rule is from the execution board (IWH-04/05) and the code, see Open Questions.

## Open Questions
The execution board (IWH-04, IWH-05, resolved) states two behaviours the legacy ARCHITECTURE.md does not: PEM-suffixed key/CSR files are classified by compound filename (not as certificates), and the scan refuses recursive descent into symlinked directories. The code (`workflow.rs` skips `is_symlink()` entries and has a test `workspace_scan_skips_symlinked_directories_outside_root`) matches the second. Both are listed here for the owner to confirm as part of this contract.
