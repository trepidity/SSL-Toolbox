---
id: WFL-SPEC-006
type: specification
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-REQ-001, WFL-ADR-005]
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
- WFL-ADR-005 — scan behaviours the code implements, and the soft file cap.

## Inputs and Outputs
`WorkspaceSnapshot::scan(root)` walks up to 4 directory levels below `root`, skipping `.git`, `target`, `.ssl-toolbox`, `.claude`, and `node_modules`, and classifies files by extension and filename (WFL-ADR-005, proposed). Rules apply in this order:

1. `.pfx` / `.p12` is `Pfx`, or `LegacyPfx` if the name contains `legacy`.
2. A name containing `chain` with extension `.crt`, `.cer`, `.pem`, `.p7b` or `.p7c` is `Chain`.
3. Otherwise by extension:

| Extension | `ArtifactKind` |
| --- | --- |
| `.cnf` / `.conf` | `Config` |
| `.key` | `Key` |
| `.csr` | `Csr` |
| `.crt` / `.cer` | `Cert` |
| `.pem` | `Key` when the stem ends in `key`, `Csr` when it ends in `csr` (as a whole token: the stem is exactly that word or the word follows `.`, `_` or `-`, e.g. `server.key.pem`; IWH-04), otherwise `Cert` |

Any other file, including a `.p7b` / `.p7c` without `chain` in its name, is not classified and is left out.

Symlinks are skipped, directories and files alike, so the scan never leaves `root` through one (IWH-05). Unreadable directories are skipped silently. Results are sorted by path.

The scan stops descending once 200 files are collected. The limit is checked when a directory scan starts and after each subdirectory returns, not per file, so a single directory is read in full and a result can exceed 200 files. The detected workflow is the family (by file stem) with the highest score, with a bonus for having both a cert and a key.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify with the workflow unit tests the extension table, the 200-file cap and the depth limit; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §10.5 at commit 067d558. The compound-PEM and symlink rules are from the execution board (IWH-04/05), checked against `crates/ssl-toolbox-ops/src/workflow.rs` (WFL-ADR-005).

## Open Questions
None.
