---
id: CSR-REQ-002
type: requirement
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-SPEC-010, CSR-SPEC-011, CSR-ADR-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# View and edit an existing .cnf without losing anything

## Scope
- Included: `OpRequest::LoadConfig` / `OpRequest::SaveConfig` (CLI: `view-config`, `save-config`; GUI: Create -> Edit config).
- Excluded: None.

## Business Requirements
1. BR-1 — An operator can open and fix a config written by someone else without the tool discarding comments, extra stanzas or hand-tuning.

## Functional Requirements
1. FR-1 — `LoadConfig` returns the file byte-for-byte; `SaveConfig` writes the submitted text byte-for-byte; neither passes through `generate_conf_from_inputs` (CSR-ADR-003).
2. FR-2 — A summary of the config is produced read-only by `summarize_conf` and never fails (CSR-SPEC-011).
3. FR-3 — `SaveConfig` copies the outgoing contents to `<path>.bak` before writing and reports that path in `OpOutcome::ConfigSaved.backup` (CSR-SPEC-010).

## Acceptance Criteria
1. AC-1 — Given a hand-written config with comments and extra sections, when it is loaded and saved unchanged, then the bytes are identical; verified at the ops-executor seam.
2. AC-2 — Given an existing file, when `SaveConfig` runs, then `<path>.bak` holds the previous contents; verified at the ops-executor seam.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §4.5. at commit 067d558.

## Open Questions
None.
