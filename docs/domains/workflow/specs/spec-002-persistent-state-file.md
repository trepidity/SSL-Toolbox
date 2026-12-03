---
id: WFL-SPEC-002
type: specification
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow, architecture]
depends_on: [ARC-REQ-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Persistent state (`state.json`) and workflow memory

## Scope
- Included: `~/.ssl-toolbox/state.json`.
- Excluded: The vault (CSR-SPEC-003).

## Governing Records
- ARC-REQ-008 — state files are 0600 in a 0700 directory.
- WFL-REQ-001 — workflow context.

## Inputs and Outputs
Serialized to `~/.ssl-toolbox/state.json`:

```rust
struct UiState {
    recent_paths: BTreeMap<String, String>,
    last_menu_choice: String,
    workflow: WorkflowMemory,
    recent_jobs: Vec<JobRecord>,
}
```

(plus `ca_requests`, WFL-SPEC-004.) `WorkflowMemory` holds the currently-active artifacts (config, key, csr, cert, chain, pfx, legacy_pfx) and endpoint hosts (https_host, ldaps_host, smtp_host, sql_server_host) along with the active profile (WFL-SPEC-003). Both front-ends pre-fill from `WorkflowMemory` and from the last-used value in `recent_paths`.

Private runtime state (recent paths, workflow memory, recent jobs, last menu choice, submitted CA request IDs).

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
Written with mode `0o600`; the enclosing directory is set to `0o700`. Unix-only enforcement; Windows relies on NTFS ACLs inherited from `%USERPROFILE%`.

## Verification Obligations
1. V-1 — Verify at the persisted-state seam that `state.json` is mode `0o600` in a `0o700` directory on Unix and that old state files without newer fields still load; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §10.2, §3.1 (state.json). at commit 067d558.

## Open Questions
None.
