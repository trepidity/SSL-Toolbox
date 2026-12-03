---
id: WFL-SPEC-005
type: specification
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Recent jobs

## Scope
- Included: `UiState.recent_jobs`, `JobRecord`, `push_recent_job`, `apply_job_to_workflow`.
- Excluded: None.

## Governing Records
- WFL-SPEC-002 — state.

## Inputs and Outputs
Every successful action appends a `JobRecord` to `recent_jobs`:

```rust
struct JobRecord {
    kind: ActionKind,
    summary: String,
    inputs: BTreeMap<String, String>,
    outputs: BTreeMap<String, String>,
    replay_data: BTreeMap<String, String>,
    profile: Option<String>,
    timestamp_secs: u64,
}
```

The list is capped at 20 most-recent entries (`push_recent_job` inserts at index 0 then truncates to 20). Re-applying a job's inputs/outputs through `apply_job_to_workflow` restores the artifact map. `replay_data` carries action-specific parameters (key size, EKU, etc.) that the menu can use to pre-fill a rerun.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify at the persisted-state seam that the 21st job evicts the oldest and that applying a job restores its artifacts; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §10.4. at commit 067d558. Replay correctness items from the resolved hardening board (docs/history/superpowers/boards/2026-04-15-interactive-workflow-hardening-execution-board.md, IWH-01/03/07: replay persists the selected convert format, preserves profile metadata, and tolerates jobs saved before `replay_data` existed) are noted in Open Questions.

## Open Questions
The execution board resolved these behaviours (IWH-01, IWH-03, IWH-07) as fixes; the legacy ARCHITECTURE.md does not state them. They are listed here for the owner to confirm as part of this contract: replay stores the explicit convert format (not the output suffix); replay preserves `job.profile`; `NewConfig` replay falls back for jobs without `replay_data`.
