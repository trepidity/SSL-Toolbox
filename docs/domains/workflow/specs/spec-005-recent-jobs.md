---
id: WFL-SPEC-005
type: specification
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-SPEC-002, WFL-ADR-004]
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
- WFL-ADR-004 — replay behaviours, `transient`, and what stays open.

## Inputs and Outputs
Every non-transient action the GUI completes appends a `JobRecord` to `recent_jobs`; the CLI records none (WFL-ADR-004, proposed):

```rust
struct JobRecord {
    kind: ActionKind,
    summary: String,
    inputs: BTreeMap<String, String>,
    outputs: BTreeMap<String, String>,
    replay_data: BTreeMap<String, String>, // #[serde(default)]
    profile: Option<String>,
    timestamp_secs: u64,
    transient: bool,                       // #[serde(default)]
}
```

The list is capped at 20 most-recent entries (`push_recent_job` inserts at index 0 then truncates to 20). Re-applying a job's inputs/outputs through `apply_job_to_workflow` restores the artifact map (the keys `config`, `key`, `csr`, `cert`, `chain`, `pfx`, `legacy_pfx` and the four `*_host` keys) and, when the job has a `profile`, sets it as the active profile — IWH-03, WFL-ADR-004, proposed. No operation currently sets a job's profile, so ops-produced jobs leave it `None`.

`replay_data` carries action-specific parameters a rerun can pre-fill from:
- A convert job stores the explicit normalized target format (`pem`, `der` or `base64`) as `replay_data["format"]`; a rerun does not infer the format from the output suffix — IWH-01, WFL-ADR-004, proposed.
- Other jobs record, for example, `ca_request_id`, `request_id` and `format` (collect), and `port`, `full_scan` and `verify` (endpoint checks).

A job is `transient` when it describes a read rather than work the user did (for example loading CA settings); the GUI does not persist transient jobs.

State saved before `replay_data` or `transient` existed still loads: both fields default to empty and `false` — IWH-07, WFL-ADR-004, proposed.

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify at the persisted-state seam that the 21st job evicts the oldest and that applying a job restores its artifacts; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §10.4 at commit 067d558. Replay items from the resolved hardening board (docs/history/superpowers/boards/2026-04-15-interactive-workflow-hardening-execution-board.md, IWH-01/03/07) are placed per WFL-ADR-004; the contract above is checked against `crates/ssl-toolbox-ops/src/workflow.rs` and `ops.rs`.

## Open Questions
The board's third replay fix (IWH-07: "`NewConfig` replay falls back for jobs without `replay_data`") has no implementation to describe. No code in the workspace reads `replay_data` to rerun an action (the replay builders lived in the interactive CLI menu removed in 2.1, WFL-ADR-001; the GUI types mirror the field only), and a `NewConfig` job records no `replay_data`. What the code does: it loads old jobs without failing (above). Whether a front-end should consume `replay_data` is for the owner (WFL-ADR-004).
