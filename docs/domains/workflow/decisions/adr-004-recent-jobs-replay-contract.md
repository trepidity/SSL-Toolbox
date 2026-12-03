---
id: WFL-ADR-004
type: decision
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-SPEC-005, WFL-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# WFL-SPEC-005 states the replay behaviours the code implements and leaves open the one it does not

## Scope
The board-resolved replay behaviours (IWH-01, IWH-03, IWH-07) and the shape of `JobRecord` in WFL-SPEC-005. Not workspace scanning (WFL-ADR-005).

## Question and Context
The 2026-04-15 hardening board resolved three replay fixes that the legacy ARCHITECTURE.md never stated, and WFL-SPEC-005 listed them as open questions for the owner to confirm. The board's fixes lived in the interactive CLI menu's replay builders, which were removed in 2.1 (WFL-ADR-001). The `JobRecord` block in the spec also omitted a field.

## Decision
Checked against the code, each behaviour is placed as follows in WFL-SPEC-005:
- IWH-01, explicit convert format: implemented on the recording side. A convert job stores its normalized target format (`pem`, `der` or `base64`) in `replay_data["format"]`, not the output suffix. Part of the contract.
- IWH-03, profile preserved: implemented in `apply_job_to_workflow`, which copies `job.profile` into the active profile when it is set. Part of the contract, with the observation that no operation currently sets a job profile (`JobBuilder` creates jobs with `profile: None`).
- IWH-07, old saved jobs: `replay_data` and `transient` carry `#[serde(default)]`, so a job saved before either existed loads with an empty map and `false`. Part of the contract. The `NewConfig`-specific replay fallback is not implemented: no code in the workspace reads `replay_data` to rerun an action (the GUI mirrors the field in its types only) and a `NewConfig` job records no `replay_data`. That stays an Open Question in WFL-SPEC-005, stated as what the code does.
- The `JobRecord` block gains `transient: bool` (a read-only job that front-ends do not persist), and "every successful action appends a job" is narrowed to what the GUI does: it records every non-transient job; the CLI records none.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Contract states what the code implements; unimplemented part stays open (chosen) | No claim the software does not meet | One open question remains in WFL-SPEC-005 |
| Declare all three behaviours contract | Matches the board's "Done" | Claims a replay consumer and a `NewConfig` fallback that do not exist |
| Declare none contract | Smallest spec | Drops behaviour the code does implement |

## Rationale
The code is the observed truth for what exists; whether a replay consumer should be rebuilt is a product call for the owner.

## Consequences
- Positive: WFL-SPEC-005 describes the persisted shape and the recorded replay data accurately.
- Negative: the stored `replay_data` has no reader today; the board's "Done" for replay regressions is not reproducible from this workspace (its tests lived in the removed menu code).
- Follow-up: decide whether a front-end should consume `replay_data` (a rerun feature) and, if so, specify it.

## Dependencies
WFL-SPEC-005, WFL-ADR-001.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox-ops/src/workflow.rs` lines 318-334 (`JobRecord`, `#[serde(default)]` on `replay_data` and `transient`), 403-406 (`push_recent_job`, truncate 20), 408-427 (`apply_job_to_workflow`, profile at 425-426); `crates/ssl-toolbox-ops/src/ops.rs` lines 794-797 (`.replay("format", &normalized)`), 686 (`NewConfig` job, no replay data), 1406 (`profile: None`); `crates/ssl-toolbox-gui/src/lib.rs` lines 66-72 (transient skipped, then `apply_job_to_workflow`, `push_recent_job`); no `replay_data` reader in `crates/*/src` or `ui/src` (types only). Tests found: `recent_jobs_keep_latest_first`, `workflow_memory_learns_from_jobs` (no profile or replay assertion), `load_state_accepts_legacy_json_without_new_fields` (state without `recent_jobs`, not a job without `replay_data`); none covers the three board behaviours. Board: docs/history/superpowers/boards/2026-04-15-interactive-workflow-hardening-execution-board.md. Conflicts: none found; read the workflow decision index, WFL-SPEC-002, WFL-SPEC-005, WFL-ADR-001.

## Open Questions
None.
