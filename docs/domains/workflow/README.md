# workflow

Prefix `WFL`. Workflow memory, persistent state, palette and workspace scanning.

## Requirements

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [WFL-REQ-001](requirements/req-001-remember-workflow-context.md) | Front-ends pre-fill from remembered workflow context | proposed | WorkflowMemory and recent_paths feed pre-fill in both front-ends; recent jobs can be replayed |
| [WFL-REQ-002](requirements/req-002-retain-submitted-ca-request-ids.md) | Retain submitted CA request IDs | proposed | The last 50 submissions are remembered so ca collect can offer them back |

## Decisions

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [WFL-ADR-001](decisions/adr-001-cli-subcommand-only-no-menu.md) | The CLI is subcommand-only; navigation is the GUI's job | proposed | Interactive menu, dashboard and command palette removed in 2.1; workflow model kept front-end agnostic |
| [WFL-ADR-002](decisions/adr-002-ca-request-persistence-failure-swallowed.md) | A failure to record a submitted CA request is swallowed | proposed | The order exists at the CA regardless; failing the submission would invite a duplicate |
| [WFL-ADR-003](decisions/adr-003-ca-request-recording-seam-gap.md) | The CA request recording path is not exercised at L0 (known seam gap) | proposed | Recording runs only after a successful CA submission; read path and list rules are covered |
| [WFL-ADR-004](decisions/adr-004-recent-jobs-replay-contract.md) | WFL-SPEC-005 states the replay behaviours the code implements and leaves open the one it does not | proposed | Convert format, profile and old-state loading are contract; no replay consumer exists |
| [WFL-ADR-005](decisions/adr-005-workspace-scan-contract-matches-code.md) | WFL-SPEC-006 states the scan behaviours the code implements, including its soft file cap | proposed | Compound PEM names, all symlinks skipped, chain precedence, cap checked per directory |
| [WFL-ADR-006](decisions/adr-006-workspace-scan-hard-cap.md) | The workspace scan stops at 200 files | proposed | Hard cap, checked per file |
| [WFL-ADR-007](decisions/adr-007-iwh-07-obsolete.md) | The `NewConfig` replay fallback item is obsolete | proposed | No replay consumer since 2.1 |

## Specifications

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [WFL-SPEC-001](specs/spec-001-palette-model.md) | Command palette model | proposed | PaletteEntry fields and the search_palette ranking order |
| [WFL-SPEC-002](specs/spec-002-persistent-state-file.md) | Persistent state (`state.json`) and workflow memory | proposed | UiState shape, WorkflowMemory contents, file permissions 0600/0700 |
| [WFL-SPEC-003](specs/spec-003-active-profile.md) | Active profile | proposed | A profile is a named bundle scoping prompts; free-form names; no registry |
| [WFL-SPEC-004](specs/spec-004-submitted-ca-requests.md) | Submitted CA requests list | proposed | UiState.ca_requests: last 50, newest first, refreshed in place on duplicate ID; recorded in ops |
| [WFL-SPEC-005](specs/spec-005-recent-jobs.md) | Recent jobs | proposed | JobRecord shape; list capped at 20; apply_job_to_workflow restores artifacts; replay_data |
| [WFL-SPEC-006](specs/spec-006-workspace-scanning.md) | Workspace scanning | proposed | WorkspaceSnapshot::scan: depth 4, skip lists, extension classification, 200-file cap, symlink rule |

## Plans

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [WFL-PLAN-001](plans/plan-001-workbench-safety.md) | Workbench safety | provisional | Remediate the 17 deep review findings for #6 |

## Efforts

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [WFL-EFF-001](efforts/eff-001-workbench-safety.md) | Workbench safety | building | Safe, consistent certificate workflows across surfaces |
