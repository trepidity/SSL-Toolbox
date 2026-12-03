---
id: WFL-ADR-001
type: decision
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow, architecture]
depends_on: [WFL-SPEC-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# The CLI is subcommand-only; navigation is the GUI's job

## Scope
CLI interaction model.

## Question and Context
Should the CLI keep the `cliclack` interactive menu, dashboard and command palette?

## Decision
Removed in 2.1: the `cliclack` interactive menu, dashboard and command palette. Navigation is now the GUI's job; the CLI is subcommand-only. The workflow model survives because it is front-end agnostic — it records what the user has been working on so any front-end can pre-fill and suggest. The `PaletteEntry` search model is retained for the GUI's command palette.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Subcommand-only CLI (chosen) | One interaction model per front-end; CLI thin | No terminal menu |
| Keep the interactive menu | Guided terminal flow | Navigation duplicated across front-ends; removed in 2.1 |

## Rationale
Recorded as a removal note in the legacy section 10 header; navigation moved to the GUI.

## Consequences
- Positive: Thin CLI.
- Negative: No interactive terminal navigation.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §10 (Removed in 2.1 note), §2.1. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
