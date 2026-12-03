---
id: WFL-SPEC-001
type: specification
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Command palette model

## Scope
- Included: `PaletteEntry` and `search_palette` in `ssl-toolbox-ops/src/workflow.rs`.
- Excluded: The interactive menu (removed in 2.1; WFL-ADR-001).

## Governing Records
- WFL-ADR-001 — subcommand-only CLI.

## Inputs and Outputs
Each action is described by a `PaletteEntry` with `action` (integer used for routing), `alias` (short string for command-palette search, e.g. `g`, `pfx`, `legacy`), `title` (human label), `description` (one-line explanation) and `keywords` (search synonyms).

`search_palette` ranks entries by alias equality (120) > title equality (115) > prefix (100/95) > keyword match (90/80) > title substring (70) > description substring (60) > subsequence (40/35).

## States and Transitions
None.

## Interfaces
The `PaletteEntry` search model is retained for the GUI's command palette.

## Error Behavior
Exact matches always beat substring matches; ties break on title alphabetically.

## Verification Obligations
1. V-1 — Verify with the workflow unit tests that each rank tier orders as above and ties break alphabetically by title; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §10.1. at commit 067d558.

## Open Questions
None.
