---
id: ARC-REQ-007
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-SPEC-003, ARC-SPEC-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Both front-ends reach every capability through the ops executor

## Scope
- Included: the CLI (`ssl-toolbox`) and the GUI (`ssl-toolbox-gui`).
- Excluded: None.

## Business Requirements
1. BR-1 — Neither front-end unlocks a capability the other lacks.

## Functional Requirements
1. FR-1 — Every capability is an `OpRequest` variant in `ssl-toolbox-ops`. Adding a capability means adding an `OpRequest` variant, which both front-ends then expose.
2. FR-2 — Both the CLI and the GUI reach a capability through `ssl_toolbox_ops::run` and nothing else.
3. FR-3 — Neither front-end may call `ssl-toolbox-core` directly for anything an `OpRequest` variant covers.
4. FR-4 — Front-ends differ only in these deliberate respects: secret collection (the CLI prompts on the terminal, the GUI collects in the webview; both hand a `Secret` to ops); input supply (`InputSource` lets an inspection take a file path or pasted text; the GUI offers both, since a certificate as often arrives in a ticket as in a file; the CLI stays path-only, because a shell already has `<` and a competing flag would be the worse answer); rendering (the CLI renders ANSI text via `display.rs`, the GUI renders React components; ops returns structured data to both).

## Acceptance Criteria
1. AC-1 — Given a new capability, when it is implemented, then it exists as an `OpRequest` variant and both front-ends expose it through `ssl_toolbox_ops::run`; verified by code review and the ops-executor seam (ARC-SPEC-009).
2. AC-2 — Given either front-end, when searched for direct `ssl-toolbox-core` calls that an `OpRequest` variant covers, then none exist; verified by code review.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §10.6, §12 principle 6, §2.1a last paragraph. at commit 067d558.

## Open Questions
The legacy text says front-ends "differ only in two respects" and then lists three bullets (secret collection, input supply, rendering). All three are kept.
