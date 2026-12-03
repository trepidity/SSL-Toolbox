---
id: ARC-ADR-018
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# ARC-REQ-007 counts three deliberate front-end differences

## Scope
The count in ARC-REQ-007 FR-4 of the respects in which the CLI and GUI differ. Not the parity rule itself.

## Question and Context
The legacy text said the front-ends "differ only in two respects" and then listed three (secret collection, input supply, rendering). ARC-ADR-015 kept both.

## Decision
FR-4 says the front-ends differ in three deliberate respects and lists the same three. The list is the substantive content (each item is described and justified); the count was the error. No respect is dropped.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Count follows the list: three (chosen) | Nothing the legacy text described is removed | None |
| Keep "two" and drop one respect | Matches the stale count | Silently removes a documented, deliberate difference (input supply or rendering) |

## Rationale
A count that disagrees with its own list is a typo-class defect; deleting a described difference would be a product change.

## Consequences
- Positive: FR-4 is internally consistent.
- Negative: None.
- Follow-up: None.

## Dependencies
ARC-REQ-007.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against the three differences in code: secret prompting in `crates/ssl-toolbox/src/main.rs` (`prompt_new_password`) versus the webview, `InputSource` in `crates/ssl-toolbox-ops` (GUI offers path and pasted text), and `crates/ssl-toolbox/src/display.rs` versus the React components. Conflicts: none found; read the architecture decision index, ARC-REQ-007, ARC-SPEC-003, ARC-ADR-011, ARC-ADR-015.

## Open Questions
None.
