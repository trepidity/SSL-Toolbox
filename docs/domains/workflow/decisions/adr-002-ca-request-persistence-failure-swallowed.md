---
id: WFL-ADR-002
type: decision
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow, ca]
depends_on: [WFL-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# A failure to record a submitted CA request is swallowed

## Scope
error handling when writing `ca_requests`.

## Question and Context
If persisting the note about a submitted CSR fails, should the submission report failure?

## Decision
A persistence failure is swallowed.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Swallow (chosen) | No false failure; no duplicate submission | The ID may not be listed |
| Fail the submission | Visible error | Turns bookkeeping into a submission failure and invites a duplicate submission |

## Rationale
The order exists at the CA whether or not the note about it was written, and turning bookkeeping into a submission failure would invite a duplicate submission.

## Consequences
- Positive: No duplicate orders.
- Negative: A request ID may go unrecorded.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §10.3a. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
