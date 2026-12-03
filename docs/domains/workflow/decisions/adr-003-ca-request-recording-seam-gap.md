---
id: WFL-ADR-003
type: decision
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow, ca]
depends_on: [WFL-SPEC-004, ARC-ADR-010]
external_dependencies: []
supersedes: []
superseded_by: []
---
# The CA request recording path is not exercised at L0 (known seam gap)

## Scope
test coverage of `ca_requests` recording.

## Question and Context
The recording path runs only after a successful CA submission, so it cannot be exercised at L0 without a live CA.

## Decision
Accepted as a known seam gap. The read path (`CaListRequests`) and the list's ordering, dedup and truncation rules are covered; the write itself is not.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Accept the gap (chosen) | No CA test double needed | Write path untested at L0 |
| Introduce a CA transport seam | L0 coverage | Design work; not done |

## Rationale
Recorded as a "Known seam gap" in the legacy section 10.3a; similar to ARC-ADR-010.

## Consequences
- Positive: Honest coverage statement.
- Negative: Write path covered only manually.
- Follow-up: Close with a CA test seam if desired.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §10.3a (Known seam gap). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
