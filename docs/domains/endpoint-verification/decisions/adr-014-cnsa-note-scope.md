---
id: EPV-ADR-014
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# The CNSA 2.0 note on PQ_KEY_EXCHANGE covers probe-accepted groups

## Scope
When `PQ_KEY_EXCHANGE` says `(CNSA 2.0 grade)`.

## Question and Context
The note was specified per group; the finding lists the negotiated PQ group and every probe-accepted PQ group.

## Decision
The note appears when any listed group is `SecP384r1MLKEM1024` or `MLKEM1024`, including a probe-accepted group the default client did not negotiate.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Any listed group | Shows CNSA capability | A default client may still get ML-KEM-768 |
| Negotiated group only | Reflects the default client | Hides CNSA-capable servers |

## Rationale
The finding's subject already names the groups, so the reader sees which one is CNSA grade.

## Consequences
- Positive: CNSA-capable servers are visible.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-002 Task 1 (implementer call, adf2e31); not reviewed by the owner. Conflicts: none found; read EPV-ADR-002, EPV-SPEC-002.

## Open Questions
None.
