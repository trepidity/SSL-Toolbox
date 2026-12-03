---
id: EPV-ADR-019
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
# GUI assessment layout and tones

## Scope
Observable GUI layout EPV-SPEC-001/002 left open in the Verify view and certificate cards.

## Question and Context
The spec fixed content and tones per status but not placement, banner text or finding-line layout.

## Decision
Verdict banner first, with the CLI verdict text and `risk.reasons` verbatim; "Security assessment" panel after the Validation panel; "Post-Quantum Key Exchange" panel (sub-label "PQ key exchange groups") after Protocol support, ML-KEM groups as on/off pills; finding line = severity badge + bold subject + ": " + message; tones Critical danger, Warning warn, Info neutral, banner AtRisk danger / Interim warn / NotAtRisk ok; certificate card row "Public key" reads `<alg>[ <curve>] <bits>-bit` like the CLI. History view unchanged (risk changes appear in comparison lines).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As implemented | Mirrors CLI order and wording | Visual layout unverified until UAT |
| Separate assessment tab | Less scrolling | Splits the verdict from its evidence |

## Rationale
Parity with the CLI (ARCHITECTURE.md §10.6) and EPV-ADR-009.

## Consequences
- Positive: same information and wording in both front-ends.
- Negative: None.
- Follow-up: adjust after Jared's UAT.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-002 Task 3 (commit c3753e3); not reviewed by the owner. Conflicts: none found; read EPV-SPEC-001/002, EPV-ADR-009.

## Open Questions
None.
