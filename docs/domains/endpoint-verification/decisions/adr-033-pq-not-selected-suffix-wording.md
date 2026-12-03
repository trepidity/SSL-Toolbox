---
id: EPV-ADR-033
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-001, EPV-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Wording of the PQ-accepted-but-not-selected suffix

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
EPV-ADR-022 specified the suffix but not how it joins the tier message.

## Decision
The tier finding message reads `<tier message without trailing period>; the server accepts <groups> but selected <negotiated> for a client offering both.`

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Consistent output | See Consequences |
| Separate sentence | Simpler join | Two sentences in one finding line |

## Rationale
One fact, one rendering across CLI, GUI and audit (ARC-REQ-007, EPV-ADR-009).

## Consequences
- Positive: no contradictory lines in one report.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (implementer hand-back, .superpowers/sdd/eff-001-crypto-assessment/fix-report.md, untracked); not reviewed by the owner. Conflicts: none found; read EPV-ADR-022..030, EPV-SPEC-001/002.

## Open Questions
None.
