---
id: EPV-ADR-034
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
# The groupless DHE finding subject stays `DHE`

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
EPV-ADR-025 put the DH size in the key-exchange detail but did not say whether the finding subject carries it.

## Decision
The `CLASSICAL_KEY_EXCHANGE`/`INTERIM_KEY_EXCHANGE` subject for groupless DHE is `DHE`; the size appears in the key-exchange detail and the Negotiated Connection box (EPV-ADR-031).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Consistent output | See Consequences |
| Subject `DHE 2048` | Size in the finding line | Audit finding identity changes with key size |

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
