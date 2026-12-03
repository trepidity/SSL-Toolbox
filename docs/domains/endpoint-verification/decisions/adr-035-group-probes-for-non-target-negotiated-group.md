---
id: EPV-ADR-035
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
# All ML-KEM group probes run when the negotiated group is not a probe target

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
EPV-ADR-024 skips the probe for the negotiated group; when the negotiated group is classical (e.g. `x25519`) it is not one of the six ML-KEM probe targets.

## Decision
Only a probe whose target equals the negotiated group is skipped; when the negotiated group is not an ML-KEM probe target, all six group probes run (they establish the capability EPV-ADR-022 reports).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Consistent output | See Consequences |
| Skip probes when classical was negotiated | Fewer handshakes | Loses the capability detail EPV-ADR-022 relies on |

## Rationale
One fact, one rendering across CLI, GUI and audit (ARC-REQ-007, EPV-ADR-009).

## Consequences
- Positive: no contradictory lines in one report.
- Negative: Six handshakes on classical TLS 1.3 endpoints, as before.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (implementer hand-back, .superpowers/sdd/eff-001-crypto-assessment/fix-report.md, untracked); not reviewed by the owner. Conflicts: none found; read EPV-ADR-022..030, EPV-SPEC-001/002.

## Open Questions
None.
