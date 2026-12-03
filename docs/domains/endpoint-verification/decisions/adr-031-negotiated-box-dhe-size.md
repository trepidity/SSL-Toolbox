---
id: EPV-ADR-031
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
# The Negotiated Connection box names groupless DHE with its size

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
After EPV-ADR-025 the assessment detail reads `DHE <bits>`, but the CLI Negotiated Connection box and the GUI connection panel still print `Key Exchange: Unknown` for a TLS 1.2 DHE connection.

## Decision
For a groupless connection, the Negotiated Connection box's Key Exchange line reads `DHE <bits>` when the suite is DHE and `peer_temp_key_bits` is known, `RSA` for static RSA, and `Unknown` only when neither applies; the GUI connection panel shows the same text.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Consistent output | See Consequences |
| Leave `Unknown` | No change | Contradicts the assessment two boxes below |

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
