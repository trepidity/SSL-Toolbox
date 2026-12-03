---
id: EPV-ADR-032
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
# Audit and report labels say "Chain validation"

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
After EPV-ADR-030, `--no-verify` still checks hostname and expiry, so the audit/report label `Certificate Validation: Disabled` misstates what was skipped.

## Decision
Rendered labels for the `certificate_validation_requested` field read `Chain validation: enabled|skipped (--no-verify)` in CLI, GUI History and audit change lines; the wire field name stays unchanged for compatibility with existing audit logs.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Consistent output | See Consequences |
| Rename the field | Accurate wire name | Breaks reading existing `validation-log.jsonl` entries |

## Rationale
One fact, one rendering across CLI, GUI and audit (ARC-REQ-007, EPV-ADR-009).

## Consequences
- Positive: no contradictory lines in one report.
- Negative: The wire name stays slightly broader than its meaning.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (implementer hand-back, .superpowers/sdd/eff-001-crypto-assessment/fix-report.md, untracked); not reviewed by the owner. Conflicts: none found; read EPV-ADR-022..030, EPV-SPEC-001/002.

## Open Questions
None.
