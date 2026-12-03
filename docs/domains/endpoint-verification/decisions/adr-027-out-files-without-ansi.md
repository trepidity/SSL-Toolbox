---
id: EPV-ADR-027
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
# Report files written with `--out` carry no ANSI colour codes

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
Closure review, declined to judge: report files written by `--out` contain ANSI colour escape codes (pre-existing `display.rs` behaviour).

## Decision
Output written to a file with `--out` is plain text with no ANSI escape sequences; terminal output keeps its colours.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Defer as pre-existing | Smaller effort | Every `--out` report the new assessment writes is polluted with escapes |

## Rationale
The effort's verdict and PQ box are exactly what people save to files.

## Consequences
- Positive: closes the closure-review item.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: none found; read EPV-SPEC-002 CLI rows, EPV-ADR-017.

## Open Questions
None.
