---
id: EPV-ADR-021
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-001, EPV-SPEC-002]
external_dependencies: []
supersedes: [EPV-ADR-016]
superseded_by: []
---
# A failed verification exits 1 by default

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
EPV-ADR-016 deferred whether `verify-*` should exit 1 when the connection or handshake fails; today it prints the error and exits 0 unless `--fail-on` is given.

## Decision
Every `verify-*` command exits 1 when the connection, STARTTLS/TDS upgrade or TLS handshake fails, with or without `--fail-on`. Findings and verdicts still never change the exit code on their own (EPV-ADR-004); `--fail-on` keeps exit 3 for a verdict at or above its threshold.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Keep exit 0 (EPV-ADR-016) | No change for existing scripts | A cron job or pipeline reports success for an unreachable endpoint |

## Rationale
Exit 0 on failure is a defect any caller reasonably expects not to have; the conventional contract is non-zero on failure. The behaviour change is limited to the failure path.

## Consequences
- Positive: closes the closure-review item.
- Negative: A script that relied on exit 0 for an unreachable endpoint now sees 1.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: supersedes EPV-ADR-016 (proposed); consistent with EPV-ADR-004; read EPV-SPEC-002 Error Behavior, EPV-REQ-003.

## Open Questions
None.
