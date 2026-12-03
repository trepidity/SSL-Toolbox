---
id: EPV-ADR-023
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
# `LEGACY_ONLY_ENDPOINT` requires the default profile to fail twice

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
Closure review Minor 4: any default-handshake error, including a transient TCP error, triggered the probe-profile fallback, and a successful fallback asserted that a default modern client cannot connect.

## Decision
When the default handshake fails, it is retried once with the default profile. Only if the retry also fails does the probe-profile fallback run; `LEGACY_ONLY_ENDPOINT` is emitted only when the fallback succeeds after both default attempts failed. A successful default retry is assessed normally with no legacy finding. A failure before the TLS handshake starts (DNS resolution, TCP connect or its timeout) is returned at once with no retry and no fallback, so an unreachable host costs one connect timeout, not three.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Classify the fallback result (protocol < TLS 1.2 etc.) | No extra handshake | Cannot detect a seclevel-only rejection reliably |

## Rationale
A repeat failure of the default profile is the observable fact the finding claims.

## Consequences
- Positive: closes the closure-review item.
- Negative: One extra handshake on endpoints whose TLS handshake fails.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: amends EPV-ADR-008 (proposed) and EPV-SPEC-001 Error Behavior; read EPV-ADR-008.

## Open Questions
None.
