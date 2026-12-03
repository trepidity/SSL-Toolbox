---
id: EPV-ADR-026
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
# Finding subjects use `TLS 1.x` protocol labels

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
Closure review Minor 10: negotiated-suite subjects used OpenSSL labels (`TLSv1.2`) while scan subjects used `TLS 1.2`.

## Decision
Every finding subject and message names protocols as `SSL 3.0`, `TLS 1.0`, `TLS 1.1`, `TLS 1.2`, `TLS 1.3`, normalised in `assessment.rs`. The Negotiated Connection box keeps OpenSSL's protocol string.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Keep mixed labels | No audit churn | Same suite appears twice in one report |

## Rationale
One label per protocol in findings.

## Consequences
- Positive: closes the closure-review item.
- Negative: An audit entry recorded before the change may show one changed-finding line on the next check.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: none found; read EPV-ADR-009.

## Open Questions
None.
