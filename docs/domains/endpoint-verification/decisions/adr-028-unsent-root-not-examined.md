---
id: EPV-ADR-028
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
# Deferred: a root the server does not send is not examined

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
Closure review, declined to judge: the verdict depends on whether the server sends its root; an omitted root's key and algorithm are never examined, though a classical trust anchor exposes authentication either way.

## Decision
Deferred: the assessment examines only presented certificates (EPV-REQ-002 FR-3). Resolving the trust anchor from the store during chain validation and assessing its key is a future capability.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Assess the resolved trust anchor now | Verdict independent of what the server sends | New chain-building path and spec; outside the asked scope |

## Rationale
Spec-mandated scope; the gap is recorded where it governs.

## Consequences
- Positive: closes the closure-review item.
- Negative: The same endpoint can read INTERIM or AT RISK depending on whether its root is sent.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: none found; read EPV-REQ-002, EPV-SPEC-001.

## Open Questions
None.
