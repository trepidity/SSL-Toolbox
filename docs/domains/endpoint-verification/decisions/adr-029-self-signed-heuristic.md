---
id: EPV-ADR-029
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
# Declined: the self-signed heuristic stays `common_name == issuer`

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
Closure review, declined to judge: `is_self_signed` compares common name to issuer, so a leaf and issuer both lacking a CN would count as self-signed.

## Decision
Declined: the heuristic stays as EPV-SPEC-001 mandates (shared with `display.rs`). Public CAs' issuers carry a CN, so the misclassification needs two CN-less certificates in one chain.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Compare full subject and issuer DNs and key identifiers | Exact | Diverges from `display.rs`; changes a shared helper for a rare case |

## Rationale
Rare trigger; the effect is one signature not counted.

## Consequences
- Positive: closes the closure-review item.
- Negative: A CN-less chain may omit one signature algorithm from the authentication detail.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: none found; read EPV-SPEC-001.

## Open Questions
None.
