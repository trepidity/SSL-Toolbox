---
id: EPV-ADR-022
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
# The negotiated group governs key-exchange status; probe-accepted PQ groups are capability

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
Closure review Important 1: status was the best of the negotiated group and every probe-accepted group, so a server that selects `x25519` for a client offering `X25519MLKEM768` and `x25519`, yet accepts a hybrid-only probe, read Hybrid with no classical finding — although real clients get classical key exchange.

## Decision
When the default handshake negotiated a group, key-exchange status is that group's classification and its tier finding (`CLASSICAL_KEY_EXCHANGE` or `INTERIM_KEY_EXCHANGE`) is emitted; probe-accepted groups stay in the detail (`; server also accepts <groups>`) and, when any is Hybrid or PostQuantum, the tier finding's message adds `the server accepts <groups> but selected <negotiated> for a client offering both`. `PQ_KEY_EXCHANGE` (Info) fires only when the negotiated group is Hybrid or PostQuantum. When no group was negotiated, the best-of rule of EPV-SPEC-001 still applies.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Keep best-of status | Shows capability | Hides the exposure real clients get; NOT AT RISK possible for a classical session |
| Best-of status plus a separate `PQ_NOT_PREFERRED` Warning | Keeps status semantics | Status and verdict disagree; Warning understates a classical session |

## Rationale
The effort exists to report harvest-now-decrypt-later exposure; what a client actually negotiates is that exposure.

## Consequences
- Positive: closes the closure-review item.
- Negative: An endpoint that supports hybrid but prefers classical now reads AT RISK.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: amends EPV-SPEC-001 *Key exchange status* (proposed); read EPV-ADR-001, -010, -014, EPV-SPEC-001/002.

## Open Questions
None.
