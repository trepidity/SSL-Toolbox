---
id: EPV-ADR-024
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
# A negotiated TLS 1.3 session proves TLS 1.3 support

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
Closure review Minor 5: TLS 1.3 support was judged only from the version probe, so a transient probe failure produced `NO_TLS13` next to `Protocol: TLSv1.3` and skipped the PQ group probes.

## Decision
If the default handshake negotiated TLS 1.3, TLS 1.3 is recorded as supported without a version-probe handshake, `NO_TLS13` cannot fire, and the PQ group probes run. Likewise the negotiated group is recorded as supported in `pq_group_probes` without a probe handshake.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Keep probe-only | Simpler | Contradictory report on a transient failure; wasted handshakes |

## Rationale
A completed handshake is stronger evidence than a probe; no request beyond what the job needs.

## Consequences
- Positive: closes the closure-review item.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: none found; read EPV-SPEC-001 NO_TLS13 row, EPV-ADR-010.

## Open Questions
None.
