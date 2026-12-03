---
id: EPV-ADR-010
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Probe ML-KEM groups on every HTTPS/LDAPS verification

## Scope
When `probe_pq_groups` runs. Amends EPV-ADR-001, which ran it only under `--full-scan`.

## Question and Context
Jared: 'make sure the ssltoolkit CLI supports these PQ checks'. Under EPV-ADR-001 a plain `verify-https` shows only the negotiated group; the full scan that reveals other accepted ML-KEM groups also runs ~40 cipher handshakes.

## Decision
Run the group probes (at most six TLS 1.3 handshakes) whenever TLS 1.3 is supported, independent of `--full-scan`.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Always (TLS 1.3 endpoints) | PQ capability visible by default | ~6 extra handshakes per check |
| Only with --full-scan | Fast default | PQ answer hidden behind a slow flag |
| New --pq flag | Explicit | Another flag for the main question users now ask |

## Rationale
PQ readiness is now the primary question; six handshakes are cheap next to the existing four-version probe.

## Consequences
- Positive: the CLI answers PQ readiness by default.
- Negative: a few hundred ms more per check.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while writing EPV-SPEC-002 / EPV-PLAN-002; not reviewed by the owner. Conflicts: amends EPV-ADR-001 (proposed) where noted; read EPV-ADR-001..009, EPV-SPEC-001.

## Open Questions
None.
