---
id: EPV-ADR-025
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
# TLS 1.2 DHE key exchange is tiered by the server's DH size

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
Closure review Minor 7: groupless TLS 1.2 DHE was always Critical with `Key Exchange: Unknown`, although EPV-ADR-002 rates FFDH ≥ 3072 as interim and the size is readable from the peer's temporary key.

## Decision
Core records the server's ephemeral key size for TLS ≤ 1.2 connections (from `SslRef::peer_tmp_key`) in `TlsCheckResult.peer_temp_key_bits: Option<u32>` (`#[serde(default)]`). Groupless DHE with ≥ 3072 bits is `INTERIM_KEY_EXCHANGE` (Warning); below 3072 or unknown stays `CLASSICAL_KEY_EXCHANGE` (Critical). Key-exchange detail reads `DHE <bits>` when known.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Keep DHE always Critical | No new field | Over-reports DHE ≥ 3072 against EPV-ADR-002 |

## Rationale
Applies EPV-ADR-002 tiering with data the handshake already has.

## Consequences
- Positive: closes the closure-review item.
- Negative: Old results deserialize with `None` and keep the Critical rating.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: none found; read EPV-ADR-002, EPV-SPEC-002 tier table.

## Open Questions
None.
