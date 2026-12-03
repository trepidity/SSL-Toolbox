---
id: EPV-ADR-006
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Accept that the vendored OpenSSL cannot probe RC4, DES, 3DES, IDEA, SEED or EXPORT suites

## Scope
Full-scan detection of weak suites absent from the vendored build.

## Question and Context
Task 1 verified that openssl-src 3.5.5 rejects RC4, DES, 3DES, IDEA, SEED and EXP suite names in `set_cipher_list` even at security level 0; NULL, ADH and AECDH suites load.

## Decision
Keep those names in the scan lists (inert, filtered by the locally-testable check, live again if a future build includes them). The full scan detects NULL and anonymous suites end to end; RC4/3DES/etc. are classified when negotiated by any path but not discoverable by the scan. Documented in EPV-SPEC-001 Error Behavior.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Accept, keep inert names | No new dependency; consistent with ARCHITECTURE.md §13 | A server offering only 3DES as a fallback is not flagged by the scan |
| Build OpenSSL with enable-weak-ssl-ciphers / legacy | Full detection | Changes the vendored crypto for every operation; larger attack surface |
| Hand-crafted ClientHello prober | Full detection, no weak crypto linked | Large new code surface |

## Rationale
ARCHITECTURE.md §13 already accepts 'locally testable only'; changing the vendored build for a scanner feature is the worse trade.

## Consequences
- Positive: no change to the shipped crypto.
- Negative: 3DES/RC4 support on a server goes undetected unless negotiated.
- Follow-up: revisit with a raw ClientHello prober if Jared wants full coverage.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-001 (Task 1 hand-back); not reviewed by the owner. Conflicts: none found; read EPV-SPEC-001, EPV-ADR-001..005, ARCHITECTURE.md §13.

## Open Questions
None.
