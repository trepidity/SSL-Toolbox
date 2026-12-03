---
id: EPV-ADR-002
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-001, EPV-REQ-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Report all RSA, elliptic-curve and finite-field key exchange and RSA/EC/EdDSA/DSA certificate keys as Critical

## Scope
Severity of the RSA/EC exposure findings (`CLASSICAL_KEY_EXCHANGE`, `RSA_EC_CERTIFICATE_KEY`). Does not change classical weak-crypto severities.

## Question and Context
Jared asked for checks for what the X post names: Matthew Prince, 2026-12-02: "Assume anything that uses RSA or Elliptic Curve cryptography." Others (e.g. Filippo Valsorda, per TNW) read the NSA guidance more narrowly: 256-bit curves at risk, RSA and P-384 acceptable as a stopgap. Nothing public says what was broken.

## Decision
Follow the post's broad line: every RSA, EC (any curve), EdDSA, DSA certificate key and every non-ML-KEM key exchange (ECDH, X25519/X448, FFDH, static RSA) is Critical. FFDH is included because Shor's algorithm breaks it equally.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Broad: all RSA/EC Critical | Matches the ask and the post; nothing slips through | Every current endpoint shows Critical until migrated |
| Narrow: 256-bit curves Critical, RSA/P-384 Warning | Matches one expert reading | Contradicts the post the ask cites; may under-report |
| Separate informational PQ section, no severity | Quiet | Hides the exact risk the user asked to surface |

## Rationale
The ask names the post; under-reporting a possible break is the worse failure. Severity is a single table in `assess`, so a narrower policy later is a one-place change.

## Consequences
- Positive: inventory of every RSA/EC dependency.
- Negative: findings are Critical almost everywhere today; operators must read the PQ verdict, not the count.
- Follow-up: revisit when the briefing's details become public.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while specifying EPV-SPEC-001; not reviewed by the owner. Conflicts: none found; read docs/domains (new), ARCHITECTURE.md §6, §10.6, §13, CONTRIBUTING.md.

## Open Questions
None.
