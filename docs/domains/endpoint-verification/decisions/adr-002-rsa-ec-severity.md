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
# Tier RSA, elliptic-curve and finite-field findings by the NSA December 2026 advisory

## Scope
Severity of RSA/EC/FFDH findings on key exchange and certificate keys (`CLASSICAL_KEY_EXCHANGE`, `INTERIM_KEY_EXCHANGE`, `RSA_EC_CERTIFICATE_KEY`, `INTERIM_CERTIFICATE_KEY`). Classical weak-crypto severities are unchanged.

## Question and Context
Jared asked for checks for what the X post names: Matthew Prince, 2026-12-02: "Assume anything that uses RSA or Elliptic Curve cryptography." The NSA advisory of the same day (PP-26-4956, quoted in Valsorda, "What to Make of the NSA Advisory") flags for replacement DSA, "elliptic curves other than P-384 or P-521 for ECDH or ECDSA", EdDSA and deprecated DH groups, keeps "RSA 3K or P-384" as the interim base for roots (2K for legacy), and targets ML-KEM-1024 / ML-DSA-87. The first version of this record made every RSA/EC use Critical.

## Decision
Two tiers. Every RSA/EC/FFDH use is still reported; only the severity differs.
- Critical (replace now): key exchange on X25519, X448, P-256 (secp256r1/prime256v1), any curve other than P-384/P-521, FFDH below 3072 bits, static RSA key exchange, or a TLS ≤1.2 ECDHE/DHE whose group is unknown; certificate keys that are DSA, Ed25519, Ed448, or EC on any curve other than P-384/P-521; RSA below 2048 (`WEAK_RSA_KEY`).
- Warning (interim stopgap, migrate to ML-KEM/ML-DSA): key exchange on P-384, P-521 or FFDH ≥ 3072; certificate keys RSA ≥ 2048 or EC P-384/P-521. RSA 2048 messages say it is the legacy minimum and RSA-3072/P-384 is the interim floor.
Hybrid (RFC 10024) and pure ML-KEM key exchange stay Info.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| NSA tiering | Actionable priority; matches the only primary technical guidance | Treats RSA-2048 leaves as interim while the public facts are unknown |
| Broad: all RSA/EC Critical (previous version) | Matches the post literally | Every endpoint identical; no priority signal |
| Narrow: only 256-bit curves reported | Quiet | Hides RSA/P-384 dependencies that still need migration |

## Rationale
Jared directed the amendment on 2026-12-03 ("Amend"), in reply to the recommendation to tier by the NSA advisory. Tiering keeps the full RSA/EC inventory (the post's point) while ordering the work (the advisory's point).

## Consequences
- Positive: an endpoint with hybrid key exchange and an RSA-3072/P-384 chain reads Interim, not At risk.
- Negative: if the undisclosed break covers RSA or P-384, Interim under-states it; a policy change is one table in `assess`.
- Follow-up: revisit when the briefing's details become public.

## Dependencies
None.

## Evidence
- Owner direction: Jared, 2026-12-03: "Amend" — replying to the proposal "amend EPV-ADR-002 to the NSA tiering". Wording of the tiers is Claude's.
- Sources: NSA PP-26-4956 via https://words.filippo.io/nsa-advisory/ .
- Conflicts: supersedes this record's earlier text (proposed, same file); EPV-SPEC-001 classification edited in the same commit; read EPV-ADR-001..009, EPV-SPEC-001.

## Open Questions
None.
