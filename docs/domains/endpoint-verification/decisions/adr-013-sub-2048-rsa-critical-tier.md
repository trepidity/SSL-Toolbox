---
id: EPV-ADR-013
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# RSA keys below 2048 bits carry both WEAK_RSA_KEY and RSA_EC_CERTIFICATE_KEY

## Scope
Certificate-key findings for RSA under 2048 bits.

## Question and Context
EPV-SPEC-002 lists DSA, EdDSA and non-P-384/P-521 EC for `RSA_EC_CERTIFICATE_KEY` and RSA ≥ 2048 for `INTERIM_CERTIFICATE_KEY`; RSA below 2048 fell in neither, while EPV-ADR-002 says every RSA/EC use is reported.

## Decision
RSA below 2048 gets `WEAK_RSA_KEY` (classical weakness) and `RSA_EC_CERTIFICATE_KEY` (Critical tier of the RSA/EC inventory).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Both findings | Inventory complete; tier explicit | Two Critical lines for one key |
| WEAK_RSA_KEY only | One line | RSA/EC inventory misses the key |

## Rationale
The RSA/EC inventory must be complete per EPV-ADR-002.

## Consequences
- Positive: every RSA/EC key appears exactly once in the RSA/EC tier codes.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-002 Task 1 (implementer call, adf2e31); not reviewed by the owner. Conflicts: none found; read EPV-ADR-002, EPV-SPEC-002.

## Open Questions
None.
