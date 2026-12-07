---
id: EPV-ADR-012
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
# Certificate validation failures count toward the risk verdict

## Scope
Whether hostname, expiry and chain failures (EPV-SPEC-001 is crypto-only) feed the verdict.

## Question and Context
'At risk' that ignores an expired or untrusted certificate would mislead: such an endpoint is broken today regardless of algorithms.

## Decision
Each present failed validation check is a Critical `CERTIFICATE_INVALID` finding (subject `hostname`, `expiry` or `chain`). As amended by EPV-ADR-030, `--no-verify` omits only chain trust validation: hostname and expiry checks remain present, and their failures still produce findings. An absent chain check does not produce a finding.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Include | Verdict means 'at risk', full stop | Verdict depends on --no-verify |
| Crypto only | Pure PQ/weak-crypto signal | An expired cert reads 'not at risk' |

## Rationale
Operators read the verdict as the bottom line.

Amended by EPV-ADR-030: under `--no-verify` only the chain check is absent; hostname and expiry failures still count.

## Consequences
- Positive: honest verdict.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while writing EPV-SPEC-002 / EPV-PLAN-002; not reviewed by the owner. Conflicts: none found; read EPV-ADR-001..009, EPV-SPEC-001.

## Open Questions
None.
