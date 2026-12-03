---
id: EPV-ADR-018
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
# Authentication detail names the EC curve

## Scope
The `PqReadiness.authentication_detail` string for EC keys.

## Question and Context
Live output read `Vulnerable — EC 256; …` while the certificate lines say `EC P-256`; the detail was written before `public_key_curve` existed.

## Decision
For EC keys the detail uses `EC <curve>` (e.g. `EC P-256`) when `public_key_curve` is known, else `EC <bits>`.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Curve name | Matches cert lines and NSA tiers | None |
| Bits only | Current | Ambiguous (brainpool vs NIST) |

## Rationale
The tier depends on the curve, not the bit count.

## Consequences
- Positive: consistent wording.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-002 Task 2 (commit 8061685; live output in docs/evidence/EPV-PLAN-002/, untracked); not reviewed by the owner. Conflicts: EPV-SPEC-002 Error Behavior assumed exit 1 on a failed connection — corrected in the same commit; read EPV-ADR-004, EPV-SPEC-001/002.

## Open Questions
None.
