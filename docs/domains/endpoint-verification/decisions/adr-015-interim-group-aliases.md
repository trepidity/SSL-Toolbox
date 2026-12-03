---
id: EPV-ADR-015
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
# Interim group matching is case-insensitive and accepts P-384/P-521 aliases

## Scope
Matching of `INTERIM_KEY_EXCHANGE` group names.

## Question and Context
OpenSSL reports `secp384r1`; other sources and future versions may say `P-384`.

## Decision
Match `secp384r1`/`secp521r1`/`ffdhe3072+` case-insensitively and also `P-384`/`P-521`.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Accept aliases | Robust to naming | None |
| Exact OpenSSL names | Literal spec | Silent Critical if naming changes |

## Rationale
Misclassifying an interim group as Critical is a false alarm.

## Consequences
- Positive: stable tiering across OpenSSL naming.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-002 Task 1 (implementer call, adf2e31); not reviewed by the owner. Conflicts: none found; read EPV-ADR-002, EPV-SPEC-002.

## Open Questions
None.
