---
id: EPV-ADR-007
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
# CBC_MODE_CIPHER fires only for CBC-mode suites

## Scope
The `CBC_MODE_CIPHER` rule in EPV-SPEC-001 Classification.

## Question and Context
As written ('not AEAD'), the rule also fires for RC4 and NULL suites, which are already `WEAK_CIPHER` Critical; the code name then misdescribes them.

## Decision
`CBC_MODE_CIPHER` fires only when the suite uses a CBC block cipher (IANA `_CBC_`; OpenSSL names of AES/CAMELLIA/ARIA/SEED/IDEA/DES suites without GCM/CCM/CHACHA20). Stream and NULL suites get only `WEAK_CIPHER`. Message: `Cipher suite uses CBC mode; prefer an AEAD suite (GCM or ChaCha20-Poly1305).`

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| CBC only | Accurate code and message | Slightly more matching logic |
| Keep 'not AEAD' | Simple | Duplicate, misleading Warning on Critical suites |

## Rationale
Each finding should say one true thing.

## Consequences
- Positive: no duplicate findings.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-001 (Task 1 hand-back); not reviewed by the owner. Conflicts: none found; read EPV-SPEC-001, EPV-ADR-001..005, ARCHITECTURE.md §13.

## Open Questions
None.
