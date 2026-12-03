---
id: ARC-ADR-013
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture]
depends_on: [ARC-PLAN-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# §11.2 non-protections are the threat model's Excluded scope, not decisions

## Scope
ARC-PLAN-001 records migration.

## Question and Context
Whether each item ARCHITECTURE.md §11.2 says the tool does not protect against is its own decision record.

## Decision
The §11.2 non-protections form the Excluded line of ARC-REQ-009 (threat model); vault passphrase and unlock lifetime sit in CSR-ADR-005.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | Follows ARC-PLAN-001 | See Consequences |
| Eight decision records | One file per item | Records choices nobody weighed; inflates the index |

## Rationale
They are scope limits of one requirement, not alternatives chosen among.

## Consequences
- Positive: migration complete without owner input.
- Negative: A reader looking for a single non-protection finds it inside ARC-REQ-009.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Sonnet implementer, recorded by the Opus controller) on Jared's behalf on 2026-12-03 while executing ARC-PLAN-001 (commits d8432a6..cf10547); not reviewed by the owner. Conflicts: none found; read the architecture decision index and ARC-PLAN-001.

## Open Questions
None.
