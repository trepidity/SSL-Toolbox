---
id: CSR-ADR-007
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca]
depends_on: [CSR-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Setting only one of SCM_CLIENT_ID / SCM_CLIENT_SECRET is an error

## Scope
behavior when exactly one of the two environment credential variables is set.

## Question and Context
Environment overrides the vault when both are set. What if only one is?

## Decision
Setting only one is an error rather than a silent fallthrough.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Error (chosen) | Operator learns of the misconfiguration | Stops the call |
| Fall through to the vault | Keeps working | A half-configured override would otherwise authenticate as a different account than the operator intended |

## Rationale
A half-configured override would otherwise authenticate as a different account than the operator intended.

## Consequences
- Positive: No wrong-account authentication.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §3.1 (.env). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
