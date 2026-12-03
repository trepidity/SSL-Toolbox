---
id: CA-ADR-003
type: decision
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# `test_auth` fetches a token and nothing else

## Scope
how the settings screen verifies credentials.

## Question and Context
A settings screen needs to answer "are these credentials right?" without a side effect at the CA. Listing profiles cannot answer it cleanly: that call also requires a valid organisation ID.

## Decision
`CaPlugin::test_auth` fetches a token and stops there.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Token fetch only (chosen) | No CA-side effect; a wrong org ID does not look like a credential failure | Does not exercise org-level permissions |
| List profiles | Exercises more of the account | A wrong org ID would present as a credential failure and send the operator editing the wrong field |

## Rationale
Listing profiles also requires a valid organisation ID, so a wrong org ID would present as a credential failure and send the operator editing the wrong field.

## Consequences
- Positive: Clear diagnosis.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §9.1 (last paragraph). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
