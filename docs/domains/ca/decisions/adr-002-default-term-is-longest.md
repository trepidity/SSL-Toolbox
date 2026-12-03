---
id: CA-ADR-002
type: decision
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Sectigo submission defaults to the longest available term

## Scope
`term_days` default.

## Question and Context
When `options.term_days` is `None`, the plugin picks `*profile.terms.iter().max()`. A CA that lists `[90, 365, 730]` will default to 730 days.

## Decision
The longest available term is the default.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Longest available (chosen) | Fewer renewals | Short-dated certs need an explicit term |
| Shortest or fixed default | Shorter exposure | Not what the overwhelming majority of users want |

## Rationale
Accepted because: for the overwhelming majority of ssl-toolbox users, "longest available" is what they want — fewer renewals. Users with a specific term requirement pass `--term` (future flag; currently set via `SubmitOptions`). Short-dated certs are still reachable through the API; only the default changes.

## Consequences
- Positive: Fewer renewals.
- Negative: Surprise for users wanting short terms.
- Follow-up: Add a `--term` flag (the legacy text calls it a "future flag").

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (term_days on Sectigo submission defaults to the longest available), §9.5. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
`ca submit` already exposes `--term-days N` (README command reference); the legacy text still calls `--term` a future flag.
