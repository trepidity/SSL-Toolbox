---
id: CA-ADR-004
type: decision
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-011]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Search fills status and dates by default at the cost of one request per row

## Scope
`ca search` result content versus request cost.

## Question and Context
The list endpoint returns identifiers only, so a raw search result cannot answer "is this the live certificate?", which is the question a search is asked.

## Decision
`CertificateFilter::include_dates` is on by default and fills status and dates per row; it is a flag, and the page size is the operator's lever over the cost.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Enrich by default (chosen) | Answers the question a search is asked | One extra request per result |
| Identifiers only | One request | Cannot tell which certificate is live |

## Rationale
The extra request per result is the price of an answer; hence a flag and a page-size lever.

## Consequences
- Positive: Search is useful.
- Negative: Extra requests.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §9.8 (first paragraphs). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
