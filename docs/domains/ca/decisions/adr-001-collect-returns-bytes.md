---
id: CA-ADR-001
type: decision
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Certificate collection returns bytes, not a string

## Scope
the return type of collection.

## Question and Context
`Pkcs7Der` is binary. Decoding it as UTF-8 replaces every invalid byte with U+FFFD and writes a file that no longer parses — a corruption with no error attached to it.

## Decision
Collection returns `Vec<u8>`, not `String`. `CollectFormat::is_binary` marks the one format this applies to.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| `Vec<u8>` (chosen) | Binary formats survive | Callers handle bytes |
| `String` | Simple | Silent corruption of binary PKCS#7 |

## Rationale
A silent corruption with no error attached is worse than a type that forces the caller to handle bytes.

## Consequences
- Positive: No silent corruption.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §9.4 (Collection returns Vec<u8>). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
