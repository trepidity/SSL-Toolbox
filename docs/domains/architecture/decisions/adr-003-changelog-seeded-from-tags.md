---
id: ARC-ADR-003
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-SPEC-010]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Seed the CHANGELOG from tag history and summarize sparse history

## Scope
the one-time seeding of CHANGELOG.md and how sparse history is handled.

## Question and Context
How to seed the CHANGELOG for twelve tagged releases (v1.0.0 to v2.0.1) when older commit messages are sparse?

## Decision
`## [Unreleased]` at the top; one section per tagged release, newest first, back-filled from `git log <prev-tag>..<tag>`, condensed to hive-format entries with SHAs where meaningful; for older releases (pre-v1.0.2) with sparser messages use a single condensed summary entry rather than fabricating detail; no `decision:` entries initially (they accumulate going forward).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Condensed summary for sparse history (chosen) | Honest about the source detail | Less granular |
| Invent per-commit detail | Uniform entries | Fabricates detail (rejected by the design) |

## Rationale
The design states: "use a single condensed summary entry rather than fabricating detail".

## Consequences
- Positive: The changelog does not misstate history.
- Negative: Older releases are coarse.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (section 3, Seeding Strategy). Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
