---
id: ARC-ADR-011
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture, ca]
depends_on: [ARC-REQ-007, ARC-SPEC-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# The ops crate is the single engine and the only place a CA plugin is wired

## Scope
where orchestration lives and where CA plugins are constructed.

## Question and Context
Should each front-end orchestrate and wire plugins itself, or share one engine?

## Decision
`ssl-toolbox-ops` is the single engine both front-ends drive, and the only crate that wires a CA plugin into the `CaPlugin` trait. Front-ends select the vendor feature; they never construct a plugin. A new vendor plugin gets a feature flag on `ssl-toolbox-ops` and `ops::ca_plugin` wiring behind `#[cfg(feature = "<vendor>")]`; front-end crates re-export the flag.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Shared ops engine, ops-only wiring (chosen) | Parity by construction; one place to add capabilities and CAs | Front-ends are thin |
| Front-ends wire plugins/orchestrate themselves | Front-end autonomy | Wiring a plugin in a front-end would give that front-end a CA the other one lacks; "Bypassing ops is how the two front-ends drift apart" |

## Rationale
Statements in sections 2.1a, 2.5 and 8.3 of the legacy ARCHITECTURE.md; this makes the parity contract of ARC-REQ-007 true by construction rather than by discipline.

## Consequences
- Positive: Parity cannot drift.
- Negative: Every capability needs an `OpRequest` variant.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §2.1a, §2.5, §8.3 step 5. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
