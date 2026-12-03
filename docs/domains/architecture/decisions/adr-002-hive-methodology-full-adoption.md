---
id: ARC-ADR-002
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Adopt the hive spec-first methodology in full

## Scope
the project's documentation and contribution methodology.

## Question and Context
ssl-toolbox grew from a single binary into a multi-crate workspace with a pluggable CA integration, feature-gated builds and a security-sensitive surface. Documentation was a README and USER_MANUAL; behavior was defined only by code and tests, regressions had no changelog trail, contributors had no merge gate and future CA plugin authors had no spec.

## Decision
Option A — Full Adopt of the hive methodology (source: ForkTheGhost/hive): spec-first, TDD-enforced, PR-gated. The workflow is `spec -> tests -> code`; every feature or behavioral change updates the spec in the same PR; every PR references a GitHub Issue and adds a CHANGELOG entry; CI gates are mandatory (ARC-REQ-001..006). The authoritative spec was ARCHITECTURE.md; under ARC-PLAN-001 it is the records under docs/domains/.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Option A — Full Adopt (chosen) | One-directional spec -> tests -> code; PR gate; changelog trail | Spec updates on every behavioral PR |
| Other options | Not recorded in the design (the label "Option A" implies options B.. existed) | Not recorded in the design |

## Rationale
Approved design, status Approved: "Scope: Full adoption — spec-first, TDD-enforced, PR-gated".

## Consequences
- Positive: Behavior has a contract, tests encode it, changes have a trail.
- Negative: Documentation overhead on every PR.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md (Methodology Contract, Problem; approved, dated 2026-04-17). Conflicts: none found; read ARC records and CONTRIBUTING.md.

## Open Questions
The design labels this "Option A" but does not list the other options; none are recorded here.
