---
id: ARC-ADR-001
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Verification mode is hybrid: automated TDD plus owner UAT

## Scope
how behavior is verified in this repository (verification-policy mode).

## Question and Context
Which verification mode governs this project: UAT-only, automated, or hybrid? The legacy governing document CONTRIBUTING.md requires strict red/green TDD and CI gates; the owner accepts behavior by use.

## Decision
Mode: hybrid (automated TDD + owner UAT). Automated tests follow ARC-REQ-004 (red-green-refactor), ARC-REQ-005 (exact assertions) and the CI gates of ARC-REQ-006, written at the seams declared in ARC-SPEC-009. Behavioral acceptance remains with the owner; a build or a green suite is not behavioral acceptance.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Hybrid (chosen) | Automated regression protection plus owner acceptance of observable behavior | Both disciplines to maintain |
| UAT-only | No test maintenance | Not the repository's practice: CONTRIBUTING.md mandates TDD and CI gates |
| Automated only | Fully mechanical gate | Not the repository's practice: owner UAT is also used |

## Rationale
It records what the repository already did: AGENTS.md declared "Mode: hybrid (automated TDD + owner UAT)", citing CONTRIBUTING.md (red/green TDD and CI gates).

## Consequences
- Positive: Tests exist for behavior and gate CI.
- Negative: Test-writing cost on every behavior change.
- Follow-up: None.

## Dependencies
None.

## Evidence
AGENTS.md (Verification line) at commit 067d558 citing CONTRIBUTING.md (Test-Driven Development, Rules 2-3). Made by Claude on Jared's behalf on 2026-12-03 while executing ARC-PLAN-001; not reviewed by the owner. Conflicts: none found; read CONTRIBUTING.md, the hive design and the ARC indexes.

## Open Questions
None.
