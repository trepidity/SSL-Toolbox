---
id: ARC-ADR-005
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-SPEC-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Feature-gate all CA dependencies

## Scope
how CA vendor code is compiled in.

## Question and Context
Should CA vendor code always be linked, or optional?

## Decision
Feature-gate all CA dependencies. A `--no-default-features` build must produce a working binary with no vendor plugin code linked in. The `sectigo` feature is on by default (ARC-SPEC-008).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Feature-gated (chosen) | Standalone build with no CA dependency; first-class sans-Sectigo target | Two build configurations to test (ARC-REQ-006) |
| Always linked | One configuration | Every build carries the HTTP/CA stack |

## Rationale
Design principle 2 of the legacy ARCHITECTURE.md.

## Consequences
- Positive: Smaller dependency surface when no CA is needed.
- Negative: Extra CI gate.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §12 principle 2. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
