---
id: ARC-ADR-007
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-ADR-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# FIPS 140 mode is not supported

## Scope
FIPS 140-2/140-3 support.

## Question and Context
The `vendored` feature compiles OpenSSL from source without the FIPS provider. Users who need FIPS 140-2/140-3 validation cannot use ssl-toolbox for those workflows. Accept that?

## Decision
FIPS 140 mode is not supported. The vendored build does not compile the FIPS provider, and ssl-toolbox exposes no API to select it. Environments requiring FIPS must use a platform-native tool.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| No FIPS (chosen) | Cross-platform portability across a single statically-linked binary | FIPS workflows unsupported |
| Ship a FIPS provider | Serves regulated environments | Breaks static single-binary portability (implied by the legacy text) |

## Rationale
Accepted because: cross-platform portability across a single statically-linked binary is worth more than FIPS support for the target audience (engineers doing certificate plumbing, not regulated-environment operators). FIPS customers have platform-native tooling already.

## Consequences
- Positive: Portability.
- Negative: No FIPS validation.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (first entry, FIPS paragraph), §11.4. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
In ARCHITECTURE.md §13 this paragraph sits under the heading "Releases ship the CLI only" without its own heading; it is a separate tradeoff and is recorded separately.
