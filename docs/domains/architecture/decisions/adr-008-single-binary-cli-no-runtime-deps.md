---
id: ARC-ADR-008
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
# The CLI is a single binary with no runtime dependencies

## Scope
CLI distribution form.

## Question and Context
How is the CLI delivered?

## Decision
The CLI is a single binary with no runtime dependencies. One executable. No JRE, no Python, no shared libraries beyond libc/kernel32. The desktop app additionally requires a platform webview (see README).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Single static-ish binary (chosen) | Runs on servers and jump hosts without installation steps | Vendored libraries (ARC-ADR-006) |
| Runtime-dependent distribution | Smaller binary | Deployment prerequisites (JRE, Python, shared libraries) |

## Rationale
Design principle 5 of the legacy ARCHITECTURE.md.

## Consequences
- Positive: Easy deployment.
- Negative: Larger binary.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §12 principle 5. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
