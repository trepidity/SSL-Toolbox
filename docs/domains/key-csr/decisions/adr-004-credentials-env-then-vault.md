---
id: CSR-ADR-004
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca]
depends_on: [CSR-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Credentials resolve from environment first, then a user-scope vault

## Scope
where CA credentials come from.

## Question and Context
A desktop app launched from Finder or the Start menu inherits no shell environment and previously had no way to authenticate at all. Where should credentials live, and in what precedence?

## Decision
Credentials resolve through two layers and no others: environment variables first, then the vault. There is no JSON layer for a credential and no project scope for the vault.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Env first, then user-scope encrypted vault (chosen) | CI jobs, containers and jump hosts that already export `SCM_*` keep working untouched; the desktop app can authenticate | Two sources to reason about |
| JSON layer for credentials | Simple | Secrets in `*.json` (violates ARC-REQ-008) |
| Project-scope vault | Per-project credentials | Would be committed to a repository or shared through a working directory (CSR-ADR-006) |

## Rationale
Environment stays on top so CI jobs, containers and jump hosts that already export `SCM_*` keep working untouched; the vault exists because a desktop app launched from Finder or the Start menu inherits no shell environment and previously had no way to authenticate at all.

## Consequences
- Positive: Works for CLI, CI and desktop.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §3 (Credentials specifically), §3.1 (.env). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
