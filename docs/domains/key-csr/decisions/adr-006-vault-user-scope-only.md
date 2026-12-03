---
id: CSR-ADR-006
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca]
depends_on: [CSR-SPEC-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# The credential vault exists in user scope only

## Scope
where the vault file may live.

## Question and Context
Should the vault also have a project-scope variant like `config.json`?

## Decision
User scope only (`~/.ssl-toolbox/credentials.vault`), deliberately. There is no project-scope vault.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| User scope only (chosen) | One home per user; no credential-sharing accident | No per-project vault |
| Project scope like config.json | Per-project credentials | Would end up committed to a repository or shared through a working directory |

## Rationale
A project-scope vault would end up committed to a repository or shared through a working directory. The file has exactly one home per user.

## Consequences
- Positive: No accidental credential sharing.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §3.1 (credentials.vault last paragraph). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
