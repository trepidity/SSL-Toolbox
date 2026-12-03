---
id: ARC-SPEC-010
type: specification
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# CHANGELOG entry format

## Scope
- Included: `CHANGELOG.md` entries added by PRs.
- Excluded: Release-section layout of back-filled history (ARC-ADR-003).

## Governing Records
- ARC-REQ-001 — every PR adds an entry.

## Inputs and Outputs
Each PR adds an entry under `## [Unreleased]` in `CHANGELOG.md`:

```markdown
### <type>: <short description> (`<commit-sha>`) — closes #N

One or two sentences describing what changed and why.
Reference [#N](https://github.com/trepidity/SSL-Toolbox/issues/N) for full context.
```

Types: `feat`, `fix`, `docs`, `chore`, `decision`. `decision` entries are for architectural or policy decisions that have no direct code change — they document why something is or isn't done and should be preserved long-term.

Released sections use `## vX.Y.Z — YYYY-MM-DD` followed by the same entry headings (hive design, section 3).

## States and Transitions
None.

## Interfaces
Entries are one per issue and reference the issue number.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify each new entry against the format above; expected result: type, short description, commit SHA, issue number and one or two sentences.

## Evidence
Source: CONTRIBUTING.md (CHANGELOG Format) at commit 6ac9c30; hive design section 3 (docs/history/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md).

## Open Questions
None.
