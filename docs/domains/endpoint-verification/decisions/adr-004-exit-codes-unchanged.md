---
id: EPV-ADR-004
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-001, EPV-REQ-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Security findings do not change process exit codes

## Scope
CLI exit status for verify commands.

## Question and Context
Under EPV-ADR-002 nearly every endpoint has Critical findings. A non-zero exit on findings would break existing scripts that treat exit 0 as "handshake and validation ran".

## Decision
Exit codes stay as today. A future opt-in flag (e.g. `--fail-on critical`) can be added on request.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Unchanged | No breakage | Scripts must parse output/JSON to gate on findings |
| Non-zero on Critical | CI-friendly | Breaks every existing caller immediately |
| Opt-in flag now | Both | Scope not asked for |

## Rationale
Not part of the ask; breaking callers is the costlier mistake.

## Consequences
- Positive: no caller breakage.
- Negative: no built-in CI gate yet.
- Follow-up: add `--fail-on` if Jared wants it.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while specifying EPV-SPEC-001; not reviewed by the owner. Conflicts: none found; read docs/domains (new), ARCHITECTURE.md §6, §10.6, §13, CONTRIBUTING.md.

## Open Questions
None.
