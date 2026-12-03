---
id: EPV-ADR-005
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
# Compute the assessment in core and carry it inside TlsCheckResult

## Scope
Where the assessment lives and is computed.

## Question and Context
Both front-ends must show identical findings (ARCHITECTURE.md §10.6). The assessment could be computed in ops, in each front-end, or in core.

## Decision
`ssl_toolbox_core::assessment::assess` is a pure function over `TlsCheckResult`; each `connect_and_check*` stores its output in `TlsCheckResult.assessment`.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Core, inside the result | One computation; travels in JSON, audit and both UIs; testable without network | Result struct grows |
| Ops | Keeps core smaller | Core callers (tests, future tools) lack it; another wrapper type |
| Front-ends | None | Breaks parity |

## Rationale
Single source of truth next to the data it reads; parity by construction.

## Consequences
- Positive: parity, offline unit tests.
- Negative: None.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while specifying EPV-SPEC-001; not reviewed by the owner. Conflicts: none found; read docs/domains (new), ARCHITECTURE.md §6, §10.6, §13, CONTRIBUTING.md.

## Open Questions
None.
