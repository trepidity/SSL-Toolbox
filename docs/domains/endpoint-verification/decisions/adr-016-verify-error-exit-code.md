---
id: EPV-ADR-016
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Deferred: verify-* exits 0 on a failed connection unless --fail-on is given

## Scope
Process exit status of `verify-*` when the connection or handshake fails.

## Question and Context
Task 2 found the existing CLI prints the error and exits 0 on a failed verification. EPV-SPEC-002 assumed exit 1. EPV-ADR-004 keeps default exit codes unchanged.

## Decision
Deferred: the default path keeps exit 0 on failure (pre-existing behaviour). With `--fail-on`, a failed connection exits 1, so a gating script never reads a failure as a pass.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Defer; exit 1 only with --fail-on | No change for existing callers; gates are safe | Plain scripts still see 0 on failure |
| Exit 1 on every failure now | Conventional, root-cause fix | Changes default behaviour EPV-ADR-004 kept |

## Rationale
Changing the default exit code is outside the ask and EPV-ADR-004; the gating path is correct.

## Consequences
- Positive: `--fail-on` is safe for automation.
- Negative: a script that runs `verify-https` without `--fail-on` cannot detect an unreachable endpoint by exit code. Risk a person meets: a cron job reports success for a down endpoint.
- Follow-up: Jared to decide whether failures should exit 1 by default.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-002 Task 2 (commit 8061685; live output in docs/evidence/EPV-PLAN-002/, untracked); not reviewed by the owner. Conflicts: EPV-SPEC-002 Error Behavior assumed exit 1 on a failed connection — corrected in the same commit; read EPV-ADR-004, EPV-SPEC-001/002.

## Open Questions
Should a failed verification exit 1 by default? Recommended: yes.
