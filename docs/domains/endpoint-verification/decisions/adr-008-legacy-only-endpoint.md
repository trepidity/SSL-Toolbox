---
id: EPV-ADR-008
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Assess endpoints a default client cannot reach, and flag them LEGACY_ONLY_ENDPOINT

## Scope
`connect_and_check` (HTTPS/LDAPS) when the default handshake fails.

## Question and Context
The default handshake uses library defaults (EPV-ADR-003), so an endpoint that speaks only TLS 1.0/1.1 or only weak suites fails with 'Failed to connect' and is never assessed — the worst endpoints get the least information.

## Decision
When the default handshake fails, retry once with the probe profile (security level 0, `ALL:COMPLEMENTOFALL:@SECLEVEL=0`, TLS 1.3 defaults). If that succeeds, build the result from it, run probes and assessment as usual, and add finding `LEGACY_ONLY_ENDPOINT` (Critical, category Protocol, subject `<host>:<port>`, message `A default modern client (OpenSSL 3.5) cannot connect; the endpoint only accepted legacy protocol or cipher settings.`). If both fail, return the original default-handshake error. SMTP and SQL Server unchanged.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Fallback + Critical finding | Weak endpoints get a full report; negotiated connection is labelled as legacy | One extra handshake on failure |
| Keep failing | No change | Worst endpoints invisible |
| Always use the probe profile | Simple | Negotiated connection no longer reflects a normal client |

## Rationale
The feature exists to surface weak endpoints; an unreachable-by-default endpoint is the strongest signal of all.

## Consequences
- Positive: TLS 1.0-only servers are assessed.
- Negative: an endpoint down for other reasons costs one more connect attempt (10 s timeout) before the error.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-001 (Task 1 hand-back); not reviewed by the owner. Conflicts: none found; read EPV-SPEC-001, EPV-ADR-001..005, ARCHITECTURE.md §13.

## Open Questions
None.
