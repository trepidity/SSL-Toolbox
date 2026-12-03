---
id: EPV-ADR-009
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
# Finding messages, subjects and verdict details are as implemented in assessment.rs

## Scope
Observable wording EPV-SPEC-001 left open: finding messages, subjects for derived cases, key-exchange and authentication detail strings, certificate position labels.

## Question and Context
EPV-SPEC-001 fixed codes, severities and categories but not every string. The Task 1 implementer chose them (task-1 report, 'Calls I made').

## Decision
Adopt the implemented wording, with the source of truth `crates/ssl-toolbox-core/src/assessment.rs`: LEGACY_PROTOCOL subjects normalised to `TLS 1.0`/`TLS 1.1`/`SSLv3`; KEY_EXCHANGE_UNKNOWN subject `key exchange`; groupless TLS ≤1.2 subject `ECDHE`/`ECDH`/`DHE`/`RSA` with detail `none (<kind> key exchange)`; empty chain detail `No certificate chain`; positions `leaf`, `intermediate <index>`, `root`; probe detail `<negotiated>; server also accepts <groups>`. Front-ends render these strings verbatim and never rephrase them.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Adopt implemented wording | Already tested; one source | Wording chosen by an agent |
| Rewrite all strings in the spec | Owner-visible list | Churn with no behavioural gain |

## Rationale
Strings are pinned by unit tests; parity requires front-ends to pass them through.

## Consequences
- Positive: CLI and GUI show identical text.
- Negative: None.
- Follow-up: Jared may reword any message; tests pin the change.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while executing EPV-PLAN-001 (Task 1 hand-back); not reviewed by the owner. Conflicts: none found; read EPV-SPEC-001, EPV-ADR-001..005, ARCHITECTURE.md §13.

## Open Questions
None.
