---
id: ARC-REQ-010
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [EPV-SPEC-101, CA-SPEC-012]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Every network operation has a hard timeout and is never retried

## Scope
- Included: every network operation the toolbox performs (TLS/SMTP/SQL Server/LDAP probes and CA calls).
- Excluded: None.

## Business Requirements
1. BR-1 — The tool never hangs on a stuck server.

## Functional Requirements
1. FR-1 — Every network operation has a hard timeout (10 s for TCP/TLS), with no retry (EPV-SPEC-101).
2. FR-2 — CA API calls carry a request timeout of 30 s (`REQUEST_TIMEOUT`, CA-SPEC-012); before it existed CA calls were the one place with no timeout at all.

## Acceptance Criteria
1. AC-1 — Given a server that accepts a connection and never responds, when a verify command runs, then it returns an error within the timeout rather than hanging; verified at the CLI seam or by manual verification against a stuck endpoint (see ARC-ADR-010 for the transport seam gap).
2. AC-2 — Given a CA request, when sent, then it carries a 30 s timeout; verified by CA-SPEC-012.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §12 principle 10, §9.8 (token reuse and timeouts), §6.1. at commit 067d558.

## Open Questions
Principle 10 states 10 s for TCP/TLS; §9.8 states 30 s for CA requests "satisfying §12.10". Both values are kept; the legacy text does not reconcile them.
