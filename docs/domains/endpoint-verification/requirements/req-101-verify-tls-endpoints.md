---
id: EPV-REQ-101
type: requirement
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-101, EPV-SPEC-102]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Verify TLS endpoints over HTTPS, LDAPS, SMTP STARTTLS and SQL Server

## Scope
- Included: the `verify-https`, `verify-ldaps`, `verify-smtp` and `verify-sql-server` commands and their base report.
- Excluded: The crypto assessment and risk verdict (EPV-REQ-001..003).

## Business Requirements
1. BR-1 — Operators learn what an endpoint presents and whether it validates: negotiated cipher, certificate chain, hostname, expiry and chain trust.

## Functional Requirements
1. FR-1 — Each command probes its protocol per EPV-SPEC-101 and populates a `TlsCheckResult` with the fields of EPV-SPEC-102.
2. FR-2 — `--full-scan` on HTTPS and LDAPS enumerates locally testable cipher suites per protocol version (EPV-SPEC-103).
3. FR-3 — `--no-verify` disables chain validation only (EPV-SPEC-106).

## Acceptance Criteria
1. AC-1 — Given a reachable endpoint, when a verify command runs, then the report contains host, port, cipher, certificate chain and (unless `--no-verify`) the three validation checks; verified by manual verification against a real endpoint (ARC-ADR-010).

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §6 (intro), §6.1, §6.2. at commit 067d558. Overlaps with EPV-SPEC-001 / EPV-SPEC-002 are cited, not restated.

## Open Questions
None.
