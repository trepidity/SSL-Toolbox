---
id: EPV-REQ-101
type: requirement
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-101, EPV-SPEC-102, EPV-SPEC-106]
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
3. FR-3 — `--no-verify` disables chain validation only; the leaf hostname and expiry checks remain performed and reported (EPV-SPEC-106, EPV-ADR-030).

## Acceptance Criteria
1. AC-1 — Given an endpoint whose TLS verification completes, when a verify command runs without `--no-verify`, then the report contains host, port, cipher, certificate chain and all three validation check results; verified by manual verification against a real endpoint (ARC-ADR-010).
2. AC-2 — Given an endpoint whose TLS verification completes, when a verify command runs with `--no-verify`, then the report contains host, port, cipher and certificate chain, reports leaf hostname and expiry results, and reports chain trust validation as not checked (`chain_valid: None`). The flag does not suppress hostname or expiry failures; verified for all four verify commands against real endpoints (ARC-ADR-010, EPV-SPEC-106).

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §6 (intro), §6.1, §6.2 at commit 6ac9c30. Overlaps with EPV-SPEC-001 / EPV-SPEC-002 are cited, not restated.

## Open Questions
None.
