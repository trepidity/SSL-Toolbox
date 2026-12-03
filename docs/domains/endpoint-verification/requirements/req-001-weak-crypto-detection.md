---
id: EPV-REQ-001
type: requirement
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: []
external_dependencies: []
supersedes: []
superseded_by: []
---
# Detect weak protocols, cipher suites and certificate crypto on verified endpoints

## Scope
- Included: `verify-https`, `verify-ldaps`, `verify-smtp`, `verify-sql-server` (CLI and GUI, via `OpRequest::VerifyEndpoint`); the negotiated connection, the version probe, the `--full-scan` cipher scan and every certificate the server presents.
- Excluded: suites the vendored OpenSSL cannot load (ARCHITECTURE.md §13 "Cipher scan is locally testable only"); SMTP and SQL Server version probing and cipher scan (ARCHITECTURE.md §13); process exit codes (EPV-ADR-004).

## Business Requirements
1. BR-1 — An operator verifying an endpoint learns, without a second scanner, whether it offers deprecated protocols, weak cipher suites or weak certificate cryptography, so the weakness can be fixed before it is exploited.

## Functional Requirements
1. FR-1 — Every verification result carries a security assessment: a list of findings, each with a stable code, a severity (Info, Warning, Critical), a category, a subject and a message (EPV-SPEC-001).
2. FR-2 — TLS 1.0 and TLS 1.1 support, and the absence of TLS 1.3, are reported as findings.
3. FR-3 — NULL, EXPORT, anonymous, RC4, single DES, 3DES, RC2, IDEA, MD5-MAC and sub-128-bit suites are reported as Critical; CBC-mode, non-forward-secret and truncated-tag (CCM_8) suites as Warning — for the negotiated suite and every suite the full scan finds.
4. FR-4 — The version probe and full scan detect legacy protocols and weak suites the vendored OpenSSL can speak, instead of missing them because of the client's own default security level (EPV-ADR-003).
5. FR-5 — Certificates with RSA keys under 2048 bits, EC keys under 256 bits, DSA keys, or MD5/SHA-1 signatures (self-signed roots excepted) are reported as Critical.
6. FR-6 — Each certificate reports its public-key algorithm (`public_key_algorithm`), wherever certificate details are shown.

## Acceptance Criteria
1. AC-1 — Given a result whose negotiated suite is `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, when assessed, then findings include `WEAK_CIPHER` (Critical), `CBC_MODE_CIPHER` (Warning) and `NO_FORWARD_SECRECY` (Warning); verified by unit test.
2. AC-2 — Given a version probe with TLS 1.0 supported and TLS 1.3 unsupported, when assessed, then findings include `LEGACY_PROTOCOL` (Critical, subject `TLS 1.0`) and `NO_TLS13` (Warning); verified by unit test.
3. AC-3 — Given a loopback TLS server that accepts only TLS 1.0, when `probe_tls_versions` runs, then TLS 1.0 is reported supported; verified by an integration test against a local server.
4. AC-4 — Given a leaf with a 1024-bit RSA key signed with `sha1WithRSAEncryption`, when assessed, then findings include `WEAK_RSA_KEY` and `WEAK_SIGNATURE`, both Critical; verified by unit test.
5. AC-5 — Given `ssl-toolbox verify-https <host>`, when it completes, then the output has a "Security Assessment" section listing findings Critical first; verified by display unit test and UAT.
6. AC-6 — Given the GUI Verify view, when a check completes, then the same findings and verdict are shown; verified by UAT.

## Dependencies
None.

## Evidence
- Source: Jared, 2026-12-03: "Add a check to SSLToolbox for weak cyphers, and include checks for what is mentioned in this X post. Add checks for post quantum safe"

## Open Questions
None.
