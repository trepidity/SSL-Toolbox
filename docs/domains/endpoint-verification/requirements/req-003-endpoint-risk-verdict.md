---
id: EPV-REQ-003
type: requirement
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
# Identify whether a verified endpoint is at risk

## Scope
- Included: one risk verdict per `verify-https`, `verify-ldaps`, `verify-smtp`, `verify-sql-server` result, in CLI and GUI; ML-KEM group probes on every HTTPS/LDAPS verification; an opt-in CLI exit code for scripting.
- Excluded: multi-endpoint batch scanning and JSON output (not asked); non-TLS protocols.

## Business Requirements
1. BR-1 — An operator can tell at a glance, for any endpoint, whether it is at risk under the December 2026 guidance, why, and what tier of migration it needs — and a script can gate on it.

## Functional Requirements
1. FR-1 — Every assessment carries a risk verdict: `AtRisk` (any Critical finding), `Interim` (no Critical, at least one Warning), `NotAtRisk` (neither), with `at_risk` true only for `AtRisk`, and the findings that decided it (EPV-SPEC-002).
2. FR-2 — RSA/EC/FFDH findings are tiered per EPV-ADR-002.
3. FR-3 — Each present failed certificate validation check (hostname, expiry or chain) produces a Critical `CERTIFICATE_INVALID` finding. Under `--no-verify`, hostname and expiry still run; only the chain check is absent and cannot produce a finding (EPV-ADR-012 as amended by EPV-ADR-030).
4. FR-4 — HTTPS/LDAPS verification probes the ML-KEM groups without `--full-scan` (EPV-ADR-010).
5. FR-5 — The CLI prints the verdict first in the Security Assessment section and supports `--fail-on <at-risk|interim>` with exit code 3 (EPV-ADR-004).

## Acceptance Criteria
1. AC-1 — Given a result with an X25519 key exchange, when assessed, then risk is `AtRisk` and the reasons include `CLASSICAL_KEY_EXCHANGE`; verified by unit test.
2. AC-2 — Given a hybrid key exchange, TLS 1.3 only, AEAD suites and an RSA-3072 leaf with an RSA-4096 intermediate, when assessed, then risk is `Interim` with `INTERIM_CERTIFICATE_KEY` reasons and `at_risk` false; verified by unit test.
3. AC-3 — Given a hybrid key exchange, TLS 1.3 only, AEAD suites and an all-ML-DSA chain with validation passing, when assessed, then risk is `NotAtRisk`; verified by unit test.
4. AC-4 — Given an ECDSA P-256 leaf, when assessed, then `RSA_EC_CERTIFICATE_KEY` is Critical; given P-384, `INTERIM_CERTIFICATE_KEY` is Warning; verified by unit test.
5. AC-5 — Given validation with an expired certificate, when assessed, then `CERTIFICATE_INVALID` is Critical; verified by unit test.
6. AC-6 — Given `verify-https -H <host> --fail-on at-risk` against an at-risk endpoint, when run, then the process exits 3; without the flag it exits 0; verified by CLI test against a loopback server and UAT.
7. AC-7 — Given `verify-https -H cloudflare.com` (no `--full-scan`), when run, then the output shows the PQ group probe results and the verdict line; verified by UAT.
8. AC-8 — Given the GUI Verify view, when a check completes, then the verdict banner and reasons are shown; verified by UAT.

## Dependencies
- EPV-REQ-001, EPV-REQ-002 — the findings the verdict is computed from.

## Evidence
- Source: Jared, 2026-12-03: "Write the plan and spec for ssl-toolkit so that it is able to idnetify if an endpoint is at risk or not … make sure the ssltoolkit CLI supports these PQ checks"

## Open Questions
None.
