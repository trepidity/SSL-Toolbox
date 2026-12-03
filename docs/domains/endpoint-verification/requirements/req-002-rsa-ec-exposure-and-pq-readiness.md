---
id: EPV-REQ-002
type: requirement
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Report RSA and elliptic-curve exposure and post-quantum readiness of verified endpoints

## Scope
- Included: the key exchange and certificate authentication of every verified endpoint (HTTPS, LDAPS, SMTP, SQL Server), and the key-exchange-group probes of every HTTPS/LDAPS verification (EPV-ADR-010).
- Excluded: post-quantum key or CSR generation and PQ CA issuance (separate future work); composite (hybrid) certificate signatures, reported as Unknown until a standard OID set is adopted; protocols other than TLS; a root certificate the server does not send (EPV-ADR-028, deferred).

## Business Requirements
1. BR-1 — On 2026-12-02 Cloudflare's CEO advised, after an undisclosed briefing and alongside an ONCD/NSA/CISA joint statement, to "assume anything that uses RSA or Elliptic Curve cryptography" is affected. An operator needs to know, per endpoint, whether its confidentiality (key exchange) and its authentication (certificate chain) still rest on RSA or elliptic-curve cryptography, and whether it is post-quantum safe.

## Functional Requirements
1. FR-1 — The negotiated key exchange group is captured for every protocol (`key_exchange_group`).
2. FR-2 — Key exchange is classified Vulnerable (classical ECDH/FFDH/RSA), Hybrid (ML-KEM combined with X25519 or a NIST curve) or PostQuantum (pure ML-KEM); a Vulnerable key exchange is a Critical finding, or a Warning for the interim groups P-384, P-521 and ffdhe3072 and larger (EPV-ADR-002, EPV-ADR-025); the negotiated group governs the status (EPV-ADR-022).
3. FR-3 — Authentication is classified from every presented certificate's key and signature: PostQuantum only when all are ML-DSA or SLH-DSA; Vulnerable when any is RSA, EC, EdDSA or DSA; each certificate key is a finding at its tier: RSA ≥ 2048 and EC P-384/P-521 are `INTERIM_CERTIFICATE_KEY` (Warning); RSA below 2048, other EC curves, EdDSA and DSA are `RSA_EC_CERTIFICATE_KEY` (Critical) (EPV-ADR-002, EPV-ADR-013).
4. FR-4 — The assessment states a PQ-safe verdict: true only when key exchange is Hybrid or PostQuantum and authentication is PostQuantum.
5. FR-5 — On every HTTPS/LDAPS verification with TLS 1.3 supported (EPV-ADR-010), each ML-KEM group the vendored OpenSSL supports is probed alone and reported supported or not (EPV-ADR-001).

## Acceptance Criteria
1. AC-1 — Given a negotiated key exchange group of `X25519MLKEM768`, when assessed, then key exchange is Hybrid and no `CLASSICAL_KEY_EXCHANGE` finding is present; verified by unit test.
2. AC-2 — Given a negotiated key exchange group of `x25519`, when assessed, then key exchange is Vulnerable and `CLASSICAL_KEY_EXCHANGE` is Critical; verified by unit test.
3. AC-3 — Given a chain of RSA and EC certificates, when assessed, then authentication is Vulnerable, each RSA ≥ 2048 or EC P-384/P-521 certificate has an `INTERIM_CERTIFICATE_KEY` Warning and each other RSA/EC certificate an `RSA_EC_CERTIFICATE_KEY` Critical finding, and `pq_safe` is false; verified by unit test.
4. AC-4 — Given an all-ML-DSA chain and a Hybrid key exchange, when assessed, then `pq_safe` is true; verified by unit test.
5. AC-5 — Given a loopback TLS 1.3 server restricted to `X25519MLKEM768`, when the group probes run, then `X25519MLKEM768` is reported supported and the negotiated `key_exchange_group` is `X25519MLKEM768`; verified by integration test.
6. AC-6 — Given `verify-https` against a public endpoint known to support ML-KEM hybrids, when run, then the CLI reports the hybrid group and "PQ-safe: NO" with the certificate as the reason; verified by UAT.

## Dependencies
- EPV-REQ-001 — shares the finding model.

## Evidence
- Source: Jared, 2026-12-03, ask quoted in EPV-REQ-001, with an X post screenshot (Matthew Prince, 2026-12-02: "Assume anything that uses RSA or Elliptic Curve cryptography.").
- Context checked 2026-12-03: Breaking Defense, "NSA urges 'immediate' shift to post-quantum encryption for National Security Systems" (https://breakingdefense.com/2026/12/nsa-urges-immediate-shift-to-post-quantum-encryption-for-national-security-systems/); Notebookcheck (https://www.notebookcheck.net/Do-not-ignore-this-Cloudflare-CEO-urges-move-off-RSA-and-elliptic-curve-encryption-now.1466377.0.html). No public proof of a break was published.

## Open Questions
None.
