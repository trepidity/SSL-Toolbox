---
id: EPV-SPEC-104
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-ADR-102, EPV-ADR-030]
external_dependencies: []
supersedes: []
superseded_by: []
---
# SMTP STARTTLS probe

## Scope
- Included: `connect_and_check_smtp`.
- Excluded: Per-version probing and full scan (EPV-ADR-102).

## Governing Records
- EPV-ADR-102 — no version probing or cipher scan for SMTP.
- EPV-ADR-030 — chain-only bypass; EPV-SPEC-106 details the flag contract.

## Inputs and Outputs
`connect_and_check_smtp`:

1. Opens TCP to `host:port`.
2. Reads the `220` greeting (multi-line aware — reads until the fourth byte of a line is a space).
3. Sends `EHLO ssl-toolbox\r\n`; requires a `250` response that advertises `STARTTLS`.
4. Sends `STARTTLS\r\n`; requires a `220` response.
5. Upgrades the socket to TLS using default `SslConnector::builder(SslMethod::tls())`. Verification is always disabled during the handshake. After a successful handshake, `validate_peer_cert` always checks the leaf hostname and expiry; `verify = true` additionally checks chain trust. With `verify = false` (`--no-verify`), the validation object remains present and only `chain_valid` is `None` (EPV-ADR-030, EPV-SPEC-106).

## States and Transitions
None.

## Interfaces
SMTP does not populate `version_support`, `pq_group_probes` or `cipher_scan`; it still reports the negotiated key-exchange group when available, and the crypto assessment.

## Error Behavior
A missing `220`, a `250` without `STARTTLS`, or a non-`220` STARTTLS reply is a failure (the legacy text says "requires" and does not define the error text).

## Verification Obligations
1. V-1 — Verify against a real SMTP server (ARC-ADR-010) that the sequence above runs and that `version_support` and `cipher_scan` are empty; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §6.4 at commit 6ac9c30.

## Open Questions
The legacy text does not name the error messages for a failed greeting/EHLO/STARTTLS step.
