---
id: EPV-SPEC-106
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-102, EPV-ADR-012, EPV-ADR-020]
external_dependencies: []
supersedes: []
superseded_by: []
---
# `--no-verify` semantics

## Scope
- Included: the `--no-verify` flag on verify commands.
- Excluded: None.

## Governing Records
- EPV-SPEC-102 — validation fields.
- EPV-ADR-012 — validation failures count toward the verdict (none under `--no-verify`).
- EPV-ADR-020 — the observed contract and the gap against "chain validation only".

## Inputs and Outputs
`--no-verify` skips chain (trust) validation only (EPV-ADR-030, proposed). The CLI help for the flag reads "Skip certificate chain (trust) validation".

Still performed and reported with `--no-verify`: the hostname match and expiry check, the negotiated cipher, TLS version probing, post-quantum group probes, the cipher scan (with `--full-scan`), chain extraction and certificate details, and the crypto assessment. Hostname and expiry failures produce `CERTIFICATE_INVALID` (EPV-SPEC-002).

Not performed: chain validation against the trust store.

## States and Transitions
None.

## Interfaces
With `--no-verify` the `validation` field is `Some` with `chain_valid: None` and the hostname and expiry sub-checks set; otherwise all three are set (EPV-SPEC-102). The CLI renders the chain check as `not checked (--no-verify)`; the desktop app likewise. The same flag applies to `verify-https`, `verify-ldaps`, `verify-smtp` and `verify-sql-server`.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify against a real endpoint (ARC-ADR-010) that with `--no-verify` the cipher, version probing and chain are reported, `chain_valid` is `None`, hostname and expiry are reported, and an expired certificate (e.g. expired.badssl.com) yields `CERTIFICATE_INVALID` for `expiry` but not `chain`; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §6.6 at commit 067d558; reconciled to `crates/ssl-toolbox-core/src/tls.rs` (lines 358-362) and `assessment.rs` (EPV-ADR-020).

## Open Questions
Whether `--no-verify` should keep skipping all three checks or only chain validation is not settled; see EPV-ADR-020. EPV-REQ-101 FR-3 and AC-1 still say "chain validation only" and are outside this reconciliation's scope.
