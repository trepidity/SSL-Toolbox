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
`--no-verify` skips certificate validation entirely: the hostname, expiry and chain checks all do not run (EPV-ADR-020, proposed). The CLI help for the flag reads "Skip certificate validation".

Still performed and reported with `--no-verify`: the negotiated cipher, TLS version probing, post-quantum group probes, the cipher scan (with `--full-scan`), chain extraction and certificate details (including each certificate's validity dates, shown as data and not judged), and the crypto assessment.

Not performed and not reported: hostname match, expiry check, chain validation. No `CERTIFICATE_INVALID` finding is produced (EPV-ADR-012), so the verdict and `--fail-on` come from crypto findings only. An expired or wrong-name certificate therefore reports no validation failure under `--no-verify`.

## States and Transitions
None.

## Interfaces
The `validation` field is `None` when `--no-verify` is passed; otherwise it contains all three sub-checks (EPV-SPEC-102). The CLI omits the validation block when it is `None`, and the desktop app shows "Certificate validation was not requested." The same flag applies to `verify-https`, `verify-ldaps`, `verify-smtp` and `verify-sql-server`.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify against a real endpoint (ARC-ADR-010) that with `--no-verify` the cipher, version probing and chain are reported, `validation` is `None` and no `CERTIFICATE_INVALID` finding appears; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §6.6 at commit 067d558; reconciled to `crates/ssl-toolbox-core/src/tls.rs` (lines 358-362) and `assessment.rs` (EPV-ADR-020).

## Open Questions
Whether `--no-verify` should keep skipping all three checks or only chain validation is not settled; see EPV-ADR-020. EPV-REQ-101 FR-3 and AC-1 still say "chain validation only" and are outside this reconciliation's scope.
