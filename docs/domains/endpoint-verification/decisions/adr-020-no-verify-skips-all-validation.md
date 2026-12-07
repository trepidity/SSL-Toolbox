---
id: EPV-ADR-020
type: decision
domain: endpoint-verification
status: superseded
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification, architecture]
depends_on: [EPV-SPEC-106, EPV-SPEC-102, EPV-ADR-012]
external_dependencies: []
supersedes: []
superseded_by: [EPV-ADR-030]
---
# `--no-verify` skips all three validation checks, not chain validation only

> Historical observation before the EPV-EFF-001 closure remediation. The original Decision, Rationale, Consequences and Evidence below describe the earlier implementation. EPV-ADR-030 and merged PR #2 implement chain-only bypass; hostname and expiry remain checked. This account is retained for traceability. EPV-ADR-030 remains proposed, and owner review/UAT remain pending in EPV-EFF-001. Formal supersession is recorded in the lifecycle metadata; this does not mark EPV-ADR-030 accepted.

## Scope
What `--no-verify` does on the verify commands (`verify-https`, `verify-ldaps`, `verify-smtp`, `verify-sql-server`) and the desktop app's equivalent, and the gap between that and what EPV-REQ-101 FR-3 and the legacy text promise. Not the validation algorithms (EPV-SPEC-102).

## Question and Context
The legacy text (migrated as EPV-SPEC-106) said `--no-verify` "disables chain validation only" and that hostname match and expiry "are all still performed and reported", and in the same record said the `validation` field is `None` under `--no-verify`. Both cannot be true: `validation` carries all three checks. ARC-ADR-015 kept the contradiction.

## Decision
EPV-SPEC-106 records the observed contract, which follows the code:
- `--no-verify` passes `verify = false` end to end. `validation` is `None`, so the hostname, expiry and chain checks all do not run. None of them is reported anywhere.
- No `CERTIFICATE_INVALID` finding is produced (EPV-ADR-012 already says so), so the verdict and `--fail-on` are computed from crypto findings only.
- Everything else still runs and is reported: negotiated cipher, TLS version probing, post-quantum group probes, the full scan when requested, chain extraction and certificate details (a certificate's validity dates remain visible as data, but nothing judges them), and the crypto assessment.
- The CLI help text for the flag already says "Skip certificate validation", and the GUI shows "Certificate validation was not requested."

Gap, recorded and not fixed here: the contract is wider than "disable chain validation only". A user who passes `--no-verify` to get past an untrusted internal CA also loses the hostname and expiry checks, so an expired certificate or one issued for a different name reports no validation failure and can read "not at risk". EPV-REQ-101 FR-3 and ARC-REQ-009 BR-5 still describe the narrower flag. No code was changed.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Record the observed contract and name the gap (chosen) | The spec is true; the owner decides whether the behaviour is acceptable | The gap persists until the owner rules |
| Record "chain only" as the intended contract | Matches the legacy text and EPV-REQ-101 FR-3 | Claims behaviour the software does not have; would need a code change |
| Change the code to run hostname and expiry under `--no-verify` | Matches what "chain validation only" suggests; an expired certificate still surfaces | Behaviour change to a shipped flag, and a possible exit-code change for `--fail-on` users (EPV-ADR-004); not a documentation call |

## Rationale
The code and the flag's own help text agree with each other and with EPV-ADR-012 and EPV-SPEC-102 (`validation` populated only when verification is enabled); only the legacy narrative disagrees. Choosing between the narrow and wide contract is a product call, so the code is left as it is and the gap is named.

## Consequences
- Positive: EPV-SPEC-106 no longer contradicts itself or the code.
- Negative: `--no-verify` hides an expired or mismatched certificate from the report and the verdict.
- Follow-up: the owner decides whether to widen the report (run hostname and expiry, skip chain) or amend EPV-REQ-101 FR-3 and ARC-REQ-009 BR-5 to match the observed contract.

## Dependencies
EPV-SPEC-106, EPV-SPEC-102, EPV-ADR-012.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox/src/main.rs` lines 155 and 586 (`/// Skip certificate validation`, `!no_verify` passed as `verify`); `crates/ssl-toolbox-core/src/tls.rs` lines 281 and 358-362 (the handshake always runs unverified; `validation = if verify { Some(validate_peer_cert(..)) } else { None }`); `crates/ssl-toolbox-core/src/validation.rs` lines 34-44 (`validate_peer_cert` runs all three checks together); `crates/ssl-toolbox-core/src/assessment.rs` lines 714-732 (`validation_findings` returns early on `None`) and test `no_validation_or_unrun_checks_yield_no_certificate_invalid` (line 2173); `crates/ssl-toolbox/src/display.rs` line 411 and `crates/ssl-toolbox-gui/ui/src/components.tsx` line 539 (no validation block when absent). The same `verify` flag reaches SMTP and SQL Server through `check_result_from_tls_stream` (`smtp.rs` line 98, `mssql.rs` lines 37 and 70). Conflicts: EPV-REQ-101 FR-3 and AC-1 ("`--no-verify` disables chain validation only") and ARC-REQ-009 BR-5 contradict this record's observed contract; both are outside the edit scope of this reconciliation and are left for the owner. Consistent with EPV-ADR-012, EPV-SPEC-002 (`--no-verify` row) and EPV-SPEC-102; read the endpoint-verification decision index, EPV-SPEC-102, EPV-SPEC-106, EPV-ADR-004, EPV-ADR-012, EPV-ADR-104, ARC-ADR-015.

## Open Questions
The implementation gap is resolved by EPV-ADR-030 and PR #2 (chain-only bypass; hostname and expiry remain checked). Owner review and behavioral acceptance remain pending in EPV-EFF-001; the historical observations above do not reopen the implemented choice or establish owner approval.
