---
id: EPV-SPEC-106
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-102, EPV-SPEC-002, EPV-ADR-012, EPV-ADR-021, EPV-ADR-030, EPV-ADR-032, EPV-ADR-102, EPV-ADR-103]
external_dependencies: []
supersedes: []
superseded_by: []
---
# `--no-verify` semantics

## Scope
- Included: `--no-verify` on `verify-https`, `verify-ldaps`, `verify-smtp` and `verify-sql-server`, and the desktop app's equivalent chain-validation option.
- Excluded: changes to the validation algorithms, protocol-specific probing capabilities, or CLI exit-code policy.

## Governing Records
- EPV-ADR-030 — the implemented chain-only bypass; hostname and expiry remain checked.
- EPV-SPEC-102 — validation fields and check semantics.
- EPV-ADR-012, as amended by EPV-ADR-030 — each failed present check contributes a Critical `CERTIFICATE_INVALID` finding.
- EPV-SPEC-002 — findings, verdict and `--fail-on`; EPV-ADR-021 — operation failures exit 1.
- EPV-ADR-102 and EPV-ADR-103 — SMTP and SQL Server probing limits, detailed by EPV-SPEC-104 and EPV-SPEC-105.
- EPV-ADR-032 — chain-validation labels; the stored `certificate_validation_requested` field name is unchanged.

EPV-ADR-020 is historical context for the earlier all-checks bypass. Its implementation gap was resolved by EPV-ADR-030 and PR #2; it is not the current flag contract.

## Inputs and Outputs
`--no-verify` skips chain (trust) validation only (EPV-ADR-030, proposed). The CLI help for the flag reads "Skip certificate chain (trust) validation".

For every successfully constructed verification result, the leaf certificate's hostname match and validity-window check (`not_before <= now <= not_after`) still run and are reported. The flag preserves negotiated cipher/protocol and key-exchange details, presented-chain extraction and certificate details, and the crypto assessment. Each failed hostname or expiry check produces a Critical `CERTIFICATE_INVALID` finding with subject `hostname` or `expiry` (EPV-SPEC-002).

Protocol capabilities are unchanged: HTTPS and LDAPS retain TLS-version probing, PQ-group probing when TLS 1.3 support is established, and cipher scanning when `--full-scan` is requested. SMTP and SQL Server report their negotiated connection and assessment but do not populate version, PQ-group or cipher-scan results; their CLI commands do not accept `--full-scan`.

Not performed with `--no-verify`: chain validation against the trust store. Retaining the leaf checks does not validate intermediate/root trust or validity periods. Chain extraction and crypto findings about presented certificates do not establish chain trust.

## States and Transitions
None. Skipping the chain check is an unperformed check, not a passing or failing result.

## Interfaces
Every successful current verification has `validation: Some(CertValidation)`. `hostname_match` and `expiry_check` are `Some(ValidationResult)` regardless of the flag. Without `--no-verify`, `chain_valid` is also `Some(ValidationResult)`; with the flag it is `None`. In serialized core/GUI data the skipped check is `chain_valid: null`, while `validation` remains an object. This does not introduce a CLI JSON-output option. The optional outer field remains in the data model; an absent historical or synthetic validation object is not the current successful `--no-verify` result.

The CLI and desktop app render the skipped chain check as `not checked (--no-verify)`, alongside the hostname and expiry results. Where shown, saved-report and history labels follow EPV-ADR-032 (`Chain validation: enabled` or `skipped (--no-verify)`); the stored `certificate_validation_requested` field name remains unchanged.

## Error Behavior
An absent chain check produces no `CERTIFICATE_INVALID` finding for `chain`. Failed hostname and expiry checks still contribute Critical findings and therefore an `AtRisk` verdict; other assessment findings remain eligible. Passing the retained checks does not by itself imply `NotAtRisk`.

Findings do not change the process exit code without `--fail-on`. A completed verification with either retained check failing exits 0 by default and 3 with `--fail-on at-risk` or `--fail-on interim`, after rendering the report. Unrecovered connection, STARTTLS/TDS upgrade or TLS-handshake failures remain operation errors with exit 1 and no verdict, with or without `--no-verify` or `--fail-on` (EPV-SPEC-002, EPV-ADR-021).

## Verification Obligations
1. V-1 — For each of the four verify commands, verify against a real endpoint (ARC-ADR-010) both with and without `--no-verify`: negotiated details and the presented chain remain reported; hostname and expiry results remain present; the flag changes only the chain check from checked to explicitly not checked. Include an expired-leaf endpoint and confirm a Critical `CERTIFICATE_INVALID` for `expiry`, none for `chain` under the flag, and an `AtRisk` verdict. Use a stable endpoint configuration for paired runs or account for deployment changes; record the endpoint, certificate identity, command, build and timestamp.
2. V-2 — Exercise wrong-hostname, expired, not-yet-valid, and combined hostname/expiry failures with `--no-verify`. Each failed present check produces exactly one Critical `CERTIFICATE_INVALID` for its subject, no such finding has subject `chain`, and the verdict is `AtRisk`. Use validly ordered certificate date intervals and isolate the intended failure. Existing loopback tests supplement the real-endpoint obligation; they do not close ARC-ADR-010's transport-seam gap or owner UAT.
3. V-3 — Verify the default path still checks all three fields, and an untrusted but correctly named, currently valid leaf produces a chain finding by default but no chain finding with the flag. Assert certificate findings independently of other crypto findings. Pure assessment tests also cover absent, passing and failing check objects.
4. V-4 — Check help for all four commands, CLI validation rows, saved-report labels, serialized core/GUI fields and GUI rendering. The skipped chain check must not appear as passed; hostname/expiry failures remain visible. Preserve the existing stored field names.
5. V-5 — For a completed verification with a retained check failing, verify exit 0 without `--fail-on` and exit 3 with either threshold. Verify an operation failure still exits 1 without a verdict. Run assertions against the full report, not the exit code alone.
6. V-6 — Verify protocol scope with and without the flag: HTTPS/LDAPS retain their supported probes and optional full scan; SMTP/SQL Server have empty probe/scan arrays and no `--full-scan` CLI option. Owner UAT covers real endpoints and GUI behavior per ARC-ADR-001 and EPV-EFF-001; automated evidence alone is not owner acceptance.

## Evidence
Historical origin: ARCHITECTURE.md section 6.6 at commit 6ac9c30 and the pre-remediation observation in EPV-ADR-020.

Current implementation: PR #2, merged at `8cfc268d7b8c801eea4157a593ca2b1af9de9679`. At that commit, `crates/ssl-toolbox-core/src/tls.rs::build_result_from_tls_stream` always constructs `Some(validate_peer_cert(...))`; `validation.rs::validate_peer_cert` always runs hostname/expiry and conditionally runs chain validation; `assessment.rs::validation_findings` considers only present failed checks. CLI help in `crates/ssl-toolbox/src/main.rs` agrees with EPV-ADR-030.

Existing regression definitions include `no_verify_skips_the_chain_check_only` and `no_verify_reports_an_expired_certificate` in `crates/ssl-toolbox-core/tests/tls_probes.rs`, `chain_not_checked_still_reports_hostname_and_expiry_failures` in `assessment.rs`, and the CLI help/rendering tests. These source references establish implementation and test intent, not new test-execution evidence or owner acceptance.

The reconciliation adds a real not-yet-valid leaf case and explicit serialized-field assertions in `tls_probes.rs`, plus retained-check CLI report/threshold cases in `crates/ssl-toolbox/tests/fail_on.rs`. The [owner UAT checklist](../../../guides/NO_VERIFY_UAT.md) maps the verification obligations to controlled endpoint cases and an evidence template; its manual execution and acceptance remain pending.

## Open Questions
The earlier choice between all-checks bypass and chain-only behavior is resolved in the implementation by EPV-ADR-030 and PR #2. Owner review of the proposed records and behavioral acceptance remain pending as recorded in EPV-EFF-001. This reconciliation does not approve records, assign release scope, or close the effort.
