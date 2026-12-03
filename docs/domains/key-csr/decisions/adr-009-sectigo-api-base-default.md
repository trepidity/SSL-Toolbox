---
id: CSR-ADR-009
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca]
depends_on: [CSR-SPEC-001, CSR-SPEC-002, CA-SPEC-005]
external_dependencies: []
supersedes: []
superseded_by: []
---
# The compiled default for Sectigo `api_base` is `https://admin.enterprise.sectigo.com`

## Scope
The default value of `SectigoConfig::api_base` as stated in CSR-SPEC-001, CSR-SPEC-002 and CA-SPEC-005.

## Question and Context
Three migrated records say the default is `https://cert-manager.com` (legacy §3, §3.1, §9.2). The code, the example file written by `init`, README and USER_MANUAL say `https://admin.enterprise.sectigo.com`. Found while reconciling CSR-SPEC-001 (CSR-ADR-008); not in the ARC-ADR-015 list.

## Decision
The three records state `https://admin.enterprise.sectigo.com`. The code changed the default in commit 8ae548f ("update Sectigo API integration"); the legacy text was never updated.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Correct the records to the code (chosen) | Records match the shipped default and the user documentation | None |
| Change the code to `cert-manager.com` | Matches the legacy text | Changes behavior for every user relying on the default; not a docs call |

## Rationale
A record that misdescribes existing code is a defect; the owner's documentation (README, USER_MANUAL) already agrees with the code.

## Consequences
- Positive: no record names a default the software does not use.
- Negative: None.
- Follow-up: None.

## Dependencies
CSR-SPEC-001, CSR-SPEC-002, CA-SPEC-005.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox-ca-sectigo/src/lib.rs` lines 38-40 (`default_api_base`), `crates/ssl-toolbox-ops/src/settings.rs` line 421 (`init` example), README.md line 128, `docs/guides/USER_MANUAL.md` line 673; `git log -S` shows the string introduced in 8ae548f. Conflicts: none found; read the key-csr and ca decision indexes, CSR-SPEC-001, CSR-SPEC-002, CA-SPEC-005.

## Open Questions
None.
