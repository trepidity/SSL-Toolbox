---
id: EPV-ADR-030
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-001, EPV-SPEC-002]
external_dependencies: []
supersedes: [EPV-ADR-020]
superseded_by: []
---
# `--no-verify` skips chain trust validation only

## Scope
EPV-EFF-001 closure remediation.

## Question and Context
EPV-ADR-020 found the code skips all three validation checks under `--no-verify`, while EPV-REQ-101 FR-3, ARC-REQ-009 BR-5 and EPV-SPEC-106 describe a flag that disables chain validation only. A user who passes it to get past an internal CA lost the hostname and expiry checks, so an expired or misissued certificate could read NOT AT RISK.

## Decision
`--no-verify` skips chain (trust) validation only. `validation` is `Some` with `chain_valid: None`; the hostname and expiry checks run and are reported, and their failures produce `CERTIFICATE_INVALID`. The CLI renders the chain check as `not checked (--no-verify)`, the GUI likewise, and the flag's help reads "Skip certificate chain (trust) validation". The GUI's equivalent option follows the same contract.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| As decided | See Rationale | See Consequences |
| Keep skipping all three; amend the records | No code change | Expired and wrong-name certificates go unreported; verdict overstates |

## Rationale
Restores the documented contract with the safer behaviour; `chain_valid` is already optional.

## Consequences
- Positive: closes the closure-review item.
- Negative: Callers that relied on `validation: None` under `--no-verify` now see hostname and expiry results.
- Follow-up: None.

## Dependencies
None.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while remediating the EPV-EFF-001 closure review (.superpowers/sdd/eff-001-crypto-assessment/closure-review.md, untracked) under Jared's direction "Remediate all findings, use your best thinking for the correct remediation process"; not reviewed by the owner. Conflicts: resolves EPV-ADR-020's open question; EPV-REQ-101 FR-3, ARC-REQ-009 BR-5 and EPV-SPEC-106 already state chain-only; amends EPV-ADR-012's `--no-verify` note.

## Open Questions
None.
