---
id: CA-ADR-006
type: decision
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca, architecture]
depends_on: [CA-SPEC-001, CA-ADR-001, CA-ADR-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# CA-SPEC-001 specifies the `CaPlugin` trait as the code defines it

## Scope
The method set and return types of `CaPlugin` as written in CA-SPEC-001 and CA-SPEC-002. Not the behavior of any plugin (CA-SPEC-004 to CA-SPEC-012).

## Question and Context
The migrated legacy §8 trait listed four methods and gave `collect_cert` a `String` return. Later sections of the same document (§9.1 `test_auth`, §9.4 `Vec<u8>`) and the code disagree with it (ARC-ADR-015 kept the contradiction as an open question).

## Decision
CA-SPEC-001 lists the seven methods the code defines: `name`, `list_profiles`, `submit_csr`, `collect_cert` (returns `Result<Vec<u8>>`, CA-ADR-001), `search_certificates`, `certificate_details` and `test_auth` (CA-ADR-003). The shared types the trait names (`CertificateFilter`, `CertificateSummary`, `CertificateDetails`) are added to CA-SPEC-002. The code is the observed truth; the legacy four-method, `String` shape described no version of the trait that exists.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Match the code (chosen) | The record describes the software; no owner product call is involved | None |
| Keep the legacy four-method block with a caveat | Faithful to the migrated text | A governing record that misdescribes the trait a plugin author must implement |

## Rationale
No product choice is open: the code is unambiguous, and `Vec<u8>` and `test_auth` are already governed by CA-ADR-001 and CA-ADR-003.

## Consequences
- Positive: a new plugin author implementing from CA-SPEC-001 gets a trait that compiles against `ssl-toolbox-ca`.
- Negative: None.
- Follow-up: None.

## Dependencies
CA-SPEC-001, CA-ADR-001, CA-ADR-003.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox-ca/src/lib.rs` lines 5-47 (trait), line 20-21 (`collect_cert` returns `Result<Vec<u8>>`), lines 63-138 (`CertificateFilter`, `CertificateSummary`, `CertificateDetails`), and `impl CaPlugin for SectigoPlugin` in `crates/ssl-toolbox-ca-sectigo/src/lib.rs`. Conflicts: none found; read the ca decision index, CA-SPEC-001, CA-SPEC-002, CA-SPEC-007, CA-SPEC-011, CA-ADR-001, CA-ADR-003, ARC-ADR-015.

## Open Questions
None.
