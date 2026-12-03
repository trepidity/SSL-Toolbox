---
id: CA-ADR-007
type: decision
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-SPEC-002, CA-SPEC-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# `CollectFormat` has seven variants; CA-SPEC-002 lists all seven

## Scope
The variant list of `CollectFormat` in CA-SPEC-002. The Sectigo token for each variant stays in CA-SPEC-007.

## Question and Context
CA-SPEC-002 (legacy §8.2) listed three variants (`PemCert`, `PemChain`, `Pkcs7`); CA-SPEC-007 (legacy §9.4) lists seven with different names. ARC-ADR-015 kept both.

## Decision
`CollectFormat` has the seven variants the code defines: `CertificateOnlyPem`, `CertificateIssuerAfterPem`, `CertificateChainPem`, `Pkcs7Der`, `Pkcs7Pem`, `IntermediatesRootPem`, `RootIntermediatesPem` (in the order of `CollectFormat::ALL`, the order a UI offers them). CA-SPEC-002 states them with their CLI/IPC tokens; the three legacy names do not exist in the code. The Sectigo mapping remains in CA-SPEC-007.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| List the seven variants from the code (chosen) | Record matches the code; the two specs agree | None |
| Keep the three-variant legacy list | Faithful to the migrated text | A governing record naming variants that do not compile |

## Rationale
No product choice is open; the enum is the observed truth and CA-SPEC-007 already pins the Sectigo mapping with a test.

## Consequences
- Positive: CA-SPEC-002 and CA-SPEC-007 no longer contradict each other.
- Negative: None.
- Follow-up: None.

## Dependencies
CA-SPEC-002, CA-SPEC-007.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox-ca/src/lib.rs` lines 154-171 (`pub enum CollectFormat`, seven variants), 173-181 (`ALL: [CollectFormat; 7]`), 184-195 (`token`). Conflicts: none found; read the ca decision index, CA-SPEC-002, CA-SPEC-007, CA-ADR-001, ARC-ADR-015.

## Open Questions
None.
