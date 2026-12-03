---
id: CA-SPEC-007
type: specification
domain: ca
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [ca]
depends_on: [CA-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Collection format mapping

## Scope
- Included: `CollectFormat` and the Sectigo token mapping.
- Excluded: Sectigo `x509` and `x509CO` (not exposed).

## Governing Records
- CA-ADR-001 — collection returns bytes.
- CA-SPEC-006 — collect endpoint.

## Inputs and Outputs
`CollectFormat` names artifacts by content; each plugin maps them to its vendor's token. Sectigo's tokens are not guessable from their names — `x509CO` is certificate only despite reading like a chain, and `x509IOR` reverses `x509IO` — so the mapping is pinned by a test in `ssl-toolbox-ca-sectigo`.

| `CollectFormat` | CLI / IPC token | Sectigo `format` | Console wording |
| --- | --- | --- | --- |
| `CertificateOnlyPem` | `cert` | `pemco` | Certificate only, PEM encoded |
| `CertificateIssuerAfterPem` | `cert-issuer-after` | `pemia` | Certificate (w/ issuer after), PEM encoded |
| `CertificateChainPem` | `chain` | `pem` | Certificate (w/ chain), PEM encoded |
| `Pkcs7Der` | `pkcs7` | `bin` | PKCS#7 |
| `Pkcs7Pem` | `pkcs7-pem` | `base64` | PKCS#7, PEM encoded |
| `IntermediatesRootPem` | `intermediates` | `x509IO` | Intermediate(s)/Root only, PEM encoded |
| `RootIntermediatesPem` | `root-first` | `x509IOR` | Root/Intermediate(s) only, PEM encoded |

Sectigo also documents `x509` and `x509CO`; neither appears in the console's Retrieve menu, so neither is exposed here.

## States and Transitions
None.

## Interfaces
Collection returns `Vec<u8>`, not `String` (CA-ADR-001). `CollectFormat::is_binary` marks the one format (`Pkcs7Der`) this applies to.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify with the mapping test in `ssl-toolbox-ca-sectigo`; expected result: each row maps as above.

## Evidence
Source: ARCHITECTURE.md §9.4. at commit 067d558. The "Historical defect" paragraph (before this mapping existed, `chain` requested `x509CO` and `pkcs7` requested the literal string `pkcs7`, producing bare leaves and rejected requests) is kept here as context.

## Open Questions
None.
