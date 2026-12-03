---
id: CSR-SPEC-006
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-ADR-001, CSR-ADR-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Private key generation

## Scope
- Included: `ssl-toolbox-core::key_csr` key generation.
- Excluded: None.

## Governing Records
- CSR-ADR-001 — RSA-2048 and PKCS#8/AES-256-CBC.
- CSR-ADR-002 — AES-CBC not GCM.

## Inputs and Outputs
| Aspect | Value |
| --- | --- |
| Algorithm | RSA |
| Modulus size | 2048 bits, hard-coded in `Rsa::generate(2048)` |
| Encoding | PKCS#8 PEM |
| Encryption | AES-256-CBC via `private_key_to_pem_pkcs8_passphrase` with `Cipher::aes_256_cbc()` |
| Passphrase | Required; no unencrypted key path exists in the generation pipeline |

## States and Transitions
None.

## Interfaces
None.

## Error Behavior
No option for < 2048-bit exists (ARC-REQ-009).

## Verification Obligations
1. V-1 — Verify at the on-disk-artifact seam with the system `openssl` that the key is RSA 2048, PKCS#8, AES-256-CBC encrypted; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §4.1. at commit 067d558.

## Open Questions
None.
