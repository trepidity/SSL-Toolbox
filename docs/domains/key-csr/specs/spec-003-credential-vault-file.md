---
id: CSR-SPEC-003
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca, architecture]
depends_on: [CSR-ADR-005, CSR-ADR-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Credential vault file (`credentials.vault`)

## Scope
- Included: the `~/.ssl-toolbox/credentials.vault` file and `ssl-toolbox-core::vault`.
- Excluded: How credentials are chosen at runtime (CSR-SPEC-004).

## Governing Records
- ARC-REQ-008 — secret handling (FR-7: atomic write; FR-2: vault is not a config file).
- CSR-ADR-005 — passphrase custody.
- CSR-ADR-006 — user scope only.

## Inputs and Outputs
The CA client ID and client secret, sealed with `ssl-toolbox-core::vault`:

| Aspect | Contract |
| --- | --- |
| KDF | scrypt `N=32768, r=8, p=1` |
| Cipher | AES-256-GCM; KDF parameters authenticated as AAD so a downgrade reads as tampering |
| Format | A JSON envelope of base64 fields — inspectable enough to confirm it holds ciphertext, useless without the passphrase |
| Permissions | Written mode `0o600` inside a `0o700` directory |
| Scope | User scope only (`~/.ssl-toolbox/`); no project-scope vault |

## States and Transitions
None.

## Interfaces
Written by `ssl-toolbox-core::vault`; path resolved by `credentials_vault_path()` in `ssl-toolbox-ops::settings`.

## Error Behavior
A write is atomic in effect: sealing happens before the file is touched, and the serialized plaintext buffer is zeroized whether sealing succeeded or failed (ARC-REQ-008 FR-7). A lost passphrase has no recovery path (CSR-ADR-005).

## Verification Obligations
1. V-1 — Verify at the persisted-state seam that the vault file is mode `0o600` in a `0o700` directory on Unix and contains only ciphertext envelope fields; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §3.1 (credentials.vault), §11.3 rule 7. at commit 067d558.

## Open Questions
None.
