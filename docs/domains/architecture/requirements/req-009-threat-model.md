---
id: ARC-REQ-009
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# ssl-toolbox mitigates the listed threats and does not claim to cover the excluded ones

## Scope
- Included: the threats in the table of Business Requirements.
- Excluded: Compromised host (a root/administrator on the running host can read private keys, `.env`, state.json and memory directly; disk-level encryption and OS user isolation are the owner's responsibility; the credential vault is no exception — once unlocked, plaintext credentials live in process memory for the rest of that process's life); a forgotten vault passphrase (no escrow, recovery key or backdoor by design; remedy: reissue the credentials at the CA and run `ca login` again — CSR-ADR-005); an unlocked vault on an unattended desktop (unlocking lasts for the life of the process, not for a timeout; `ca lock` / the Lock button drop it early; nothing does so automatically — CSR-ADR-005); a malicious system libc/loader (the vendored OpenSSL mitigates system-OpenSSL tampering but not libc, dynamic loader or ptrace attacks); key exfiltration via side channels (no constant-time guarantees beyond what OpenSSL provides); a malicious input CSR/cert that exploits OpenSSL parsing (the tool is only as safe as the vendored OpenSSL version it is built against); Sectigo account compromise (if `SCM_CLIENT_SECRET` is stolen the attacker can issue/collect certs under that account; credential rotation is out of scope); stolen PFX files (PFX passphrase strength is the user's responsibility; the tool does not enforce a minimum).

## Business Requirements
1. BR-1 — CSR subject typos: interactive prompts validate format; extracted config preserves subject from existing certs.
2. BR-2 — Wrong format shipped to a CA or system: the `identify` command auto-detects PEM/DER/Base64/PKCS#7/PKCS#12 (FMT-SPEC-002).
3. BR-3 — Weak key crypto by default: RSA-2048 + AES-256-CBC PKCS#8 hard-coded; no option for < 2048-bit (CSR-SPEC-006).
4. BR-4 — Weak PFX crypto by default: modern profile (AES-256 + SHA-256 MAC) is default; legacy is opt-in only (PFX-SPEC-001, ARC-ADR-004).
5. BR-5 — MITM on verification: chain validation against the system trust store by default; `--no-verify` is explicit and documented (EPV-SPEC-106).
6. BR-6 — Hostname mismatch going unnoticed: SAN check follows RFC 6125; CN fallback only when no SAN DNS entries exist (EPV-SPEC-102).
7. BR-7 — Expired cert deployed unnoticed: `expiry_check` runs on every verify by default (EPV-SPEC-102).
8. BR-8 — Weak ciphers deployed unnoticed: `--full-scan` enumerates negotiable ciphers per protocol (EPV-SPEC-103).
9. BR-9 — Token/password leaked to disk: secrets live in an encrypted vault (scrypt + AES-256-GCM), `.env`, or env vars; never written to `*.json`; state and vault files are mode `0o600` (ARC-REQ-008).
10. BR-10 — CA credential readable in a disk backup or synced home directory: the vault is encrypted at rest under a user passphrase; a copied file yields ciphertext (CSR-SPEC-003).
11. BR-11 — Settings screen reporting a different identity than the one used: `resolve` and `status` share one resolution function, so displayed source and actual source cannot disagree (CSR-SPEC-004).

## Functional Requirements
1. Not applicable: outcome-level requirement.

## Acceptance Criteria
1. AC-1 — Given the default `verify-*` run, when it completes, then chain validation, hostname match and expiry are reported; verified by EPV-SPEC-102 at the ops-executor seam.
2. AC-2 — Given a request to generate a key, when no option is given, then an RSA-2048 AES-256-CBC PKCS#8 key is produced and no weaker option exists; verified by CSR-SPEC-006.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §11.1, §11.2. at commit 067d558.

## Open Questions
None.
