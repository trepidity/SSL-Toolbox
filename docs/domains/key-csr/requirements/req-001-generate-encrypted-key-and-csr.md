---
id: CSR-REQ-001
type: requirement
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, architecture]
depends_on: [CSR-SPEC-006, CSR-SPEC-007, CSR-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Generate an encrypted RSA key and a signed CSR

## Scope
- Included: generating a private key and a CSR from an OpenSSL-style `.cnf` file.
- Excluded: Viewing/editing existing configs (CSR-REQ-002).

## Business Requirements
1. BR-1 — Operators can produce a CA-ready CSR and a protected key without weak defaults or CSR subject typos.

## Functional Requirements
1. FR-1 — `generate_key_and_csr` generates an RSA-2048 private key encoded as PKCS#8 PEM and encrypted with AES-256-CBC (CSR-SPEC-006).
2. FR-2 — A passphrase is required; no unencrypted key path exists in the generation pipeline.
3. FR-3 — It consumes an OpenSSL-style `.cnf` file and produces a CSR signed with SHA-256 (CSR-SPEC-007).
4. FR-4 — A generated config always includes the CN as `DNS.1` in `[ alt_names ]` to prevent CN-only leaf certificates (CSR-SPEC-009).

## Acceptance Criteria
1. AC-1 — Given a `.cnf` file and a passphrase, when `generate_key_and_csr` runs, then a PKCS#8 AES-256-CBC RSA-2048 key and a SHA-256-signed CSR are written; verified at the on-disk-artifact seam with the system `openssl` (ARC-SPEC-009).
2. AC-2 — Given no passphrase, when key generation is attempted, then no key is produced; verified at the ops-executor seam.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §4.1, §4.2, §4.4 (CN as DNS.1). at commit 067d558.

## Open Questions
None.
