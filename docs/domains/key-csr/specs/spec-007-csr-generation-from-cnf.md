---
id: CSR-SPEC-007
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-SPEC-006, CSR-SPEC-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# CSR generation from an OpenSSL config

## Scope
- Included: `generate_key_and_csr` consuming an OpenSSL-style `.cnf`.
- Excluded: The `.cnf` file grammar (CSR-SPEC-011) and SAN modelling (CSR-SPEC-008).

## Governing Records
- CSR-SPEC-006 — the generated key.
- CSR-SPEC-008 — SAN schema.

## Inputs and Outputs
`generate_key_and_csr` consumes an OpenSSL-style `.cnf` file and produces a signed CSR:

1. Read `[ req_distinguished_name ]` — map each `KEY = value` to an X.509 Name entry by short name (`C`, `ST`, `L`, `O`, `OU`, `CN`, `emailAddress`) or, as a fallback, by looking up the OID via `Asn1Object::from_str`.
2. Read `[ alt_names ]` — entries whose key starts with `DNS`, `IP`, `email`, or `URI` are added to a `SubjectAlternativeName` extension.
3. Set the CSR public key to the generated RSA key.
4. Sign with SHA-256.
5. Write PEM to the CSR path.

## States and Transitions
None.

## Interfaces
Input: `.cnf` file path, key and CSR output paths, passphrase. Output: PEM CSR file.

## Error Behavior
Any key outside the `DNS`/`IP`/`email`/`URI` prefixes is silently ignored. Subject OIDs that fail to resolve are skipped (never errored) to preserve forward compatibility with custom OIDs in legacy `.cnf` files.

## Verification Obligations
1. V-1 — Verify at the on-disk-artifact seam with the system `openssl req -verify` that the CSR carries the subject and SANs of the `.cnf` and a SHA-256 signature; expected result: yes.
2. V-2 — Verify that a `.cnf` with an unresolvable subject OID still yields a CSR; expected result: the entry is skipped.

## Evidence
Source: ARCHITECTURE.md §4.2. at commit 067d558.

## Open Questions
None.
