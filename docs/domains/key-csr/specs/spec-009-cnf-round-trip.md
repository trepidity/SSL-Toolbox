---
id: CSR-SPEC-009
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-SPEC-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# `.cnf` round-trip and generation contract

## Scope
- Included: `config::generate_conf_from_cert_or_csr` and `config::generate_conf_from_inputs`.
- Excluded: Editing existing configs (CSR-SPEC-010).

## Governing Records
- CSR-SPEC-008 — SAN schema.

## Inputs and Outputs
`config::generate_conf_from_cert_or_csr(input, output, is_csr)` extracts the subject and SAN list from an existing PEM or DER artifact and writes a minimal `.cnf` containing:

- `[ req ]` (empty stanza for round-trip)
- `[ req_distinguished_name ]` — subject fields by short name
- `[ v3_req ]` + `[ alt_names ]` if any SANs were present

The written file is not expected to be byte-identical to an input `.cnf`; it is a valid OpenSSL config that will regenerate a CSR with the same subject and SANs.

`config::generate_conf_from_inputs(inputs, path)` writes a fully-featured `.cnf` with `default_md = sha256`, `prompt = no`, `basicConstraints = CA:FALSE`, `keyUsage = critical, digitalSignature, keyEncipherment`, an `extendedKeyUsage` driven by `ConfigInputs`, and a `subjectKeyIdentifier = hash`. The CN is always inserted as `DNS.1` in `[ alt_names ]` to prevent CN-only leaf certs.

## States and Transitions
None.

## Interfaces
Inputs: PEM/DER cert or CSR, or `ConfigInputs`; output: `.cnf` file.

## Error Behavior
Invalid SAN inputs are rejected before writing (CSR-SPEC-008).

## Verification Obligations
1. V-1 — Verify at the on-disk-artifact seam that a config derived from a cert regenerates a CSR with the same subject and SANs; expected result: yes.
2. V-2 — Verify that `generate_conf_from_inputs` always writes the CN as `DNS.1`; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §4.4. at commit 067d558.

## Open Questions
None.
