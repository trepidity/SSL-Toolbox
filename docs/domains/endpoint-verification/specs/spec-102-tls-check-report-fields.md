---
id: EPV-SPEC-102
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-001, EPV-ADR-104, EPV-ADR-030]
external_dependencies: []
supersedes: []
superseded_by: []
---
# TLS check report fields and certificate validation

## Scope
- Included: the base report fields of `TlsCheckResult` and `CertValidation`.
- Excluded: Assessment fields (EPV-SPEC-001) and the risk verdict (EPV-SPEC-002).

## Governing Records
- EPV-SPEC-001 — `key_exchange_group`, `pq_group_probes`, `assessment` and `CertDetails.public_key_algorithm`.
- EPV-ADR-104 — system trust store.
- EPV-ADR-030 — chain-only bypass; EPV-SPEC-106 details the flag contract.

## Inputs and Outputs
Every successfully constructed verification result contains:

- `host`, `port`
- `cipher: CipherInfo` — negotiated cipher's standard name (falling back to OpenSSL internal name), secret bits, and TLS version string
- `cert_chain: Vec<CertDetails>` — leaf-first path order reconstructed from issuer relationships (signature verification, then OpenSSL name/key-identifier matching, then subject/issuer DN equality — not wire order), deduplicated by DER
- `chain_sent_out_of_order: bool` — true when the server's presented certificate order differed from the reconstructed path (a misconfiguration that can break strict, non-path-building TLS clients); surfaced as a warning in display output
- `cert_chain_pem: Vec<String>` — the same returned certificates encoded as PEM, used by `--export-certs`
- `version_support: Vec<TlsVersionProbeResult>` — per-protocol handshake result for TLS 1.0, 1.1, 1.2, 1.3 (empty for SMTP and SQL Server; EPV-SPEC-104, EPV-SPEC-105)
- `cipher_scan: Vec<TlsCipherScanResult>` — populated only when `--full-scan` is passed
- `validation: Option<CertValidation>` — populated on every successful current verification result. The leaf hostname and expiry checks remain present with `--no-verify`; only `chain_valid` becomes `None` (EPV-ADR-030, EPV-SPEC-106). The optional outer type is retained; an absent historical or synthetic validation object is not the current successful `--no-verify` contract.

`CertValidation` covers three independent checks:

| Check | Population | Pass condition |
| --- | --- | --- |
| `hostname_match` | Always `Some` on a successful current verification result | Leaf certificate: RFC 6125 — SAN DNS entries match first (case-insensitive, wildcards restricted to a single label via `*.domain.tld`). CN fallback only fires if no `dNSName` SAN exists on the cert |
| `expiry_check` | Always `Some` on a successful current verification result | Leaf certificate: `not_before <= now <= not_after` |
| `chain_valid` | `Some` by default; `None` with `--no-verify` | Chain verifies against the system default trust store (`X509StoreBuilder::set_default_paths`) |

`None` denotes a check that was not performed, not a pass. Serialized core/GUI data represents the skipped chain check as `chain_valid: null`; hostname and expiry remain result objects. Their retention does not establish intermediate/root validity or chain trust when the chain check is skipped.

## States and Transitions
None.

## Interfaces
Chain extraction and ordering by `x509_utils` (`collect_peer_chain`, `extract_chain_from_ssl`).

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify by manual verification against a real endpoint (ARC-ADR-010) and by committed fixtures (`samples/*.pem`) for chain-order behavior at the fixtures seam; expected result: the field semantics above.

## Evidence
Source: ARCHITECTURE.md §6.2 at commit 6ac9c30. Overlaps with EPV-SPEC-001 / EPV-SPEC-002 are cited, not restated.

## Open Questions
The legacy list predates `key_exchange_group`, `pq_group_probes` and `assessment`, which EPV-SPEC-001 adds; those are not repeated here.
