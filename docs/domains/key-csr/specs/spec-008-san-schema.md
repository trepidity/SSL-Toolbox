---
id: CSR-SPEC-008
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-SPEC-007]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Subject Alternative Name schema

## Scope
- Included: SAN modelling, writing and re-extraction.
- Excluded: x400Address [3] and ediPartyName [5] (deliberately absent).

## Governing Records
- CSR-SPEC-009 — config writer.
- CSR-SPEC-011 — config reader.

## Inputs and Outputs
SANs are modelled as `SanName { kind: SanKind, value: String }` — a type and a value, never a delimited string. `SanKind` covers the seven `GeneralName` choices from RFC 5280 section 4.2.1.6 that OpenSSL's `subjectAltName` config syntax can express:

| `SanKind` | Key in `.cnf` | RFC 5280 `GeneralName` | Tag |
| --- | --- | --- | --- |
| `Dns` | `DNS.N` | `dNSName` | [2] |
| `Ip` | `IP.N` | `iPAddress` (IPv4 or IPv6) | [7] |
| `Email` | `email.N` | `rfc822Name` | [1] |
| `Uri` | `URI.N` | `uniformResourceIdentifier` | [6] |
| `RegisteredId` | `RID.N` | `registeredID` | [8] |
| `OtherName` | `otherName.N` | `otherName` | [0] |
| `DirName` | `dirName.N` | `directoryName` | [4] |

`x400Address` [3] and `ediPartyName` [5] are deliberately absent: RFC 5280 defines them, but `openssl.cnf` has no syntax for either, so no config file can carry them. Offering them in a picker would produce a config OpenSSL rejects.

Numbering is per type: `DNS.1, DNS.2, IP.1, email.1`. A single shared counter would emit `IP.2` as the first IP address.

`dirName` is the one kind whose config value is a section reference rather than an inline string. The writer takes a DN (`CN=Example,O=Example Org`), emits `dirName.N = dirname_N`, and appends the `[ dirname_N ]` section — emitting the reference without defining the section yields a config OpenSSL refuses to load. The reader resolves the reference back to the DN it holds, and warns when the referenced section is missing.

Comment syntax: OpenSSL config comments start with `#` only. `;` is not a comment marker (that is Windows INI convention) and treating it as one truncates `otherName.N = OID;UTF8:value` at the OID.

## States and Transitions
None.

## Interfaces
Re-extracting SANs from a parsed cert/CSR (`extract_sans`, `extract_csr_details`, `extract_sans_into`) renders IPv4 and IPv6 SANs via `std::net::IpAddr` formatting — no raw byte dumps. Extraction reaches only DNS/IP/email/URI: the `openssl` crate's `GeneralName` exposes accessors for those four alone, so a cert carrying an `otherName` contributes nothing to a derived config. That is a binding limitation, not a modelling choice.

## Error Behavior
| Condition | Observable response |
| --- | --- |
| `generate_conf_from_inputs` receives an `Ip` that does not parse as `IpAddr`, a `RegisteredId` that is not a dotted OID, or an `OtherName` lacking the `OID;type:value` form | Rejected before writing anything (left to OpenSSL these surface at CSR time as errors that name no field) |
| `dirName` reference whose section is missing (reader) | Warning |

## Verification Obligations
1. V-1 — Verify at the ops-executor seam that each of the seven kinds writes the key and numbering above and that the three invalid inputs are rejected before any file is written; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §4.3. at commit 067d558.

## Open Questions
Extraction reaching only four SAN kinds is recorded in the legacy text as a binding limitation of the `openssl` crate; no decision record exists for it.
