---
id: CSR-ADR-001
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-SPEC-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Generate RSA-2048 keys as PKCS#8 with AES-256-CBC

## Scope
the key algorithm, size and storage format for generated keys.

## Question and Context
Which algorithm, size and format should generated private keys use?

## Decision
RSA, 2048 bits (hard-coded in `Rsa::generate(2048)`), PKCS#8 PEM, encrypted with AES-256-CBC; a passphrase is required.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| RSA-2048, PKCS#8, AES-256-CBC (chosen) | CA/B Forum baseline; broadest interoperability; format produced by `openssl genpkey -aes-256-cbc` | No larger/other key types |
| Larger moduli or other algorithms | Higher margin | Not chosen; no option for < 2048-bit exists |

## Rationale
2048-bit RSA remains the CA/B Forum baseline and the broadest interoperability target. PKCS#8 + AES-256-CBC is the format produced by `openssl genpkey -aes-256-cbc` and is readable without flags by every current OpenSSL tool and mainstream TLS stack.

## Consequences
- Positive: Interoperable keys.
- Negative: Fixed key type/size.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §4.1 (Rationale). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
