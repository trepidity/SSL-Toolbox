---
id: CSR-ADR-002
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
# Encrypt private keys with AES-256-CBC, not AES-256-GCM

## Scope
the cipher used to encrypt generated private keys.

## Question and Context
`generate_key_and_csr` encrypts the private key with AES-256-CBC in PKCS#8, not AES-256-GCM. GCM offers authenticated encryption; CBC does not.

## Decision
AES-256-CBC in PKCS#8.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| AES-256-CBC (chosen) | `openssl pkey -in key.pem` reads it without flags on every OpenSSL version in use | No authenticated encryption |
| AES-256-GCM | Authenticated encryption | PKCS#8+GCM requires newer OpenSSL and is not the lingua franca of certificate tooling |

## Rationale
Accepted because: OpenSSL CLI compatibility. The `openssl pkey -in key.pem` command reads PKCS#8+AES-CBC without flags on every OpenSSL version in use. PKCS#8+GCM requires newer OpenSSL and is not the lingua franca of certificate tooling. Integrity of the key file is a filesystem concern, not a format concern.

## Consequences
- Positive: Broad compatibility.
- Negative: Key file has no format-level integrity protection.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (AES-CBC (not GCM) for encrypted keys). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
