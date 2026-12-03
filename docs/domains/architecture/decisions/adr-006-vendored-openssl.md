---
id: ARC-ADR-006
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-ADR-007, EPV-ADR-104]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Vendor OpenSSL; do not depend on a system OpenSSL

## Scope
which OpenSSL the binary links and where the trust boundary lies.

## Question and Context
Link a system OpenSSL or vendor one?

## Decision
Vendored OpenSSL via the `openssl` crate's `vendored` feature. No system OpenSSL dependency; the binary is reproducible across Linux, macOS and Windows without platform crypto libraries. Consequences: a system OpenSSL CVE does not affect the binary until rebuilt; conversely a vendored OpenSSL CVE requires a new ssl-toolbox release and users cannot patch it by upgrading their system package. The trust store used for chain validation still comes from the system (`X509_DEFAULT_CERT_DIR` / `X509_DEFAULT_CERT_FILE` resolved by `X509StoreBuilder::set_default_paths`): the OpenSSL library is vendored; the CA bundle it reads is not (EPV-ADR-104).

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Vendored (chosen) | Reproducible across platforms; independent of system OpenSSL CVEs | Releases needed for OpenSSL CVEs; no FIPS provider (ARC-ADR-007) |
| System OpenSSL | Patched by the platform | Behavior varies per platform; not chosen |

## Rationale
Design principle 4 and the section 11.4 trust-boundary statement of the legacy ARCHITECTURE.md.

## Consequences
- Positive: Portable, reproducible binary.
- Negative: The project owns OpenSSL patch releases.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §11.4, §12 principle 4, §1 last paragraph. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
