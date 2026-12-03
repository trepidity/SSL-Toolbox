---
id: ARC-ADR-004
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [CSR-ADR-001, PFX-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Modern cryptography is the default; legacy is opt-in only

## Scope
default cryptographic choices across key generation and PFX.

## Question and Context
Which cryptographic defaults ship, and how legacy interoperability is reached?

## Decision
Modern crypto by default; legacy opt-in only. RSA-2048, AES-256-CBC, SHA-256 are hard-coded defaults. Legacy PFX (TripleDES-SHA1) requires an explicit `--legacy` flag or the `pfx-legacy` subcommand.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Modern default, legacy opt-in (chosen) | Secure by default; explicit at the call site | Legacy users must ask |
| Legacy by default | Maximum compatibility | Weak crypto by default |

## Rationale
Design principle 1 of the legacy ARCHITECTURE.md; mitigations in ARC-REQ-009 ("Weak key crypto by default", "Weak PFX crypto by default").

## Consequences
- Positive: Weak crypto cannot be produced by accident.
- Negative: Legacy consumers need an explicit flag.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §12 principle 1. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
