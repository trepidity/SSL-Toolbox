---
id: PFX-ADR-001
type: decision
domain: pfx
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [pfx, architecture]
depends_on: [PFX-SPEC-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Offer a legacy PFX profile that uses deprecated crypto

## Scope
whether and how to ship the legacy PFX profile.

## Question and Context
TripleDES-SHA1 is no longer considered strong; SHA-1 is collision-broken and TripleDES is at 112-bit effective strength. Ship it anyway?

## Decision
Ship the legacy profile (`--legacy`, subcommand `pfx-legacy`). The flag name and the separate subcommand make the choice explicit at every invocation site.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Ship `--legacy` (chosen) | Reaches Windows Server 2012, Java 8 and several hardware load balancers in production | Deprecated crypto available |
| No legacy profile | No deprecated crypto | Users would hand-build PFX files with openssl and mis-configure them |

## Rationale
Accepted because: Windows Server 2012, Java 8, and several hardware load balancers in production today cannot read any other PFX profile. Shipping the legacy option is the only way to prevent users from generating PFX files by hand with openssl and mis-configuring them.

## Consequences
- Positive: Interop without hand-built PFX files.
- Negative: Weak crypto is available when asked for.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (--legacy PFX uses deprecated crypto). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
