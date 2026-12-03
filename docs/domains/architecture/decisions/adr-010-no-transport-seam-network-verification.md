---
id: ARC-ADR-010
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [architecture, endpoint-verification]
depends_on: [ARC-SPEC-009]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Network-dependent verification has no injectable transport seam (known gap)

## Scope
test coverage of `OpRequest::VerifyEndpoint` and the TLS/SMTP/LDAP modules.

## Question and Context
`OpRequest::VerifyEndpoint` reaches the network through `ssl-toolbox-core`'s `tls`/`smtp`/`ldap` modules, which construct their own sockets. Should a transport seam be introduced now?

## Decision
Accepted as a known seam gap. There is no injectable transport, so verification logic — protocol-specific scan suppression, audit-entry construction, LDAP probe error containment — cannot be exercised at L0 without a live server. This is a design finding, not a licence to unit-test around it: closing it means introducing a transport seam in `ssl-toolbox-core`. Until then that logic is covered only by manual verification against real endpoints.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Accept the gap, verify manually (chosen) | No design churn | Logic unexercised at L0 |
| Introduce a transport seam in core | L0 coverage of verification logic | Design work in `ssl-toolbox-core`; not done |

## Rationale
Stated in the legacy section 2.7 as a "Known seam gap".

## Consequences
- Positive: Honest coverage statement.
- Negative: Verification logic covered only by manual verification against real endpoints.
- Follow-up: Introduce a transport seam in `ssl-toolbox-core` to close it.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §2.7 (Known seam gap). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
