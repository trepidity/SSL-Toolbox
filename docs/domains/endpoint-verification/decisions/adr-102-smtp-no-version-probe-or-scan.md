---
id: EPV-ADR-102
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-104]
external_dependencies: []
supersedes: []
superseded_by: []
---
# SMTP STARTTLS has no version probing or cipher scan

## Scope
`verify-smtp` coverage.

## Question and Context
`verify-smtp` reports only the negotiated cipher and certificate data; `version_support` and `cipher_scan` are empty. Accept?

## Decision
No version probing or cipher scan for SMTP. If demand appears, the feature lives behind a future `--full-scan` flag that inherits the HTTPS probing model.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| No probing/scan (chosen) | Avoids 5 roundtrips per cipher suite per protocol version | Less SMTP coverage |
| Probe like HTTPS | Coverage parity | Every additional handshake requires a full plaintext EHLO->STARTTLS preamble and a fresh TCP connection |

## Rationale
Accepted because: every additional TLS handshake against an SMTP server requires a full plaintext EHLO->STARTTLS preamble and a fresh TCP connection. That is 5 roundtrips per cipher suite per protocol version. The cost is not yet justified.

## Consequences
- Positive: Cheap check.
- Negative: No per-version/cipher data for SMTP.
- Follow-up: Add `--full-scan` for SMTP if demand appears.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (SMTP STARTTLS has no version probing or cipher scan), §6.4. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
EPV-SPEC-001 requires an assessment for SMTP results; how it treats the empty `version_support` is specified there.
