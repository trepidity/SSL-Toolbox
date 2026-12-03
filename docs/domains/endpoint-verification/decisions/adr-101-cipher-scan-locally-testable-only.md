---
id: EPV-ADR-101
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-SPEC-103, EPV-ADR-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# The cipher scan covers only locally testable suites

## Scope
`--full-scan` coverage.

## Question and Context
A server advertising an EXPORT suite or a PSK-only suite that the vendored build omits will not appear in the scan output. Accept that?

## Decision
`--full-scan` probes the ciphers that the vendored OpenSSL can load, not the superset a server could theoretically offer.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Locally testable only (chosen) | Reports what the tool's own crypto stack can negotiate, matching what a real client on the same OpenSSL would accept | Some suites invisible |
| Run a second scanner (nmap, testssl.sh) | Greater depth | The user already has them if they want that depth; a scan listing ciphers the tool cannot verify is worse than one scoped to what it can |

## Rationale
Accepted because: the alternative is running a second scanner (nmap, testssl.sh) that the user already has available if they want that depth. ssl-toolbox reports what its own crypto stack can negotiate — which matches what a real client running against the same OpenSSL would actually accept. A scan that lists ciphers the tool cannot verify is worse than a scan scoped to what it can.

## Consequences
- Positive: Honest scan scope.
- Negative: Unloadable suites are invisible.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (Cipher scan is "locally testable" only). at commit 067d558. Overlap: EPV-ADR-006 records the specific suites the vendored OpenSSL cannot probe; this record is the general decision. Conflicts: none found.

## Open Questions
None.
