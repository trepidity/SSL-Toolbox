---
id: FMT-SPEC-002
type: specification
domain: format-tools
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [format-tools]
depends_on: []
external_dependencies: []
supersedes: []
superseded_by: []
---
# Format auto-detection order

## Scope
- Included: `detect_format` / `identify`.
- Excluded: None.

## Governing Records
- FMT-SPEC-001 — convert matrix.

## Inputs and Outputs
`detect_format` inspects the payload in this order:

1. PKCS#7 PEM markers (`-----BEGIN PKCS7-----` or `-----BEGIN CMS-----`) -> `Pkcs7`
2. Any other `-----BEGIN ` marker -> `Pem`
3. PKCS#7 DER OID `1.2.840.113549.1.7.2` found in the first 30 bytes -> `Pkcs7`
4. `Pkcs12::from_der` succeeds -> `Pkcs12`
5. `X509::from_der` succeeds -> `Der`
6. Body is ASCII-safe base64 alphabet with no `-----` markers and decodes successfully -> `Base64`
7. Otherwise -> `Unknown`

## States and Transitions
None.

## Interfaces
Ordering matters: PKCS#7 PEM must be detected before generic PEM so that `-----BEGIN PKCS7-----` does not fall through to the X.509 PEM branch.

## Error Behavior
Unrecognised input returns `Unknown` (not an error).

## Verification Obligations
1. V-1 — Verify with the unit tests in the `convert` module that lock this ordering; expected result: PKCS#7 PEM is `Pkcs7`, not `Pem`.

## Evidence
Source: ARCHITECTURE.md §7.2. at commit 067d558.

## Open Questions
None.
