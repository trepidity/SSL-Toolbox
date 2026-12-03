---
id: PFX-REQ-001
type: requirement
domain: pfx
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [pfx]
depends_on: [PFX-SPEC-001, PFX-SPEC-003, PFX-SPEC-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Build interoperable PKCS#12 files and report their contents

## Scope
- Included: PKCS#12 creation, modern/legacy conversion and viewing (`pfx`, `pfx-legacy`, `view-pfx`).
- Excluded: None.

## Business Requirements
1. BR-1 — PFX output is secure by default and still reachable by pre-2019 Windows Server, Java 8 and certain hardware appliances that cannot read modern PFX.

## Functional Requirements
1. FR-1 — The modern profile is the default; the legacy profile is selected only by `--legacy` on `pfx` or by the `pfx-legacy` subcommand (PFX-SPEC-001).
2. FR-2 — An existing PFX can be rebuilt under the legacy profile (PFX-SPEC-003).
3. FR-3 — `view-pfx` reports the certificate and private-key details of PFX-SPEC-004.

## Acceptance Criteria
1. AC-1 — Given a key and cert, when `pfx` runs without `--legacy`, then the PFX uses the modern profile; verified at the on-disk-artifact seam with the system `openssl pkcs12`.
2. AC-2 — Given a PFX, when `view-pfx` runs, then every certificate and the private-key summary are reported; verified at the ops-executor seam.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §5.1, §5.3, §5.4. at commit 067d558.

## Open Questions
None.
