---
id: PFX-SPEC-001
type: specification
domain: pfx
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [pfx, architecture]
depends_on: [PFX-ADR-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# PFX profiles (modern and legacy)

## Scope
- Included: `ssl-toolbox-core::pfx` profile selection.
- Excluded: None.

## Governing Records
- PFX-ADR-001 — legacy PFX uses deprecated crypto.
- ARC-ADR-004 — modern default, legacy opt-in.

## Inputs and Outputs
| Profile | Key encryption | Cert encryption | MAC digest | Entry point |
| --- | --- | --- | --- | --- |
| Modern | OpenSSL 3.x default (AES-256-CBC / PBES2) | OpenSSL 3.x default | SHA-256 | `create_pfx` |
| Legacy | `PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC` | `PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC` | SHA-1 | `create_pfx_legacy`, `create_pfx_legacy_3des` |

The modern profile is produced by `Pkcs12::builder().build2(pfx_password)` without overriding `key_algorithm` / `cert_algorithm` / `mac_md`, which yields OpenSSL's secure default (AES-256-SHA256, aka "AES-256-CBC with SHA-256 MAC").

## States and Transitions
None.

## Interfaces
The legacy profile is selected by `--legacy` on `pfx` or by the dedicated `pfx-legacy` subcommand. It exists exclusively for interop with pre-2019 Windows Server, Java 8, and certain hardware appliances that cannot read modern PFX.

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify at the on-disk-artifact seam with the system `openssl pkcs12 -info` that the modern profile uses AES-256/SHA-256 MAC and the legacy profile uses 3DES-SHA1; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §5.1. at commit 067d558.

## Open Questions
None.
