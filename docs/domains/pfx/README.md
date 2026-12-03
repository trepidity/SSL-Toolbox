# pfx

Prefix `PFX`. PKCS#12 build, conversion and viewing.

## Requirements

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [PFX-REQ-001](requirements/req-001-pfx-profiles-and-viewer.md) | Build interoperable PKCS#12 files and report their contents | proposed | Modern PFX by default, legacy 3DES-SHA1 on request, and a viewer that reports every cert and the key |

## Decisions

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [PFX-ADR-001](decisions/adr-001-legacy-pfx-deprecated-crypto.md) | Offer a legacy PFX profile that uses deprecated crypto | proposed | 3DES-SHA1 PFX accepted for Windows Server 2012, Java 8 and hardware load balancers |
| [PFX-ADR-002](decisions/adr-002-no-chain-reordering.md) | Do not re-order certificate chains at build or view time | proposed | Leaf is last by position; view-cert preserves bundle order |

## Specifications

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [PFX-SPEC-001](specs/spec-001-pfx-profiles.md) | PFX profiles (modern and legacy) | proposed | Modern: OpenSSL 3.x default AES-256/SHA-256 MAC; Legacy: 3DES-SHA1 for interop |
| [PFX-SPEC-002](specs/spec-002-pfx-input-handling.md) | PFX input handling | proposed | Key, certificate and chain input rules: encrypted keys, bundles, last cert is the leaf |
| [PFX-SPEC-003](specs/spec-003-pfx-modern-legacy-conversion.md) | PFX modern-to-legacy conversion | proposed | create_pfx_legacy_3des rebuilds an existing PFX under the legacy profile; needs a private key |
| [PFX-SPEC-004](specs/spec-004-pfx-viewer-output.md) | PFX viewer output contract | proposed | `view-pfx` must report per-cert fields and a PrivateKeySummary; empty cert list is an error |

## Plans

None yet.

## Efforts

None yet.
