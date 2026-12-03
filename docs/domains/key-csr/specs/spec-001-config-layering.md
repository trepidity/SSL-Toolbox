---
id: CSR-SPEC-001
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca, architecture]
depends_on: [CSR-ADR-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Configuration layering

## Scope
- Included: how configuration values resolve across layers.
- Excluded: Credential resolution order (CSR-SPEC-004).

## Governing Records
- CSR-SPEC-002 — file contracts.
- CSR-SPEC-004 — credential resolution.
- ARC-REQ-008 — secrets.

## Inputs and Outputs
Configuration resolves through ordered layers. Later layers override earlier layers.

| # | Source | Scope | Contents |
| --- | --- | --- | --- |
| 1 | Compiled defaults | Binary | Empty strings for `CsrDefaults`; `api_base = "https://cert-manager.com"` for `SectigoConfig` |
| 2 | `~/.ssl-toolbox/*.json` | User | `config.json` (CSR defaults), `sectigo.json` (CA plugin settings) |
| 3 | `./.ssl-toolbox/*.json` | Project | Same files as user scope; project values override user values |
| 4 | `~/.ssl-toolbox/credentials.vault` | User | CA client ID and client secret, encrypted. Secrets only — no endpoint settings |
| 5 | Environment variables / `.env` | Process | `SCM_CLIENT_ID`, `SCM_CLIENT_SECRET`, `SCM_TOKEN_URL`, `SECTIGO_API_BASE`, `SECTIGO_ORG_ID`, `SECTIGO_PRODUCT_CODE` |
| 6 | CLI flags | Invocation | `--conf`, `--key`, `--out`, `--host`, `--port`, `--no-verify`, `--full-scan`, `--legacy`, etc. |

Design principle 7: config layering is strict — CLI > env > project > user > defaults. No other precedence exists. Later layers override earlier layers non-transitively (only non-empty fields overlay; `merge_csr_defaults`).

## States and Transitions
None.

## Interfaces
Credentials resolve through the vault and environment layers only (CSR-SPEC-004). Both the resolver used by a CA call and the status a settings screen displays read the same resolution function (`credentials::resolve_with_source`).

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify that a project `./.ssl-toolbox/config.json` overrides a user value and that an env var overrides both, at the ops-executor seam (ARC-SPEC-009); expected result: the highest layer wins, only non-empty fields overlay.

## Evidence
Source: ARCHITECTURE.md §3 (table, intro), §12 principle 7. at commit 067d558.

## Open Questions
The legacy text says "five ordered layers" but the table has six rows (the vault was added later); the hive design lists five without the vault. The table is kept as written.
