---
id: CSR-SPEC-001
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca, architecture]
depends_on: [CSR-ADR-004, CSR-ADR-008, CSR-ADR-009, CSR-ADR-010]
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
- CSR-ADR-008 — five layers; credentials resolve separately.
- CSR-ADR-009 — the compiled `api_base` default.
- CSR-ADR-010 — the credential resolution function.

## Inputs and Outputs
Configuration resolves through five ordered layers, lowest first. Later layers override earlier layers — CSR-ADR-008, proposed.

| # | Source | Scope | Contents |
| --- | --- | --- | --- |
| 1 | Compiled defaults | Binary | Empty strings for `CsrDefaults`; `api_base = "https://admin.enterprise.sectigo.com"` and empty strings for the rest of `SectigoConfig` (CSR-ADR-009, proposed) |
| 2 | `~/.ssl-toolbox/*.json` | User | `config.json` (CSR defaults), `sectigo.json` (CA plugin settings); the home directory is `HOME`, else `USERPROFILE` |
| 3 | `./.ssl-toolbox/*.json` | Project | Same files, relative to the working directory; project values override user values |
| 4 | Environment variables / `.env` | Process | `SCM_TOKEN_URL`, `SECTIGO_API_BASE`, `SECTIGO_ORG_ID`, `SECTIGO_PRODUCT_CODE` (Sectigo settings only). The CLI loads a `.env` (found from the working directory upwards) into the environment at start-up without replacing variables already set; the desktop app does not load `.env` |
| 5 | CLI flags | Invocation | `--conf`, `--key`, `--out`, `--host`, `--port`, `--no-verify`, `--full-scan`, `--legacy`, etc.; an explicit flag wins over configuration for the value it names |

Which layers a setting has: CSR defaults (`config.json`) come from layers 1-3 only and seed the interactive prompts and the desktop form; Sectigo endpoint settings come from layers 1-4; the CLI flags of layer 5 are per-command inputs, not an overlay on either file.

Merge rules, per source:
- `config.json`: only non-empty fields of a higher file overlay the lower value (`merge_csr_defaults`).
- `sectigo.json`: every key present in the higher file replaces the lower value, including an empty string.
- Environment: a set variable replaces the file value, including an empty value.

Credentials are not a configuration layer. The CA client ID and secret have no default, file or flag (no `--client-secret` flag exists, so a secret never reaches shell history or `ps`); they resolve through two sources only: environment (`SCM_CLIENT_ID` and `SCM_CLIENT_SECRET`), then the encrypted `~/.ssl-toolbox/credentials.vault` (CSR-SPEC-004). The vault carries secrets only, never endpoint settings.

Design principle 7: config layering is strict — CLI > env > project > user > defaults. No other precedence exists.

## States and Transitions
None.

## Interfaces
Credentials resolve through the environment and the vault only (CSR-SPEC-004). Both the resolver used by a CA call and the status a settings screen displays read the same resolution function (`credentials::availability`, CSR-ADR-010, proposed).

## Error Behavior
None.

## Verification Obligations
1. V-1 — Verify that a project `./.ssl-toolbox/config.json` overrides a user value and that an env var overrides both, at the ops-executor seam (ARC-SPEC-009); expected result: the highest layer wins, only non-empty fields overlay.

## Evidence
Source: ARCHITECTURE.md §3 (table, intro), §12 principle 7 at commit 6ac9c30; reconciled to `crates/ssl-toolbox-ops/src/settings.rs` and `crates/ssl-toolbox-ca-sectigo/src/lib.rs` (CSR-ADR-008, CSR-ADR-009, CSR-ADR-010).

## Open Questions
None.
