---
id: CSR-ADR-008
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca]
depends_on: [CSR-SPEC-001, CSR-SPEC-004, CSR-ADR-004]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Configuration resolves through five ordered layers; credentials resolve separately

## Scope
How CSR-SPEC-001 counts and orders the configuration layers, and where the credential vault sits relative to them. Not the credential order itself (CSR-SPEC-004, CSR-ADR-004).

## Question and Context
The migrated legacy text said "five ordered layers" but its table had six rows (the vault was added later), and the hive design lists five without the vault. ARC-ADR-015 kept the contradiction as an open question.

## Decision
CSR-SPEC-001 states five ordered layers, lowest to highest: compiled defaults, user files (`~/.ssl-toolbox/*.json`), project files (`./.ssl-toolbox/*.json`), environment variables (the CLI also loads `.env` into the environment), CLI flags. The credential vault is not a layer: it holds only the CA client ID and secret, which have no default, no file and no flag, and they resolve through their own two-step order, environment then vault (CSR-SPEC-004). The vault row is removed from the layer table and the credential order is stated beside it.

The spec also states the merge rule per file as the code implements it: `config.json` overlays non-empty fields only; `sectigo.json` overlays every key present in the higher file, including an empty value; a set environment variable replaces the file value even when empty.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Five layers plus a separate credential order (chosen) | Matches the code: `load_config`, `load_ca_config` and the Sectigo constructor never read the vault | Credential precedence lives in two places (cross-referenced) |
| Six rows, vault as a layer | Matches the legacy table | Implies the vault supplies settings other than credentials, and that a project file could sit above it; neither is true |

## Rationale
The code resolves settings through files then environment and credentials through `credentials::availability`; no single six-step chain exists. The spec follows the code.

## Consequences
- Positive: CSR-SPEC-001 can be verified against `settings.rs` and the Sectigo constructor.
- Negative: None.
- Follow-up: None.

## Dependencies
CSR-SPEC-001, CSR-SPEC-004, CSR-ADR-004.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox-ops/src/settings.rs` lines 49-65 (`load_config`: defaults, then user then project `config.json`), 111-142 (`load_ca_config`: key-by-key overlay), 179-186 (`config_dirs`: `~/.ssl-toolbox` then `./.ssl-toolbox`), 377-396 (`merge_csr_defaults`: non-empty fields only); `crates/ssl-toolbox-ca-sectigo/src/lib.rs` lines 93-103 (`env::var` over the file value); `crates/ssl-toolbox/src/main.rs` line 385 (`dotenv()`; the GUI crate does not call it); `crates/ssl-toolbox-ops/src/credentials.rs` lines 154-177 (`availability`: environment, then unlocked vault). Conflicts: none found; read the key-csr decision index, CSR-SPEC-001, CSR-SPEC-002, CSR-SPEC-004, CSR-ADR-004, CSR-ADR-007, ARC-ADR-015.

## Open Questions
None.
