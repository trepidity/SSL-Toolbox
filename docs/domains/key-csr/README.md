# key-csr

Prefix `CSR`. Configuration model, credential vault, RSA key and CSR generation, OpenSSL config handling.

## Requirements

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [CSR-REQ-001](requirements/req-001-generate-encrypted-key-and-csr.md) | Generate an encrypted RSA key and a signed CSR | proposed | RSA-2048 PKCS#8 AES-256-CBC key, passphrase required, SHA-256 CSR from an OpenSSL .cnf |
| [CSR-REQ-002](requirements/req-002-view-and-edit-existing-config.md) | View and edit an existing .cnf without losing anything | proposed | Open a config someone else wrote; the file text is the source of truth; backup before save |

## Decisions

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [CSR-ADR-001](decisions/adr-001-rsa-2048-pkcs8-aes256cbc.md) | Generate RSA-2048 keys as PKCS#8 with AES-256-CBC | proposed | RSA-2048 is the CA/B Forum baseline; PKCS#8 + AES-256-CBC is readable by every current OpenSSL tool |
| [CSR-ADR-002](decisions/adr-002-aes-cbc-not-gcm.md) | Encrypt private keys with AES-256-CBC, not AES-256-GCM | proposed | OpenSSL CLI compatibility outweighs authenticated encryption for key files |
| [CSR-ADR-003](decisions/adr-003-edit-config-do-not-regenerate.md) | Editing an existing config edits the text and never regenerates it | proposed | File text is the source of truth; ConfigInputs cannot express hand-tuned configs |
| [CSR-ADR-004](decisions/adr-004-credentials-env-then-vault.md) | Credentials resolve from environment first, then a user-scope vault | proposed | Env stays on top for CI/containers; the vault exists because desktop apps inherit no shell environment |
| [CSR-ADR-005](decisions/adr-005-vault-passphrase-user-held-no-recovery.md) | The vault passphrase is user-held, prompted for, cached per process, and unrecoverable | proposed | No machine-derived key; prompt once per launch/invocation; no escrow or recovery |
| [CSR-ADR-006](decisions/adr-006-vault-user-scope-only.md) | The credential vault exists in user scope only | proposed | A project-scope vault would be committed or shared through a working directory |
| [CSR-ADR-007](decisions/adr-007-half-set-credential-override-is-error.md) | Setting only one of SCM_CLIENT_ID / SCM_CLIENT_SECRET is an error | proposed | A half-configured override must not silently authenticate as a different account |
| [CSR-ADR-008](decisions/adr-008-config-layers-are-five-credentials-separate.md) | Configuration resolves through five ordered layers; credentials resolve separately | proposed | Vault is a credential source, not a config layer; merge rules per file |
| [CSR-ADR-009](decisions/adr-009-sectigo-api-base-default.md) | The compiled default for Sectigo `api_base` is `https://admin.enterprise.sectigo.com` | proposed | Corrects three records that said cert-manager.com |
| [CSR-ADR-010](decisions/adr-010-credential-resolution-function-names.md) | Credential resolution is `credentials::availability`, read by `resolve` and `status` | proposed | Corrects the nonexistent resolve_with_source |

## Specifications

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [CSR-SPEC-001](specs/spec-001-config-layering.md) | Configuration layering | proposed | Five ordered layers: defaults, user, project, env/.env, CLI flags; credentials resolve separately (env then vault) |
| [CSR-SPEC-002](specs/spec-002-config-file-contracts.md) | Configuration file contracts (config.json, sectigo.json, .env) | proposed | Schemas and rules for config.json, sectigo.json and .env; secrets never in JSON |
| [CSR-SPEC-003](specs/spec-003-credential-vault-file.md) | Credential vault file (`credentials.vault`) | proposed | Encrypted vault format: scrypt N=32768,r=8,p=1 -> AES-256-GCM; mode 0600 in 0700 directory; user scope only |
| [CSR-SPEC-004](specs/spec-004-credential-resolution.md) | Credential resolution order | proposed | Credentials resolve env first then vault; one resolution function shared by resolver and status |
| [CSR-SPEC-005](specs/spec-005-init-command.md) | `init` command | proposed | init writes template config.json and sectigo.json, never overwriting; --global for ~/.ssl-toolbox |
| [CSR-SPEC-006](specs/spec-006-key-generation.md) | Private key generation | proposed | RSA-2048, PKCS#8 PEM, AES-256-CBC, passphrase required |
| [CSR-SPEC-007](specs/spec-007-csr-generation-from-cnf.md) | CSR generation from an OpenSSL config | proposed | generate_key_and_csr: DN mapping, SAN extension, SHA-256, PEM output; unknown keys ignored |
| [CSR-SPEC-008](specs/spec-008-san-schema.md) | Subject Alternative Name schema | proposed | SanName{kind,value}; seven RFC 5280 kinds; per-type numbering; dirName sections; write-time validation |
| [CSR-SPEC-009](specs/spec-009-cnf-round-trip.md) | `.cnf` round-trip and generation contract | proposed | generate_conf_from_cert_or_csr and generate_conf_from_inputs output shapes |
| [CSR-SPEC-010](specs/spec-010-config-view-edit-ops.md) | LoadConfig / SaveConfig and save safety | proposed | File text is the source of truth; byte-for-byte load/save; .bak copy before write |
| [CSR-SPEC-011](specs/spec-011-openssl-config-grammar.md) | OpenSSL configuration grammar and `summarize_conf` contract | proposed | Tokenizer rules for config(5) and the read-only ConfigSummary contract and warnings |

## Plans

None yet.

## Efforts

None yet.
