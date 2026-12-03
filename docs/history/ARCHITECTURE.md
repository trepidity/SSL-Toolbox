> History: superseded by docs/domains/ records on 2026-12-03. Not governing.

## Section to record map

Every `##`, `###` and `####` heading of this document, mapped to the record(s) that now govern it (source commit 6ac9c30). Record IDs resolve through `docs/domains/README.md`. Relative links in the text below the map were repointed to this folder; the text is otherwise unchanged.

| ARCHITECTURE.md heading | Record(s) |
| --- | --- |
| `# ssl-toolbox Architecture` and the Spec-first note | ARC-REQ-003 (records -> tests -> code); `docs/overview.md` |
| 1. Core Concepts | `docs/overview.md` (narrative); ARC-SPEC-001 (crate roles, extension seam, vendored OpenSSL statement); ARC-ADR-006 |
| 2. Workspace & Crate Boundaries | ARC-SPEC-001 |
| 2.1 `ssl-toolbox` (CLI binary) | ARC-SPEC-002; WFL-ADR-001 |
| 2.1a `ssl-toolbox-ops` (headless orchestration) | ARC-SPEC-003; ARC-ADR-011; ARC-REQ-007 |
| 2.2 `ssl-toolbox-core` (library) | ARC-SPEC-004 |
| 2.3 `ssl-toolbox-ca` (trait crate) | ARC-SPEC-005 |
| 2.4 `ssl-toolbox-ca-sectigo` (Sectigo implementation) | ARC-SPEC-006 |
| 2.5 Dependency rules | ARC-SPEC-007; ARC-ADR-011 |
| 2.6 Feature gate matrix | ARC-SPEC-008; ARC-REQ-006; ARC-ADR-005 |
| 2.7 Declared L0 test seams | ARC-SPEC-009; ARC-ADR-010 (Known seam gap) |
| 3. Configuration Model | CSR-SPEC-001; CSR-SPEC-004; CSR-ADR-004 |
| 3.1 File contracts | CSR-SPEC-002 (config.json, sectigo.json, .env); CSR-SPEC-003 and CSR-ADR-006 (vault); CSR-ADR-005 (vault passphrase); CSR-ADR-007 (half-set override); WFL-SPEC-002 (state.json) |
| 3.2 `init` command | CSR-SPEC-005 |
| 4. Key & CSR Generation | CSR-REQ-001 |
| 4.1 Key generation | CSR-SPEC-006; CSR-ADR-001 |
| 4.2 CSR generation | CSR-SPEC-007 |
| 4.3 SAN schema | CSR-SPEC-008 |
| 4.4 `.cnf` round-trip contract | CSR-SPEC-009 |
| 4.5 Viewing and editing an existing `.cnf` | CSR-REQ-002; CSR-SPEC-010; CSR-ADR-003 |
| Configuration file grammar (under 4.5) | CSR-SPEC-011 |
| 5. PFX / PKCS12 | PFX-REQ-001 |
| 5.1 Profiles | PFX-SPEC-001 |
| 5.2 Input handling | PFX-SPEC-002 |
| 5.3 Modern ↔ legacy conversion | PFX-SPEC-003 |
| 5.4 Viewer output contract | PFX-SPEC-004 |
| 6. TLS Verification | EPV-REQ-101 (overlaps with EPV-SPEC-001 and EPV-SPEC-002 are cited there) |
| 6.1 Probe contracts | EPV-SPEC-101; ARC-REQ-010 |
| 6.2 Report fields | EPV-SPEC-102 (with EPV-SPEC-001 for assessment fields) |
| 6.3 Full-scan model | EPV-SPEC-103 |
| 6.4 SMTP STARTTLS | EPV-SPEC-104 |
| 6.5 SQL Server | EPV-SPEC-105 |
| 6.6 `--no-verify` semantics | EPV-SPEC-106 |
| 7. Format Tools | FMT-SPEC-001; FMT-SPEC-002 |
| 7.1 Convert matrix | FMT-SPEC-001 |
| 7.2 Auto-detect algorithm | FMT-SPEC-002 |
| 8. CA Plugin Trait | CA-REQ-001; CA-SPEC-001 |
| 8.1 Contract | CA-SPEC-001 |
| 8.2 Shared types | CA-SPEC-002 |
| 8.3 Adding a new plugin | CA-SPEC-003 |
| 9. Sectigo Integration | CA-REQ-001 |
| 9.1 Authentication | CA-SPEC-004; CA-ADR-003 |
| 9.2 Configuration sources | CA-SPEC-005 |
| 9.3 Endpoints | CA-SPEC-006 |
| 9.4 Collection format mapping | CA-SPEC-007; CA-ADR-001 |
| 9.5 Term selection | CA-SPEC-008 |
| 9.6 CSR formatting | CA-SPEC-009 |
| 9.7 Error surface and retries | CA-SPEC-010 |
| 9.8 Search and pagination | CA-REQ-002; CA-SPEC-011; CA-SPEC-012; CA-ADR-004; ARC-REQ-010 |
| 10. Workflow Memory & Persistent State | WFL-REQ-001; WFL-ADR-001 (Removed in 2.1 note) |
| 10.1 Palette model | WFL-SPEC-001 |
| 10.2 Persistent state | WFL-SPEC-002 |
| 10.3 Active profile | WFL-SPEC-003 |
| 10.3a Submitted CA requests | WFL-REQ-002; WFL-SPEC-004; WFL-ADR-002; WFL-ADR-003 |
| 10.4 Recent jobs | WFL-SPEC-005 |
| 10.5 Workspace scanning | WFL-SPEC-006 |
| 10.6 Front-end parity | ARC-REQ-007 |
| 11. Threat Model | ARC-REQ-009 |
| 11.1 What ssl-toolbox protects against | ARC-REQ-009 (Business Requirements) |
| 11.2 What ssl-toolbox does NOT protect against | ARC-REQ-009 (Scope, Excluded); CSR-ADR-005 (vault passphrase, unlock lifetime) |
| 11.3 Secret handling rules | ARC-REQ-008 (rules 1-7 are FR-1..FR-7) |
| 11.4 Vendored OpenSSL trust boundary | ARC-ADR-006; ARC-ADR-007; EPV-ADR-104 |
| 12. Design Principles | Principle 1: ARC-ADR-004; 2: ARC-ADR-005; 3: ARC-REQ-008; 4: ARC-ADR-006; 5: ARC-ADR-008; 6: ARC-REQ-007; 7: CSR-SPEC-001; 8: ARC-REQ-003; 9: ARC-SPEC-007; 10: ARC-REQ-010 |
| 13. Known Tradeoffs | ARC-REQ-003 (FR-6: update the tradeoff record in the same PR); one decision per tradeoff below |
| Releases ship the CLI only | ARC-ADR-009; the FIPS paragraph under this heading: ARC-ADR-007 |
| AES-CBC (not GCM) for encrypted keys | CSR-ADR-002 |
| Cipher scan is "locally testable" only | EPV-ADR-101 (cf. EPV-ADR-006) |
| `--legacy` PFX uses deprecated crypto | PFX-ADR-001 |
| SMTP STARTTLS has no version probing or cipher scan | EPV-ADR-102 |
| SQL Server has no version probing or cipher scan | EPV-ADR-103 |
| No certificate chain re-ordering at build time | PFX-ADR-002 |
| Chain validation still uses the system trust store | EPV-ADR-104 |
| `term_days` on Sectigo submission defaults to the longest available | CA-ADR-002 |
| See Also | `docs/README.md` (map of documents); links only, nothing governing |

---

# ssl-toolbox Architecture

Authoritative reference for the design, cryptographic contracts, and operational boundaries of the ssl-toolbox workspace.

> **Spec-first.** This document defines behavior. Tests encode this spec. Code satisfies those tests. If the code disagrees with the spec, fix the spec first, then the test, then the code.

---

## 1. Core Concepts

ssl-toolbox is a cross-platform toolkit for SSL/TLS certificate operations, delivered as a single-binary CLI and a desktop GUI over one shared engine. It generates RSA keys and CSRs, builds and inspects PKCS#12 containers, verifies TLS endpoints over HTTPS/LDAPS/SMTP-STARTTLS/SQL Server, converts between certificate encodings, and optionally submits CSRs to a pluggable Certificate Authority backend.

The workspace is structured around a hard separation of concerns:

| Concern | Crate | Role |
|---|---|---|
| Command-line interface | `ssl-toolbox` | clap subcommands, passphrase entry, terminal rendering |
| Desktop interface | `ssl-toolbox-gui` | Tauri v2 + React front-end |
| Headless orchestration | `ssl-toolbox-ops` | `OpRequest` / `OpResult` executor, workflow memory, settings, audit — the single engine both front-ends drive |
| Cryptographic primitives | `ssl-toolbox-core` | RSA/CSR generation, PFX build/inspect, TLS probing, format conversion, CSR config contracts |
| CA abstraction | `ssl-toolbox-ca` | `CaPlugin` trait, `CertProfile`, `SubmitOptions`, `CollectFormat` |
| Reference CA impl | `ssl-toolbox-ca-sectigo` | Sectigo Certificate Manager plugin, feature-gated |

The `CaPlugin` trait is the single extension seam. Adding a new CA vendor means implementing one trait in a new crate. The core library has no awareness of any CA vendor.

All cryptography runs against a **vendored OpenSSL 0.10** (the `openssl` crate with the `vendored` feature). There is no runtime dependency on a system OpenSSL, a system libcrypto, or a system trust store for operations that build artifacts. Chain validation during TLS verification still loads the platform's default trust paths (see Section 6).

---

## 2. Workspace & Crate Boundaries

The workspace is defined in [`Cargo.toml`](../../Cargo.toml) under `[workspace]`. All six member crates share one `version` and `edition = "2024"` via `[workspace.package]`. Shared dependencies are declared once in `[workspace.dependencies]`.

### 2.1 `ssl-toolbox` (CLI binary)

Entry point: `crates/ssl-toolbox/src/main.rs`.

A thin front-end over `ssl-toolbox-ops`. It parses arguments, collects passphrases, hands one `OpRequest` to the ops crate, and renders the structured result for a terminal. It performs no orchestration of its own.

- `clap` (derive) provides all subcommands. A subcommand is **required**; a bare `ssl-toolbox` prints help.
- `cliclack` is used only for secret entry and the `new-config` wizard — never for navigation. There is no interactive menu, dashboard, or command palette.
- `dotenvy::dotenv()` is called at startup; missing `.env` is non-fatal.
- `crossterm` is used by `display.rs` for terminal-width-aware rendering.

Depends on: `ssl-toolbox-ops`, `ssl-toolbox-core`, `ssl-toolbox-ca`, and `ssl-toolbox-ca-sectigo` (optional, via the `sectigo` feature).

### 2.1a `ssl-toolbox-ops` (headless orchestration)

Entry point: `crates/ssl-toolbox-ops/src/lib.rs`.

Owns everything the toolbox does *between* the crypto primitives in `ssl-toolbox-core` and a user interface. It never prompts, never prints, and never touches a terminal. Every operation is expressed as one `OpRequest` in and one `OpResult` out, with results returned as structured, serde-serializable data.

| Module | Responsibility |
|---|---|
| `ops` | `OpRequest`, `OpOutcome`, `OpResult`, `run` — the single executor every front-end drives, including CA submit/collect/profiles |
| `secret` | `Secret` — passphrase wrapper: zeroizes on drop, refuses `Serialize`, redacts under `Debug` |
| `endpoint` | `EndpointProtocol`, target parsing (`normalize_target`), certificate-chain PEM export |
| `workflow` | `ActionKind`, `JobRecord`, `WorkspaceSnapshot`, profiles, previews, validation steps |
| `settings` | `AppConfig`, `UiState`, `~/.ssl-toolbox/` persistence |
| `audit` | Validation audit entries and run-over-run comparison |

Depends on: `ssl-toolbox-core`, `ssl-toolbox-ca`, `anyhow`, `serde`, `serde_json`, `zeroize`. No `cliclack`, no `crossterm`, no terminal I/O of any kind — this is a compile-enforced boundary, not a convention.

Adding a capability means adding an `OpRequest` variant, which both front-ends then expose. This is what makes the parity contract in §10.6 true by construction rather than by discipline.

### 2.2 `ssl-toolbox-core` (library)

Modules:

| Module | Responsibility |
|---|---|
| `cert_types` | `CertDetails`, `PfxDetails`, `ConfigInputs`, `ConfigSummary`, `SanKind`, `SanName`, `CertValidation`, `CipherInfo`, `TlsCheckResult`, `CertFormat`, `CsrDefaults` — all shared data shapes |
| `key_csr` | `generate_key_and_csr`, `extract_csr_details` |
| `pfx` | `create_pfx`, `create_pfx_legacy`, `create_pfx_legacy_3des`, `extract_pfx_details`, `extract_pfx_bundle_details` |
| `tls` | `perform_tls_handshake`, `probe_tls_versions`, `connect_and_check` |
| `smtp` | `connect_and_check_smtp` |
| `mssql` | `connect_and_check_sql_server` |
| `validation` | `validate_peer_cert` (hostname, expiry, chain) |
| `x509_utils` | `x509_to_cert_details`, `extract_cert_chain_details`, `collect_peer_chain`, `extract_chain_from_ssl` |
| `convert` | `detect_format`, `pem_to_der`, `der_to_pem`, `pem_to_base64`, `format_description` |
| `config` | `generate_conf_from_inputs`, `generate_conf_from_cert_or_csr`, `summarize_conf` |

Depends on: `anyhow`, `openssl` (vendored), `serde`, `serde_json`. No awareness of any CA vendor. No reqwest, no tokio, no async.

### 2.3 `ssl-toolbox-ca` (trait crate)

Single file: `crates/ssl-toolbox-ca/src/lib.rs`. Exports only:

- `trait CaPlugin: Send + Sync`
- `struct CertProfile { id, name, description, terms }`
- `struct SubmitOptions { description, product_code, term_days }`
- `enum CollectFormat { PemCert, PemChain, Pkcs7 }`

Depends on: `anyhow`, `serde`. No HTTP, no JSON, no crypto. This crate is always compiled, regardless of features.

### 2.4 `ssl-toolbox-ca-sectigo` (Sectigo implementation)

Handed a client ID and secret by `ssl-toolbox-ops`; it does not resolve credentials itself. See §9.1.

Implements `CaPlugin` against the Sectigo Certificate Manager REST API. Depends on `reqwest` (blocking, JSON) and `dotenvy`. Compiled only when the `sectigo` feature is enabled on the CLI crate.

### 2.5 Dependency rules

```
ssl-toolbox (CLI) ──┐
                    ├──▶ ssl-toolbox-ops ──▶ ssl-toolbox-core
ssl-toolbox-gui ────┘         │
     (Tauri)                  ├──▶ ssl-toolbox-ca
                              │
                              └──(feature sectigo)──▶ ssl-toolbox-ca-sectigo ──▶ ssl-toolbox-ca
```

- `ssl-toolbox-core` must never depend on `ssl-toolbox-ca` or any vendor crate.
- `ssl-toolbox-ca` must never depend on `ssl-toolbox-core` or any vendor crate.
- Vendor plugin crates depend only on `ssl-toolbox-ca` (plus their HTTP/serde stack).
- `ssl-toolbox-ops` must never depend on a terminal or UI crate (`cliclack`, `crossterm`) or on any front-end crate.
- Front-end crates must never call `ssl-toolbox-core` directly for anything that has an `OpRequest` variant. Bypassing `ops` is how the two front-ends drift apart.
- `ssl-toolbox-ops` is the only crate that wires a CA plugin into the `CaPlugin` trait. Front-ends select the vendor feature; they never construct a plugin.

### 2.6 Feature gate matrix

| Crate | `sectigo` on (default) | `sectigo` off |
|---|---|---|
| `ssl-toolbox` | Full CLI, `ca` subcommand wired to Sectigo | Full CLI, `ca` subcommand returns "No CA plugin compiled. Build with --features sectigo" |
| `ssl-toolbox-gui` | Full GUI, CA screens reach Sectigo | Full GUI, CA screens surface the same "No CA plugin compiled" error |
| `ssl-toolbox-ops` | `ca_plugin` constructs the Sectigo plugin | `ca_plugin` returns the "No CA plugin compiled" error |
| `ssl-toolbox-core` | Always built | Always built |
| `ssl-toolbox-ca` | Always built | Always built |
| `ssl-toolbox-ca-sectigo` | Built | Not built, not linked, no `reqwest` compiled |

Both front-ends re-export the flag onto `ssl-toolbox-ops`, so enabling `sectigo` on either one enables the same plugin in the same place.

`cargo check -p ssl-toolbox --no-default-features` must pass on every commit that lands on `main`.

### 2.7 Declared L0 test seams

Tests are owed to **behaviors**, not to functions, and are written at the highest level that can express the behavior. These are the consumer seams a test may drive and the artifacts it may assert against. A test that reaches below these seams must name why.

| Seam | Drive it by | Assert against |
|---|---|---|
| **Ops executor** | `ssl_toolbox_ops::run(OpRequest)` | The returned `OpOutcome` / `JobRecord`, and files written to disk |
| **CLI** | Invoking the built binary with subcommand + args | Exit status, stdout/stderr text, files written |
| **GUI command layer** | Invoking a `#[tauri::command]` handler directly | Its serialized return value |
| **On-disk artifacts** | Any op that writes | `.key` / `.csr` / `.pfx` / `.cnf` / exported `.pem` — validated with the system `openssl` where available |
| **Persisted state** | Ops that record | `~/.ssl-toolbox/state.json`, `validation-log.jsonl`, `credentials.vault` |
| **Committed fixtures** | Chain-order and parsing behavior | `samples/*.pem` golden files |

**Known seam gap — network-dependent verification.** `OpRequest::VerifyEndpoint` reaches the network through `ssl-toolbox-core`'s `tls`/`smtp`/`ldap` modules, which construct their own sockets. There is no injectable transport, so verification logic — protocol-specific scan suppression, audit-entry construction, LDAP probe error containment — cannot be exercised at L0 without a live server. This is a design finding, not a licence to unit-test around it: closing it means introducing a transport seam in `ssl-toolbox-core`. Until then, that logic is covered only by manual verification against real endpoints.

---

## 3. Configuration Model

Configuration resolves through five ordered layers. **Later layers override earlier layers.**

| # | Source | Scope | Contents |
|---|---|---|---|
| 1 | Compiled defaults | Binary | Empty strings for `CsrDefaults`; `api_base = "https://cert-manager.com"` for `SectigoConfig` |
| 2 | `~/.ssl-toolbox/*.json` | User | `config.json` (CSR defaults), `sectigo.json` (CA plugin settings) |
| 3 | `./.ssl-toolbox/*.json` | Project | Same files as user scope; project values override user values |
| 4 | `~/.ssl-toolbox/credentials.vault` | User | CA client ID and client secret, encrypted. **Secrets only** — no endpoint settings |
| 5 | Environment variables / `.env` | Process | `SCM_CLIENT_ID`, `SCM_CLIENT_SECRET`, `SCM_TOKEN_URL`, `SECTIGO_API_BASE`, `SECTIGO_ORG_ID`, `SECTIGO_PRODUCT_CODE` |
| 6 | CLI flags | Invocation | `--conf`, `--key`, `--out`, `--host`, `--port`, `--no-verify`, `--full-scan`, `--legacy`, etc. |

**Credentials specifically** resolve through two of those layers and no others: environment variables first, then the vault. There is no JSON layer for a credential and no project scope for the vault. Environment stays on top so CI jobs, containers, and jump hosts that already export `SCM_*` keep working untouched; the vault exists because a desktop app launched from Finder or the Start menu inherits no shell environment and previously had no way to authenticate at all.

Resolution order lives in exactly one function, `credentials::resolve_with_source`. Both the resolver used by a CA call and the status a settings screen displays read from it, so what the UI reports and what the network call uses cannot drift apart.

### 3.1 File contracts

**`.ssl-toolbox/config.json`** — CSR defaults consumed by interactive prompts. Schema matches `CsrDefaults` in `ssl-toolbox-core`: `country`, `state`, `locality`, `organization`, `org_unit`, `email`. All fields are optional and default to empty strings. Only non-empty fields overlay the layer below (see `merge_csr_defaults`).

**`.ssl-toolbox/sectigo.json`** — Sectigo plugin settings. Schema matches `SectigoConfig`: `api_base`, `org_id`, `product_code`, `token_url`. `api_base` defaults to `https://cert-manager.com`.

**`~/.ssl-toolbox/credentials.vault`** — The CA client ID and client secret, sealed with `ssl-toolbox-core::vault` (scrypt `N=32768, r=8, p=1` → AES-256-GCM; KDF parameters authenticated as AAD so a downgrade reads as tampering). Written mode `0o600` inside a `0o700` directory. Contains a JSON envelope of base64 fields — inspectable enough to confirm it holds ciphertext, useless without the passphrase.

User scope only, deliberately: a project-scope vault would end up committed to a repository or shared through a working directory.

**Vault passphrase.** The vault is encrypted, so something must hold the key, and on a single-user desktop the only custodian that is not itself a secret-on-disk is the user. A key derived from machine or user identifiers would be recoverable by anyone with the file and this source code — obfuscation labelled as encryption, which is worse than plaintext because it invites misplaced trust. So the passphrase is prompted for and cached for the life of the process: once per app launch in the GUI, once per invocation in the CLI. There is no recovery path if it is lost; the remedy is `ca login` again with the credentials reissued by the CA.

**`.env`** — Secrets only, and now optional rather than required. `SCM_CLIENT_ID` / `SCM_CLIENT_SECRET` override the vault when both are set; setting only one is an error rather than a silent fallthrough, because a half-configured override would otherwise authenticate as a different account than the operator intended. `SCM_TOKEN_URL` is sourced from either env or `sectigo.json`. **Secrets must never appear in any `*.json` file.** Note the CLI loads `.env` via `dotenvy`; the desktop app does not and never could — see the vault rationale above.

**`~/.ssl-toolbox/state.json`** — Private runtime state (recent paths, workflow memory, recent jobs, last menu choice, submitted CA request IDs). Written with mode `0o600`; the enclosing directory is set to `0o700`. Unix-only enforcement; Windows relies on NTFS ACLs inherited from `%USERPROFILE%`.

### 3.2 `init` command

`ssl-toolbox init` creates `./.ssl-toolbox/config.json` and `./.ssl-toolbox/sectigo.json` with template values if they do not already exist. Existing files are never overwritten.

`ssl-toolbox init --global` writes to `~/.ssl-toolbox/` instead. Either invocation returns the list of files actually written.

---

## 4. Key & CSR Generation

Implementation: `ssl-toolbox-core::key_csr`.

### 4.1 Key generation

- Algorithm: **RSA**
- Modulus size: **2048 bits**, hard-coded in `Rsa::generate(2048)`
- Encoding: **PKCS#8 PEM**
- Encryption: **AES-256-CBC** via `private_key_to_pem_pkcs8_passphrase` with `Cipher::aes_256_cbc()`
- Passphrase: required; no unencrypted key path exists in the generation pipeline

Rationale: 2048-bit RSA remains the CA/B Forum baseline and the broadest interoperability target. PKCS#8 + AES-256-CBC is the format produced by `openssl genpkey -aes-256-cbc` and is readable without flags by every current OpenSSL tool and mainstream TLS stack.

### 4.2 CSR generation

`generate_key_and_csr` consumes an OpenSSL-style `.cnf` file and produces a signed CSR:

1. Read `[ req_distinguished_name ]` — map each `KEY = value` to an X.509 Name entry by short name (`C`, `ST`, `L`, `O`, `OU`, `CN`, `emailAddress`) or, as a fallback, by looking up the OID via `Asn1Object::from_str`.
2. Read `[ alt_names ]` — entries whose key starts with `DNS`, `IP`, `email`, or `URI` are added to a `SubjectAlternativeName` extension.
3. Set the CSR public key to the generated RSA key.
4. Sign with **SHA-256**.
5. Write PEM to the CSR path.

Any key outside those prefixes is silently ignored. Subject OIDs that fail to resolve are skipped (never errored) to preserve forward compatibility with custom OIDs in legacy `.cnf` files.

### 4.3 SAN schema

SANs are modelled as `SanName { kind: SanKind, value: String }` — a type and a value, never a delimited string. `SanKind` covers the seven `GeneralName` choices from RFC 5280 §4.2.1.6 that OpenSSL's `subjectAltName` config syntax can express:

| `SanKind` | Key in `.cnf` | RFC 5280 `GeneralName` | Tag |
|---|---|---|---|
| `Dns` | `DNS.N` | `dNSName` | [2] |
| `Ip` | `IP.N` | `iPAddress` (IPv4 or IPv6) | [7] |
| `Email` | `email.N` | `rfc822Name` | [1] |
| `Uri` | `URI.N` | `uniformResourceIdentifier` | [6] |
| `RegisteredId` | `RID.N` | `registeredID` | [8] |
| `OtherName` | `otherName.N` | `otherName` | [0] |
| `DirName` | `dirName.N` | `directoryName` | [4] |

**`x400Address` [3] and `ediPartyName` [5] are deliberately absent.** RFC 5280 defines them, but `openssl.cnf` has no syntax for either, so no config file can carry them. Offering them in a picker would produce a config OpenSSL rejects.

Numbering is **per type**: `DNS.1, DNS.2, IP.1, email.1`. A single shared counter would emit `IP.2` as the first IP address.

`dirName` is the one kind whose config value is a *section reference* rather than an inline string. The writer takes a DN (`CN=Example,O=Example Org`), emits `dirName.N = dirname_N`, and appends the `[ dirname_N ]` section — emitting the reference without defining the section yields a config OpenSSL refuses to load. The reader resolves the reference back to the DN it holds, and warns when the referenced section is missing.

**Write-time validation.** `generate_conf_from_inputs` rejects, before writing anything, an `Ip` that does not parse as `IpAddr`, a `RegisteredId` that is not a dotted OID, and an `OtherName` lacking the `OID;type:value` form. Left to OpenSSL these surface at CSR time as errors that name no field.

When re-extracting SANs from a parsed cert/CSR (`extract_sans`, `extract_csr_details`, `extract_sans_into`), IPv4 and IPv6 SANs are both rendered via `std::net::IpAddr` formatting — no raw byte dumps. **Extraction reaches only DNS/IP/email/URI**: the `openssl` crate's `GeneralName` exposes accessors for those four alone, so a cert carrying an `otherName` contributes nothing to a derived config. That is a binding limitation, not a modelling choice.

**Comment syntax.** OpenSSL config comments start with `#` only. `;` is *not* a comment marker (that is Windows INI convention) and treating it as one truncates `otherName.N = OID;UTF8:value` at the OID.

### 4.4 `.cnf` round-trip contract

`config::generate_conf_from_cert_or_csr(input, output, is_csr)` extracts the subject and SAN list from an existing PEM or DER artifact and writes a minimal `.cnf` file containing:

- `[ req ]` (empty stanza for round-trip)
- `[ req_distinguished_name ]` — subject fields by short name
- `[ v3_req ]` + `[ alt_names ]` if any SANs were present

The written file is *not* expected to be byte-identical to an input `.cnf`; it is a valid OpenSSL config that will regenerate a CSR with the same subject and SANs.

`config::generate_conf_from_inputs(inputs, path)` writes a fully-featured `.cnf` with `default_md = sha256`, `prompt = no`, `basicConstraints = CA:FALSE`, `keyUsage = critical, digitalSignature, keyEncipherment`, an `extendedKeyUsage` driven by `ConfigInputs`, and a `subjectKeyIdentifier = hash`. The CN is always inserted as `DNS.1` in `[ alt_names ]` to prevent CN-only leaf certs.

### 4.5 Viewing and editing an existing `.cnf`

`OpRequest::LoadConfig` / `OpRequest::SaveConfig` (CLI: `view-config`, `save-config`; GUI: **Create → Edit config**) open a config someone else wrote.

**The file text is the source of truth.** `LoadConfig` returns the file byte-for-byte and `SaveConfig` writes the submitted text byte-for-byte. Neither passes through `generate_conf_from_inputs`.

This is a deliberate asymmetry with §4.4. `ConfigInputs` is a *complete* description of a config this tool generates; a real config additionally carries comments, `req_extensions` stanzas, custom OID sections, and hand-tuning that `ConfigInputs` cannot express. Round-tripping an existing file through the 11 fields of `ConfigInputs` would silently discard all of it, so the editor never regenerates — it edits.

#### Configuration file grammar

`summarize_conf` implements the OpenSSL configuration format as defined by OpenSSL's `config(5)`. **This format is not an RFC** — RFC 5280 governs certificate and SAN *semantics* (§4.3), while the file syntax is OpenSSL's own. The parser is a tokenizer, not a line splitter, because every construct below defeats splitting:

| Construct | Behaviour |
|---|---|
| **Default section** | Entries above the first `[section]` belong to the unnamed default section, and are the fallback for unqualified `$name` lookups. Shown as `(default)`. |
| **Comments** | `#` to end of line, **only outside quotes**. `;` is not a comment (that is Windows INI convention) and treating it as one truncates `otherName.N = OID;UTF8:value`. |
| **Double quotes** | Preserve whitespace; escapes and `$` expansion still apply. |
| **Single quotes** | Literal — no escapes, no expansion. The only way to write a literal `$`. |
| **Escapes** | `\` escapes the next character; `\n`, `\r`, `\t`, `\b` are recognised. An escaped character is always significant, whitespace included. |
| **Line continuation** | A trailing unescaped `\` joins the next physical line. `\\` at end of line does not. |
| **Variable expansion** | `$name`, `${name}`, `$section::name`, `${section::name}`. Unbraced names are alphanumerics, `_`, and `::` — `.` terminates, or `$host.$domain` would read the name as `host.`. Expansion happens as the file is read, so only already-defined entries resolve, matching OpenSSL. An undefined reference is left literal and warned about. |
| **`$ENV::name`** | Reads the process environment. Unset expands to empty, with a warning. |
| **`.include`** | Followed, resolved relative to the directory of the file being read (nested includes resolve relative to their own file). Depth capped at 8 against include cycles. An unreadable include is warned about, never silent. |
| **`.pragma`** | Consumed as a directive so it cannot appear as data, and reported — this reader does not apply pragmas, so one that changes parsing means the panel may differ from what OpenSSL sees. |

Whitespace around a value is insignificant *unless* it came from inside quotes or from an escape.

`config::summarize_conf(text, base_dir) -> ConfigSummary` is therefore a **read-only** reading of the text, used to describe the file, never to rewrite it. `base_dir` is where relative `.include` paths resolve from; `None` disables includes. Its contract:

- Every field is `Option`, because someone else wrote the file and any field may be absent.
- Section names are **followed, not assumed**: `[req] distinguished_name` and `subjectAltName = @…` may point at any section, and a config naming its DN section `[dn]` is valid OpenSSL. Conventional names (`req_distinguished_name`, `alt_names`) are the fallback only.
- **DN attribute names are accepted in every spelling OpenSSL accepts.** Short and long forms are equivalent (`CN` / `commonName`, `O` / `organizationName`, `ST` / `stateOrProvinceName`, …), matched case-insensitively. Reading only the short form reports an empty subject for a config that fully specifies one — and `openssl req` itself writes the long form.
- An **`N.` ordering prefix** (`0.organizationName`, `1.organizationName`) is syntax, not part of the attribute name. Both values belong to the subject, so both are reported, joined with `, `. A repeat of the *same* raw key is an override: last one wins.
- Repeated keys resolve **last-wins**, matching OpenSSL.
- Every SAN type in §4.3 is read into `ConfigSummary::sans` with its `SanKind`. A key in the SAN section that is *not* a recognised type — `DSN.1`, a plausible typo for `DNS.1` — contributes nothing to the certificate, so it is reported as a warning rather than dropped.
- `sections` lists every section header in file order, including ones the tool does not interpret, so the operator can see what is being preserved rather than trusting that the panel shows everything.
- It never fails. An unparseable config still returns a summary with warnings, because a file the tool cannot read is still a file it must let you open and fix.

Warnings are advisory and never block a save: an unmodelled section is present; no CN; **CN absent from the SAN list** (current TLS clients match SANs only, so such a config yields a cert that fails hostname verification for the very name the operator typed); no SAN section.

**Save safety.** `SaveConfig` copies the outgoing contents to `<path>.bak` *before* writing, and reports that path in `OpOutcome::ConfigSaved.backup`. Order matters: backing up after the write produces a `.bak` byte-identical to the new file — a backup that cannot restore anything. A failed backup aborts the save rather than proceeding. Saving a path that does not exist yet creates no `.bak`.

---

## 5. PFX / PKCS12

Implementation: `ssl-toolbox-core::pfx`.

### 5.1 Profiles

| Profile | Key encryption | Cert encryption | MAC digest | Entry point |
|---|---|---|---|---|
| Modern | OpenSSL 3.x default (AES-256-CBC / PBES2) | OpenSSL 3.x default | SHA-256 | `create_pfx` |
| Legacy | `PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC` | `PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC` | SHA-1 | `create_pfx_legacy`, `create_pfx_legacy_3des` |

The modern profile is produced by `Pkcs12::builder().build2(pfx_password)` without overriding `key_algorithm` / `cert_algorithm` / `mac_md`, which yields OpenSSL's secure default (AES-256-SHA256, aka "AES-256-CBC with SHA-256 MAC").

The legacy profile is selected by `--legacy` on `pfx` or by the dedicated `pfx-legacy` subcommand. It exists exclusively for interop with pre-2019 Windows Server, Java 8, and certain hardware appliances that cannot read modern PFX.

### 5.2 Input handling

- Private key input: PEM, either unencrypted or encrypted. If parsing unencrypted fails, a passphrase is required; a missing passphrase on an encrypted key returns `"Private key is encrypted but no password was provided"`.
- Certificate input: PEM. `X509::stack_from_pem` is used so that concatenated PEM bundles are handled as chains. If multiple certs are present, the **last** cert in the file is treated as the leaf and all prior certs become the CA chain; the `--chain` argument is ignored in that case.
- Chain input: optional separate PEM file, used only when the cert file contains exactly one certificate.

### 5.3 Modern ↔ legacy conversion

`create_pfx_legacy_3des(input_pfx_bytes, input_password, output_file, output_password)` parses an existing PFX, extracts the private key and leaf cert (plus any CA chain), and rebuilds a fresh PKCS#12 container under the legacy profile. It requires a non-empty `pkey` in the input; a chain-only PFX (no private key) is a hard error.

The reverse direction (legacy → modern) is not a dedicated operation; re-running `pfx` with the unpacked key and cert produces a modern PFX.

### 5.4 Viewer output contract

`view-pfx` (powered by `extract_pfx_bundle_details`) must report, for each cert in the bundle:

- Common Name
- Subject Alternative Names (DNS, IP, Email, URI)
- Not-before / not-after
- Issuer CN (or Organization if no CN)
- Signature algorithm
- Public key bits
- Serial number (hex)
- SHA-1 and SHA-256 fingerprints (colon-delimited)

Plus a `PrivateKeySummary` block containing `present`, `algorithm` (`RSA`/`DSA`/`DH`/`EC`/`Unknown`), `key_size_bits`, `security_bits`, and `matches_leaf_certificate` (determined by comparing the PFX private key's public part against the leaf cert's public key).

An empty cert list is a hard error (`"No certificates found in PFX file"`). A PFX with no private key is permitted; `present` is set to `false`.

---

## 6. TLS Verification

Implementation: `ssl-toolbox-core::tls` (HTTPS/LDAPS), `ssl-toolbox-core::smtp` (SMTP STARTTLS), and `ssl-toolbox-core::mssql` (SQL Server).

### 6.1 Probe contracts

| Command | Default port | Transport | Upgrade |
|---|---|---|---|
| `verify-https` | 443 | Direct TLS | — |
| `verify-ldaps` | 636 | Direct TLS | Optional anonymous or authenticated RootDSE base search over the selected LDAPS port (636 by default) |
| `verify-smtp` | 587 | Plaintext SMTP → STARTTLS | EHLO → STARTTLS → TLS handshake |
| `verify-sql-server` | 1433 | TDS PRELOGIN → TLS | Requests encryption in TDS PRELOGIN, then inspects the presented TLS certificate |

All probes use a **10-second TCP connect timeout** and **10-second read/write timeouts**.

### 6.2 Report fields

Every verification populates a `TlsCheckResult` with:

- `host`, `port`
- `cipher: CipherInfo` — negotiated cipher's standard name (falling back to OpenSSL internal name), secret bits, and TLS version string
- `cert_chain: Vec<CertDetails>` — leaf-first path order reconstructed from issuer relationships (signature verification, then OpenSSL name/key-identifier matching, then subject/issuer DN equality — not wire order), deduplicated by DER
- `chain_sent_out_of_order: bool` — true when the server's presented certificate order differed from the reconstructed path (a misconfiguration that can break strict, non-path-building TLS clients); surfaced as a warning in display output
- `cert_chain_pem: Vec<String>` — the same returned certificates encoded as PEM, used by `--export-certs`
- `version_support: Vec<TlsVersionProbeResult>` — per-protocol handshake result for TLS 1.0, 1.1, 1.2, 1.3 (empty for SMTP and SQL Server; see 6.4)
- `cipher_scan: Vec<TlsCipherScanResult>` — populated only when `--full-scan` is passed
- `validation: Option<CertValidation>` — populated only when verification is enabled

`CertValidation` covers three independent checks:

| Check | Pass condition |
|---|---|
| `hostname_match` | RFC 6125 — SAN DNS entries match first (case-insensitive, wildcards restricted to a single label via `*.domain.tld`). CN fallback only fires if no `dNSName` SAN exists on the cert. |
| `expiry_check` | `not_before ≤ now ≤ not_after` |
| `chain_valid` | Chain verifies against the system default trust store (`X509StoreBuilder::set_default_paths`) |

### 6.3 Full-scan model

When `--full-scan` is passed to `verify-https` or `verify-ldaps`, the tool runs protocol-pinned handshakes for each locally testable cipher suite, per protocol version:

- TLS 1.0 / TLS 1.1: 11 named ciphers (ECDHE/DHE + RSA/DSA + AES-128/256 + DES-CBC3)
- TLS 1.2: 26 named ciphers (GCM + CBC + CHACHA20-POLY1305)
- TLS 1.3: 5 named ciphers (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`, `TLS_AES_128_CCM_SHA256`, `TLS_AES_128_CCM_8_SHA256`)

A cipher is **locally testable** when the vendored OpenSSL accepts it via `set_cipher_list` (non-1.3) or `set_ciphersuites` (1.3). The report's `tested_cipher_count` reflects the locally testable subset for each protocol — *not* the superset. A cipher that the vendored build cannot load (e.g., EXPORT/NULL suites) is silently skipped; there is no attempt to reach suites unavailable locally.

Ciphers on protocols the server rejected in the version probe are not tested. A server that refuses TLS 1.0 will report an empty `supported_ciphers` for TLS 1.0, not one failure per cipher.

### 6.4 SMTP STARTTLS

`connect_and_check_smtp`:

1. Opens TCP to `host:port`.
2. Reads the `220` greeting (multi-line aware — reads until the fourth byte of a line is a space).
3. Sends `EHLO ssl-toolbox\r\n`; requires a `250` response that advertises `STARTTLS`.
4. Sends `STARTTLS\r\n`; requires a `220` response.
5. Upgrades the socket to TLS using default `SslConnector::builder(SslMethod::tls())`. Verification is always disabled during the handshake; chain/hostname/expiry are re-evaluated afterwards via `validate_peer_cert` when the caller passes `verify = true`.

SMTP does **not** populate `version_support` or `cipher_scan`. Reconnecting for each protocol version would require redoing the SMTP preamble every time; that cost is not amortised until demand appears.

### 6.5 SQL Server

`connect_and_check_sql_server` first attempts the direct TLS form used by SQL Server 2022 TDS 8.0 strict mode. For compatible TDS 7.x endpoints, it reconnects, sends a PRELOGIN message with `ENCRYPT_ON`, requires the server to negotiate encryption, and carries the TLS handshake in TDS `0x12` packets. The check does not authenticate or send a LOGIN7 message.

SQL Server does **not** populate `version_support` or `cipher_scan`: each extra TLS handshake requires a separate TDS negotiation and the default check must not send a database login.

### 6.6 `--no-verify` semantics

`--no-verify` disables **chain validation only**. Hostname match, expiry, negotiated cipher, version probing, and chain extraction are all still performed and reported. The `validation` field is set to `None` when `--no-verify` is passed; otherwise it contains all three sub-checks.

---

## 7. Format Tools

Implementation: `ssl-toolbox-core::convert`.

### 7.1 Convert matrix

| From → To | PEM | DER | Base64 (raw) |
|---|---|---|---|
| PEM | — | `pem_to_der` | `pem_to_base64` (76-char wrap) |
| DER | `der_to_pem` | — | *(use DER → PEM → Base64)* |
| Base64 | *(use Base64 → DER manually)* | *(decode Base64)* | — |

The `convert` subcommand accepts `--format pem|der|base64`. All conversions operate on X.509 certificates; PKCS#12 and PKCS#7 are inspected by `identify` but not converted by `convert`.

### 7.2 Auto-detect algorithm

`detect_format` inspects the payload in this order:

1. PKCS#7 PEM markers (`-----BEGIN PKCS7-----` or `-----BEGIN CMS-----`) → `Pkcs7`
2. Any other `-----BEGIN ` marker → `Pem`
3. PKCS#7 DER OID `1.2.840.113549.1.7.2` found in the first 30 bytes → `Pkcs7`
4. `Pkcs12::from_der` succeeds → `Pkcs12`
5. `X509::from_der` succeeds → `Der`
6. Body is ASCII-safe base64 alphabet with no `-----` markers and decodes successfully → `Base64`
7. Otherwise → `Unknown`

Ordering matters: PKCS#7 PEM must be detected **before** generic PEM so that `-----BEGIN PKCS7-----` does not fall through to the X.509 PEM branch. This ordering is locked by unit tests in the `convert` module.

---

## 8. CA Plugin Trait

Defined in `ssl-toolbox-ca/src/lib.rs`.

```rust
pub trait CaPlugin: Send + Sync {
    fn name(&self) -> &str;
    fn list_profiles(&self, debug: bool) -> Result<Vec<CertProfile>>;
    fn submit_csr(&self, csr_pem: &str, options: &SubmitOptions, debug: bool) -> Result<String>;
    fn collect_cert(&self, request_id: &str, format: CollectFormat, debug: bool) -> Result<String>;
}
```

### 8.1 Contract

| Method | Input | Output | Error surface |
|---|---|---|---|
| `name()` | — | Human-readable plugin name | Infallible |
| `list_profiles(debug)` | debug flag | Vector of `CertProfile` | `anyhow::Result` — network, auth, parse errors |
| `submit_csr(csr_pem, options, debug)` | PEM CSR, options, debug flag | CA-assigned request/order ID as `String` | `anyhow::Result` — submission failure or missing ID |
| `collect_cert(request_id, format, debug)` | ID from `submit_csr`, target format | Certificate payload as `String` (PEM or base64 PKCS#7) | `anyhow::Result` — not-ready, auth, format errors |

### 8.2 Shared types

```rust
pub struct CertProfile { id: String, name: String, description: Option<String>, terms: Vec<i32> }
pub struct SubmitOptions { description: Option<String>, product_code: Option<String>, term_days: Option<i32> }
pub enum CollectFormat { PemCert, PemChain, Pkcs7 }
```

- `CertProfile::id` is an opaque string — any CA may use numeric IDs, GUIDs, or slugs.
- `CertProfile::terms` is the list of validity lengths in **days** the CA offers for that profile.
- `SubmitOptions::product_code` matches a `CertProfile::id`. If `None`, the plugin may pick a vendor default.
- `SubmitOptions::term_days` must be one of the profile's supported terms, or `None` to let the plugin pick (typically the longest available).

### 8.3 Adding a new plugin

1. Create a new crate `ssl-toolbox-ca-<vendor>` that depends on `ssl-toolbox-ca`.
2. Define a config struct (`Serialize + Deserialize + Default`) — mirror `SectigoConfig`'s shape.
3. Define a plugin struct and implement `CaPlugin` for it. Keep `Send + Sync`.
4. Provide a `configure_with_config(&Config, debug) -> Result<Box<dyn CaPlugin>>` constructor that reads any required secrets from environment variables (never from the JSON config).
5. Add a feature flag `<vendor>` on **`ssl-toolbox-ops`**, gate the dependency behind `dep:ssl-toolbox-ca-<vendor>`, and wire `ops::ca_plugin` behind `#[cfg(feature = "<vendor>")]`. Front-end crates re-export the flag (`sectigo = ["ssl-toolbox-ops/sectigo", …]`) but never construct a plugin themselves — wiring it in a front-end would give that front-end a CA the other one lacks.
6. Update this document and `CHANGELOG.md`.

---

## 9. Sectigo Integration

Implementation: `ssl-toolbox-ca-sectigo/src/lib.rs`.

### 9.1 Authentication

OAuth 2.0 **client credentials** grant, `application/x-www-form-urlencoded`:

```
POST <token_url>
grant_type=client_credentials
client_id=<resolved client id>
client_secret=<resolved client secret>
```

Response: `{ "access_token": "..." }`. The token is fetched fresh on every API call — there is no in-memory cache. Tokens never reach logs or error output; only `client_id.len()` and the token URL appear under `--debug`.

`ssl-toolbox-ca-sectigo` does **not** read the environment for credentials. It is handed a client ID and secret and uses them; deciding where those come from is orchestration policy and lives in `ssl-toolbox-ops::credentials` (§2.5). That boundary is what lets the credential source change — `.env` yesterday, an encrypted vault today — without the vendor client knowing.

`CaPlugin::test_auth` fetches a token and stops there. A settings screen needs to answer "are these credentials right?" without a side effect at the CA, and listing profiles cannot answer it cleanly: that call also requires a valid organisation ID, so a wrong org ID would present as a credential failure and send the operator editing the wrong field.

### 9.2 Configuration sources

| Setting | Env variable | JSON key | Required |
|---|---|---|---|
| API base URL | `SECTIGO_API_BASE` | `api_base` | No (defaults to `https://cert-manager.com`) |
| Organisation ID | `SECTIGO_ORG_ID` | `org_id` | Yes for submit/list |
| Default product code | `SECTIGO_PRODUCT_CODE` | `product_code` | No |
| Token URL | `SCM_TOKEN_URL` | `token_url` | Yes |
| Client ID | `SCM_CLIENT_ID` | **never** — vault | Yes |
| Client secret | `SCM_CLIENT_SECRET` | **never** — vault | Yes |

Environment variables override JSON, and override the vault. Plugin construction aborts when credentials resolve to nothing, with an error that distinguishes the three cases an operator can act on differently: no credentials configured, a vault present but locked, and a half-set environment override. Missing token URL (neither env nor JSON) also aborts.

### 9.3 Endpoints

| Operation | Method | Path | Auth | Notes |
|---|---|---|---|---|
| List profiles | `GET` | `/api/ssl/v2/types?organizationId=<org_id>` | Bearer | Returns array of `{id, name, description?, terms[], keyTypes?, useSecondaryOrgName}` |
| Submit CSR | `POST` | `/api/ssl/v1/enroll` | Bearer | JSON body: `{certType, csr (stripped), orgId, term}`. Response: `{sslId: i64}` |
| Attach description | `PUT` | `/api/ssl/v1` | Bearer | JSON body: `{sslId, comments}`. Failure is warned, not fatal |
| Collect | `GET` | `/api/ssl/v1/collect/<id>?format=<fmt>` | Bearer | Format token per table below |
| Search | `GET` | `/api/ssl/v1?commonName=&subjectAlternativeName=&serialNumber=&status=&sslTypeId=&orgId=&size=&position=` | Bearer | Returns lean rows: `{sslId, commonName, subjectAlternativeNames?, serialNumber}` |
| Certificate details | `GET` | `/api/ssl/v1/<sslId>` | Bearer | Full record: status, expiry, `certType`, term, requester, comments |

All HTTP requests disable automatic redirects (`reqwest::redirect::Policy::none()`) to prevent silent base-URL drift.

### 9.4 Collection format mapping

`CollectFormat` names artifacts by content; each plugin maps them to its vendor's
token. Sectigo's tokens are not guessable from their names — `x509CO` is
*certificate only* despite reading like a chain, and `x509IOR` reverses
`x509IO` — so the mapping is pinned by a test in `ssl-toolbox-ca-sectigo`.

| `CollectFormat` | CLI / IPC token | Sectigo `format` | Console wording |
|---|---|---|---|
| `CertificateOnlyPem` | `cert` | `pemco` | Certificate only, PEM encoded |
| `CertificateIssuerAfterPem` | `cert-issuer-after` | `pemia` | Certificate (w/ issuer after), PEM encoded |
| `CertificateChainPem` | `chain` | `pem` | Certificate (w/ chain), PEM encoded |
| `Pkcs7Der` | `pkcs7` | `bin` | PKCS#7 |
| `Pkcs7Pem` | `pkcs7-pem` | `base64` | PKCS#7, PEM encoded |
| `IntermediatesRootPem` | `intermediates` | `x509IO` | Intermediate(s)/Root only, PEM encoded |
| `RootIntermediatesPem` | `root-first` | `x509IOR` | Root/Intermediate(s) only, PEM encoded |

Sectigo also documents `x509` and `x509CO`; neither appears in the console's
Retrieve menu, so neither is exposed here.

**Collection returns `Vec<u8>`, not `String`.** `Pkcs7Der` is binary. Decoding it
as UTF-8 replaces every invalid byte with U+FFFD and writes a file that no longer
parses — a corruption with no error attached to it. `CollectFormat::is_binary`
marks the one format this applies to.

**Historical defect.** Before this mapping existed, `chain` requested `x509CO`
(certificate only) and `pkcs7` requested the literal string `pkcs7`, which
Sectigo does not accept. Chain downloads silently produced bare leaves.

### 9.5 Term selection

`submit_csr` fetches the profile list, finds the profile whose ID matches `options.product_code` (or the configured default), and selects a term:

- If `options.term_days` is `Some(t)`, that value is sent as-is.
- Otherwise, the **largest** value in `profile.terms` is selected.

A missing profile or an empty `terms` list is a hard error.

### 9.6 CSR formatting

The CSR PEM passed to `submit_csr` has its `-----BEGIN`/`-----END` lines stripped and all body lines concatenated into a single base64 blob before being placed in the JSON payload. This matches the Sectigo API contract (`csr` is a plain base64 string, not PEM).

### 9.7 Error surface and retries

There is **no automatic retry**. Any non-2xx response returns an `anyhow::Error` with status and body text (status and body are also printed on submit errors; body is only printed on list/collect errors when `--debug` is set). Bearer token 401s propagate as errors — the caller re-runs the command to get a fresh token.

---

### 9.8 Search and pagination

The list endpoint returns identifiers only — no status, no expiry — so a raw
search result cannot answer "is this the live certificate?", which is the
question a search is asked. `CertificateFilter::include_dates` (on by default)
fills status and both dates in per row via `certificate_details`, in batches of
`ENRICH_CONCURRENCY`, skipping any row whose fields the list already supplied.
A row whose lookup fails is left partly blank rather than failing the search.

That costs one extra request per result, which is why it is a flag and why the
page size is the operator's lever over it. Opening a row still fetches the full
record for the fields the summary does not carry.

Pagination is `size` + `position`, capped at 200 by the plugin because the API
rejects a larger page rather than truncating one. No total count is returned, so
"there may be more" is inferred from a full page and reported as a maybe, never
as a fact.

`sslId` doubles as the collect identifier, which is what lets a search result
flow directly into `collect_cert` without the operator transcribing anything.

**Token reuse and timeouts.** A bearer token is cached for `TOKEN_LIFETIME`
(4 minutes) so a burst of calls costs one authentication rather than one per
request; `test_auth` deliberately bypasses the cache, since answering "do these
credentials work?" with a cached answer would defeat it. Every CA request carries
`REQUEST_TIMEOUT` (30s), satisfying §12.10 — before this, CA calls were the one
place in the toolbox with no timeout at all.

**Verification status.** Response parsing is pinned to committed fixtures in
`crates/ssl-toolbox-ca-sectigo/tests/fixtures/`. The request shape has been
exercised against a live tenant.

---

## 10. Workflow Memory & Persistent State

Implementation: `ssl-toolbox-ops/src/workflow.rs`, `ssl-toolbox-ops/src/settings.rs`.

> **Removed in 2.1:** the `cliclack` interactive menu, dashboard, and command palette. Navigation is now the GUI's job; the CLI is subcommand-only. The workflow model below survives because it is front-end agnostic — it records what the user has been working on so any front-end can pre-fill and suggest. The `PaletteEntry` search model is retained for the GUI's command palette.

### 10.1 Palette model

Each action is described by a `PaletteEntry` with:

- `action` (integer used for routing)
- `alias` (short string for command-palette search, e.g. `g`, `pfx`, `legacy`)
- `title` (human label)
- `description` (one-line explanation)
- `keywords` (search synonyms)

A built-in command palette (`search_palette`) ranks entries by alias equality (120) > title equality (115) > prefix (100/95) > keyword match (90/80) > title substring (70) > description substring (60) > subsequence (40/35). Exact matches always beat substring matches; ties break on title alphabetically.

### 10.2 Persistent state

Serialized to `~/.ssl-toolbox/state.json`:

```rust
struct UiState {
    recent_paths: BTreeMap<String, String>,
    last_menu_choice: String,
    workflow: WorkflowMemory,
    recent_jobs: Vec<JobRecord>,
}
```

`WorkflowMemory` holds the currently-active artifacts (config, key, csr, cert, chain, pfx, legacy_pfx) and endpoint hosts (https_host, ldaps_host, smtp_host, sql_server_host) along with the **active profile**. Both front-ends pre-fill from `WorkflowMemory` and from the last-used value in `recent_paths`.

### 10.3 Active profile

A profile is a named configuration bundle for a specific cert subject (the value of `workflow.active_profile`). Selecting a profile scopes prompts to that profile's recent artifacts. Profile names are free-form strings; there is no registry of profile names outside what has been stored in state.

### 10.3a Submitted CA requests

A request ID is the only handle on an in-flight certificate order, it is long,
and it arrives at the moment an operator is least likely to be writing things
down. `UiState.ca_requests` keeps the last 50 submissions — ID, subject CN,
description, profile, CSR path, timestamp — newest first, so the collect step can
offer them back rather than sending the user to the CA console.

Recording happens in `ssl-toolbox-ops`, not in a front-end, which is why an ID
submitted from the desktop app is visible to `ssl-toolbox ca requests` and vice
versa. Re-submitting a CSR after a CA-side error can return an ID already on the
list; `push_ca_request` refreshes that entry in place rather than duplicating it.

A persistence failure is swallowed: the order exists at the CA whether or not the
note about it was written, and turning bookkeeping into a submission failure
would invite a duplicate submission.

**Known seam gap.** The recording path runs only after a successful CA
submission, so it cannot be exercised at L0 without a live CA. The read path
(`CaListRequests`) and the list's ordering, dedup, and truncation rules are
covered; the write itself is not.

### 10.4 Recent jobs

Every successful action appends a `JobRecord` to `recent_jobs`:

```rust
struct JobRecord {
    kind: ActionKind,
    summary: String,
    inputs: BTreeMap<String, String>,
    outputs: BTreeMap<String, String>,
    replay_data: BTreeMap<String, String>,
    profile: Option<String>,
    timestamp_secs: u64,
}
```

The list is capped at **20 most-recent entries** (`push_recent_job` inserts at index 0 then truncates to 20). Re-applying a job's inputs/outputs through `apply_job_to_workflow` restores the artifact map. `replay_data` carries action-specific parameters (key size, EKU, etc.) that the menu can use to pre-fill a rerun.

### 10.5 Workspace scanning

`WorkspaceSnapshot::scan(root)` walks up to 4 directory levels below `root`, skipping `.git`, `target`, `.ssl-toolbox`, `.claude`, and `node_modules`, and classifies files by extension and filename:

| Extension | `ArtifactKind` |
|---|---|
| `.cnf` / `.conf` | `Config` |
| `.key` | `Key` |
| `.csr` | `Csr` |
| `.crt` / `.cer` | `Cert` (or `Chain` if name contains `chain`) |
| `.pem` | `Key` / `Csr` / `Cert` depending on filename suffix |
| `.pfx` / `.p12` | `Pfx` (or `LegacyPfx` if name contains `legacy`) |
| `.p7b` / `.p7c` (with `chain` in name) | `Chain` |

The scan is capped at **200 files**. The detected workflow is the family (by file stem) with the highest score, with a bonus for having both a cert and a key.

### 10.6 Front-end parity

Every capability is an `OpRequest` variant in `ssl-toolbox-ops`. Both the CLI and the GUI reach it through `ssl_toolbox_ops::run` and nothing else. Neither front-end may unlock capability the other lacks, and neither may call `ssl-toolbox-core` directly for anything an `OpRequest` variant covers.

Front-ends differ only in two respects, both deliberate:

- **Secret collection** — the CLI prompts on the terminal, the GUI collects in the webview. Both hand a `Secret` to ops.
- **Input supply** — `InputSource` lets an inspection take a file path or pasted text. The GUI offers both, since a certificate as often arrives in a ticket as in a file; the CLI stays path-only, because a shell already has `<` and a competing flag would be the worse answer.
- **Rendering** — the CLI renders ANSI text via `display.rs`, the GUI renders React components. Ops returns structured data to both.

---

## 11. Threat Model

### 11.1 What ssl-toolbox protects against

| Threat | Mitigation |
|---|---|
| CSR subject typos | Interactive prompts validate format; extracted config preserves subject from existing certs |
| Wrong format shipped to a CA or system | `identify` command auto-detects PEM/DER/Base64/PKCS#7/PKCS#12 |
| Weak key crypto by default | RSA-2048 + AES-256-CBC PKCS#8 hard-coded; no option for < 2048-bit |
| Weak PFX crypto by default | Modern profile (AES-256 + SHA-256 MAC) is default; legacy is opt-in only |
| MITM on verification | Chain validation against system trust store by default; `--no-verify` is explicit and documented |
| Hostname mismatch going unnoticed | SAN check follows RFC 6125; CN fallback only when no SAN DNS entries exist |
| Expired cert deployed unnoticed | `expiry_check` runs on every verify by default |
| Weak ciphers deployed unnoticed | `--full-scan` enumerates negotiable ciphers per protocol |
| Token/password leaked to disk | Secrets live in an encrypted vault (scrypt + AES-256-GCM), `.env`, or env vars; never written to `*.json`; state and vault files are mode `0o600` |
| CA credential readable in a disk backup or synced home directory | The vault is encrypted at rest under a user passphrase; a copied file yields ciphertext |
| Settings screen reporting a different identity than the one used | `resolve` and `status` share one resolution function, so displayed source and actual source cannot disagree |

### 11.2 What ssl-toolbox does NOT protect against

- **Compromised host.** A root/administrator on the running host can read private keys, `.env`, state.json, and memory directly. Disk-level encryption and OS user isolation are the owner's responsibility. The credential vault is no exception: once unlocked, the plaintext credentials live in process memory for the rest of that process's life, and anything that can read the process can read them.
- **A forgotten vault passphrase.** There is no escrow, recovery key, or backdoor by design. The remedy is to reissue the credentials at the CA and run `ca login` again.
- **An unlocked vault on an unattended desktop.** Unlocking lasts for the life of the process, not for a timeout. `ca lock` / the Lock button drop it early; nothing does so automatically.
- **Malicious system libc / loader.** The vendored OpenSSL mitigates system-OpenSSL tampering but not libc, dynamic loader, or ptrace attacks.
- **Key exfiltration via side channels.** No constant-time guarantees are made beyond what OpenSSL provides.
- **Malicious input CSR / cert that exploits OpenSSL parsing.** The tool is only as safe as the vendored OpenSSL version it is built against.
- **Sectigo account compromise.** If `SCM_CLIENT_SECRET` is stolen, the attacker can issue/collect certs under that account. Credential rotation is out of scope.
- **Stolen PFX files.** PFX passphrase strength is the user's responsibility; the tool does not enforce a minimum.

### 11.3 Secret handling rules

1. Secrets (`SCM_CLIENT_ID`, `SCM_CLIENT_SECRET`, key passphrases, PFX passphrases) must never be printed to stdout or stderr, including under `--debug`.
2. Secrets must never be written to JSON configuration files. The CA plugin config file is for non-secret operational parameters only. The credential vault is a separate file, is not a configuration file, and holds ciphertext — endpoint settings and credentials travel through two distinct code paths precisely so no future "save everything" handler can merge them.
3. Passphrases entered at interactive prompts are masked (`cliclack::password`).
4. On Unix, state files containing recent paths and workflow memory are written with mode `0o600` inside a `0o700` directory.
5. Error messages about missing secrets must name the env variable, never its expected value.
6. The client ID is a secret for display purposes. Only its length crosses a front-end boundary — `CredentialStatus` carries `client_id_length` and deliberately has no field for the value, so no UI can render it and no log line can capture it.
7. A vault write is atomic in effect: sealing happens before the file is touched, and the serialized plaintext buffer is zeroized whether sealing succeeded or failed.

### 11.4 Vendored OpenSSL trust boundary

ssl-toolbox bundles a statically-linked OpenSSL via the `openssl` crate's `vendored` feature. This means:

- A system OpenSSL CVE does not affect the binary until rebuilt.
- Conversely, a vendored OpenSSL CVE requires a new ssl-toolbox release; users cannot patch it by upgrading their system package.
- **FIPS 140 mode is not supported.** The vendored build does not compile the FIPS provider, and ssl-toolbox exposes no API to select it. Environments requiring FIPS must use a platform-native tool.
- The trust store used for chain validation still comes from the system (`X509_DEFAULT_CERT_DIR` / `X509_DEFAULT_CERT_FILE` resolved by `X509StoreBuilder::set_default_paths`). The OpenSSL library is vendored; the CA bundle it reads is not.

---

## 12. Design Principles

1. **Modern crypto by default; legacy opt-in only.** RSA-2048, AES-256-CBC, SHA-256 are hard-coded defaults. Legacy PFX (TripleDES-SHA1) requires an explicit `--legacy` flag or the `pfx-legacy` subcommand.
2. **Feature-gate all CA dependencies.** A `--no-default-features` build must produce a working binary with no vendor plugin code linked in.
3. **Never print secrets.** Tokens, passwords, client IDs, and client secrets are never emitted to stdout, stderr, logs, or error messages — regardless of `--debug`.
4. **Vendored OpenSSL.** No system OpenSSL dependency. The binary is reproducible across Linux, macOS, and Windows without platform crypto libraries.
5. **The CLI is a single binary with no runtime deps.** One executable. No JRE, no Python, no shared libraries beyond libc/kernel32. The desktop app additionally requires a platform webview (see README).
6. **Both front-ends reach feature parity by construction.** A capability is an `OpRequest` variant, which the CLI and the GUI each expose; neither may call `ssl-toolbox-core` directly for anything that has a variant (§10.6).
7. **Config layering is strict: CLI > env > project > user > defaults.** No other precedence exists. Later layers override earlier layers non-transitively (only non-empty fields overlay).
8. **Test against the spec, not the implementation.** If a test fails, either the spec is wrong or the code is wrong — never silently relax the test to match the code.
9. **No CA awareness in the core library.** `ssl-toolbox-core` must compile without `ssl-toolbox-ca` in its dependency graph.
10. **Timeouts are non-optional.** Every network operation has a hard timeout (10s for TCP/TLS, no retry). The tool never hangs on a stuck server.

---

## 13. Known Tradeoffs

Every tradeoff listed below is deliberate. Contributors changing any of these must update this section in the same PR.

### Releases ship the CLI only

`.github/workflows/release.yml` builds the five CLI targets and attaches `sha256sums.txt`. It produces **no desktop bundles** — the GUI is buildable from source (see README) but not released.

**Accepted because:** shipping the desktop app means macOS signing and notarisation plus a Windows installer that bootstraps WebView2, each with its own signing identity and secret handling. That is a release-engineering workstream, not a build flag, and the CLI is what runs on the servers and jump hosts most operators reach for. Closing this means adding `tauri build` jobs per platform and the signing material to go with them.

The `vendored` feature compiles OpenSSL from source without the FIPS provider. Users who need FIPS 140-2/140-3 validation cannot use ssl-toolbox for those workflows.

**Accepted because:** cross-platform portability across a single statically-linked binary is worth more than FIPS support for the target audience (engineers doing certificate plumbing, not regulated-environment operators). FIPS customers have platform-native tooling already.

### AES-CBC (not GCM) for encrypted keys

`generate_key_and_csr` encrypts the private key with AES-256-CBC in PKCS#8, not AES-256-GCM. GCM offers authenticated encryption; CBC does not.

**Accepted because:** OpenSSL CLI compatibility. The `openssl pkey -in key.pem` command reads PKCS#8+AES-CBC without flags on every OpenSSL version in use. PKCS#8+GCM requires newer OpenSSL and is not the lingua franca of certificate tooling. Integrity of the key file is a filesystem concern, not a format concern.

### Cipher scan is "locally testable" only

`--full-scan` probes the ciphers that the vendored OpenSSL can load, not the superset a server could theoretically offer. A server advertising an EXPORT suite or a PSK-only suite that the vendored build omits will not appear in the scan output.

**Accepted because:** the alternative is running a second scanner (nmap, testssl.sh) that the user already has available if they want that depth. ssl-toolbox reports what its own crypto stack can negotiate — which matches what a real client running against the same OpenSSL would actually accept. A scan that lists ciphers the tool cannot verify is worse than a scan scoped to what it can.

### `--legacy` PFX uses deprecated crypto

TripleDES-SHA1 is no longer considered strong; SHA-1 is collision-broken and TripleDES is at 112-bit effective strength.

**Accepted because:** Windows Server 2012, Java 8, and several hardware load balancers in production today cannot read any other PFX profile. Shipping the legacy option is the only way to prevent users from generating PFX files by hand with openssl and mis-configuring them. The flag name (`--legacy`) and the separate subcommand (`pfx-legacy`) make the choice explicit at every invocation site.

### SMTP STARTTLS has no version probing or cipher scan

`verify-smtp` reports only the negotiated cipher and certificate data; `version_support` and `cipher_scan` are empty.

**Accepted because:** every additional TLS handshake against an SMTP server requires a full plaintext EHLO→STARTTLS preamble and a fresh TCP connection. That is 5 roundtrips per cipher suite per protocol version. The cost is not yet justified. If demand appears, the feature lives behind a future `--full-scan` flag that inherits the HTTPS probing model.

### SQL Server has no version probing or cipher scan

`verify-sql-server` reports the negotiated cipher and certificate data after either TDS 8.0 direct TLS or a TDS 7.x PRELOGIN negotiation. `version_support` and `cipher_scan` are empty.

**Accepted because:** each probe needs a fresh TCP connection and TDS encryption negotiation. The check deliberately stops before LOGIN7, so it can inspect a certificate without credentials or database side effects.

### No certificate chain re-ordering at build time

`create_pfx` treats the last PEM in a multi-cert file as the leaf and every earlier cert as a chain entry — a positional convention, not a graph walk. A user who concatenates their chain bottom-up ends up with an inverted bundle.

**Accepted because:** certificate files are already ambiguous enough; a "smart" re-order would silently fix some inputs and subtly corrupt others (intermediate with matching CN but different serial, cross-signed CAs, etc.). The rule "leaf is last" matches every `cat leaf.crt chain.crt > bundle.pem` convention in the wild, is easy to document, and puts responsibility on the file's author rather than a heuristic.

`view-cert` follows the same principle: `extract_cert_chain_details` preserves PEM bundle order exactly as loaded from disk. The display layer may annotate roles (leaf/intermediate/root) when the adjacent issuer relationships make the direction obvious, but it must not reorder the certificates to force a preferred orientation.

### Chain validation still uses the system trust store

Even though OpenSSL is vendored, `validate_chain` calls `X509StoreBuilder::set_default_paths`, which reads the host's CA bundle (`/etc/ssl/certs`, macOS Keychain exports, Windows cert store on some builds, etc.).

**Accepted because:** building a trust store into the binary means either shipping Mozilla's bundle (which then goes stale between releases) or distrusting every enterprise internal CA by default. The host trust store is already the owner's source of truth for what they trust; re-using it is the principle of least surprise. A future `--ca-bundle` flag could override this per-invocation if demand appears.

### `term_days` on Sectigo submission defaults to the longest available

When `options.term_days` is `None`, the plugin picks `*profile.terms.iter().max()`. A CA that lists `[90, 365, 730]` will default to 730 days.

**Accepted because:** for the overwhelming majority of ssl-toolbox users, "longest available" is what they want — fewer renewals. Users with a specific term requirement pass `--term` (future flag; currently set via `SubmitOptions`). Short-dated certs are still reachable through the API; only the default changes.

---

## See Also

- [README.md](../../README.md) — user-facing overview and quick start
- [CONTRIBUTING.md](../../CONTRIBUTING.md) — TDD workflow, PR requirements, CI gates
- [CHANGELOG.md](../../CHANGELOG.md) — release history
- [docs/USER_MANUAL.md](../guides/USER_MANUAL.md) — detailed per-command usage
