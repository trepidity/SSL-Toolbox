# ssl-toolbox overview

Cross-platform SSL/TLS certificate toolkit: a Rust CLI (`ssl-toolbox`) and a Tauri v2 + React desktop GUI over one headless engine (`ssl-toolbox-ops`) and a crypto library (`ssl-toolbox-core`, vendored OpenSSL). It generates RSA keys and CSRs, builds and inspects PKCS#12 containers, verifies TLS endpoints over HTTPS, LDAPS, SMTP STARTTLS and SQL Server, converts between certificate encodings, and optionally submits CSRs to a pluggable Certificate Authority backend (Sectigo is the reference implementation).

## How it is built

The workspace has six crates with a hard separation of concerns:

| Concern | Crate |
| --- | --- |
| Command-line interface (clap subcommands, passphrase entry, terminal rendering) | `ssl-toolbox` |
| Desktop interface (Tauri v2 + React) | `ssl-toolbox-gui` |
| Headless orchestration: `OpRequest` / `OpResult` executor, workflow memory, settings, audit — the single engine both front-ends drive | `ssl-toolbox-ops` |
| Cryptographic primitives: RSA/CSR generation, PFX, TLS probing, format conversion, CSR config contracts | `ssl-toolbox-core` |
| CA abstraction: the `CaPlugin` trait and shared types | `ssl-toolbox-ca` |
| Reference CA implementation, feature-gated | `ssl-toolbox-ca-sectigo` |

The `CaPlugin` trait is the single extension seam: a new CA vendor is one trait implementation in a new crate, and the core library has no awareness of any CA vendor. All cryptography runs against a vendored OpenSSL; chain validation still reads the host's trust store. Both front-ends reach every capability through the ops executor, so the CLI and the GUI have feature parity by construction.

Records: the architecture (crates, dependency rules, parity, threat model, engineering process) is in [architecture](domains/architecture/README.md); configuration and keys in [key-csr](domains/key-csr/README.md); PKCS#12 in [pfx](domains/pfx/README.md); TLS verification in [endpoint-verification](domains/endpoint-verification/README.md); format tools in [format-tools](domains/format-tools/README.md); CAs in [ca](domains/ca/README.md); workflow memory in [workflow](domains/workflow/README.md).

This page governs nothing. Requirements, decisions and specifications live in `docs/domains/` (see [README](README.md)); the pre-migration narrative is kept as history in [history/ARCHITECTURE.md](history/ARCHITECTURE.md).
