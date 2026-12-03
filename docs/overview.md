# ssl-toolbox overview

Cross-platform SSL/TLS certificate toolkit: a Rust CLI (`ssl-toolbox`) and a Tauri v2 + React desktop GUI over one headless engine (`ssl-toolbox-ops`) and a crypto library (`ssl-toolbox-core`, vendored OpenSSL 3.5). It generates keys and CSRs, builds and inspects PFX files, verifies HTTPS/LDAPS/SMTP/SQL Server endpoints, converts certificate formats and submits CSRs to a pluggable CA (Sectigo).

The architecture narrative is `ARCHITECTURE.md` (legacy, governing until migrated). New requirements, decisions and specifications live in `docs/domains/` (see `docs/README.md`). This page governs nothing.
