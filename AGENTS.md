# ssl-toolbox

Cross-platform SSL/TLS certificate toolkit: Rust CLI and Tauri GUI over a shared ops engine and a vendored-OpenSSL core library.

- owner: Jared
- release_scope: [unresolved]

## Standing constraints

- Direct commits to `main` are not permitted; changes land by PR with a CHANGELOG entry — Legacy, governing until migrated: CONTRIBUTING.md (listed in docs/README.md).

## Verification

Mode: hybrid (automated TDD + owner UAT). Source: CONTRIBUTING.md (legacy, governing until migrated) — red/green TDD and CI gates.

## Commands

- Build: `cargo build --workspace`
- Run: `cargo run -p ssl-toolbox -- <subcommand>`
- Check: `cargo test --workspace && cargo clippy --workspace -- -D warnings && cargo fmt --all --check && cargo check -p ssl-toolbox --no-default-features`
- GUI typecheck: `cd crates/ssl-toolbox-gui/ui && npm run typecheck`

## Documents

- Map: `docs/README.md`.
- Records (requirements, decisions and rulings, specifications, plans): `docs/domains/<domain>/`, indexed by each domain's `README.md`. Read the index before writing; one ruling per decision record, including calls made on the owner's behalf.
- Designs: `docs/designs/`. Guides (tracked, not governing): `docs/guides/`. History, not governing: `docs/history/`.
- Evidence: `docs/evidence/`, untracked; never committed.
- Structure check: `superpowers-core:project-records` `scripts/check-records`.
