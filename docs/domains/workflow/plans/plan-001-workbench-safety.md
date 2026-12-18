---
id: WFL-PLAN-001
type: plan
domain: workflow
status: provisional
owner: Jared
effort: WFL-EFF-001
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [CA-ADR-005]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Workbench safety

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers-core:subagent-driven-development (recommended) or superpowers-core:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

## Outcome and Scope

Remediate the deep review of #6 through the existing Rust core, ops and Sectigo plugin, Tauri bridge, React UI and CLI. Keep one shared enforcement path for both clients. No deployment, live orders, merge or release.

## Governing Records

- WFL-EFF-001 — `docs/domains/workflow/efforts/eff-001-workbench-safety.md` — Jared: "GO" (2026-12-18), review findings 1–17.
- CA-ADR-005 — `docs/domains/ca/decisions/adr-005-sectigo-token-cache.md` — preserve in-memory token handling.

### Global Constraints

Do not change the deliberate editor save flow into artifact creation. Keep diagnostics separate from authentication. Exercise only disposable local material.

## Steps

### Task 1: Protect writes, identities and transport

**Files:** `crates/ssl-toolbox-core/src/{lib,key_csr,config,convert,pfx,x509_utils,validation,ldap}.rs`, `crates/ssl-toolbox-ca/src/lib.rs`, `crates/ssl-toolbox-ca-sectigo/src/lib.rs`, `crates/ssl-toolbox-ops/src/{ops,endpoint}.rs`.

- [x] Findings 1–7, 9, 13, 15: protect outputs, validate inputs and authentication, share parsing and preserve successful enrollment IDs.
- [x] Check collisions, named sections, chain selection, invalid submissions and IP matching via the CLI.

### Task 2: Keep workflow state consistent

**Files:** `crates/ssl-toolbox-ops/src/{settings,workbench}.rs`, `crates/ssl-toolbox-gui/src/lib.rs`, `crates/ssl-toolbox/src/main.rs`.

- [x] Findings 5, 6, 12–17: match exact paths, retain endpoint identity, avoid duplicate parsing, serialize state changes and document test purpose.
- [x] Run Rust gates and inspect read/modify/write and failure paths.
- [x] Correct the loopback certificate builders in `crates/ssl-toolbox/tests/fail_on.rs` and `crates/ssl-toolbox-core/tests/tls_probes.rs` without changing assertions, then rerun the full suite.

### Task 3: Bind UI actions to their inputs

**Files:** `crates/ssl-toolbox-gui/ui/src/{App,components}.tsx`, `crates/ssl-toolbox-gui/ui/src/lib/{api,types,workbenchNav}.ts`, `crates/ssl-toolbox-gui/ui/src/views/{Ca,CaHub,ConfigsWorkbench,ConfigEdit,Generate,Inspect,KeysetsWorkbench,RecipesWorkbench,ToolsWorkbench,Verify}.tsx`, `CHANGELOG.md`, `docs/guides/USER_MANUAL.md`.

- [x] Findings 1, 4, 8, 10–12, 14–16: scope navigation, guard drafts and late results, align command previews with the CLI and refresh only affected data.
- [x] Check GUI types, production build and real command help.

## Dependencies and Risks

Task 2 consumes the core helpers; task 3 consumes the ops and bridge results. Provider and native UI checks remain distinct from local proof.

### Review Focus

Check existing key paths, mixed PEM, ambiguous order links, stale saves and partial success after enrollment.

## Verification

Hybrid per `AGENTS.md`: existing workspace and frontend gates, isolated product exercises, owner UAT.

## Completion Evidence

Local worktree on `develop` at base `c27a889`, 2026-12-18. Owner UAT pending.

- Passed: `cargo build --workspace --locked`, `cargo clippy --workspace --locked -- -D warnings`, `cargo fmt --all --check`, `cargo check -p ssl-toolbox --locked --no-default-features`, GUI `npm run typecheck` and `npm run build`.
- Initially 290 passed, 5 failed: two `fail_on` and three `tls_probes` cases expected a matching IP identity but supplied only a CN. Asked: “Reply `GO` to authorize correcting those two fixtures without weakening any assertions, then rerunning the full suite.” Jared, 2026-12-18: “GO”.
- Added `IP:127.0.0.1` only for matching loopback identities. The wrong-name certificate, test assertions and production validation are unchanged by the fixture correction. Both targeted suites passed (8 CLI, 22 core), including wrong-name and expiry cases.
- `env -u NO_COLOR cargo test --workspace --locked --quiet --no-fail-fast`: 295 passed, 0 failed, 0 ignored, 0 filtered. `NO_COLOR` was unset for the existing terminal-color assertions.
- Disposable CLI exercises: existing files and symlinks rejected without changing their targets; generated key and CSR were 0600 under umask 022. Named subject and SAN sections yielded matching OpenSSL and PEM/DER inspection results. Modern and legacy PFX exports with opposite PEM orders yielded the expected leaf. Malformed state was reported without changing the file.
- Loopback only: matching IPv4 and IPv6 SANs passed; mismatched IP and CN-only certificates failed. A separate LDAPS bind listener with a trusted but wrong-name certificate received a TLS alert, not a bind. Non-CSR and mixed PEM submissions were rejected before provider access.
- Not exercised: live enrollment and collection, provider partial-success recovery, a real directory bind, concurrent desktop sessions and native editor/navigation UAT.

## Open Questions

None.
