---
id: EPV-PLAN-001
type: plan
domain: endpoint-verification
status: proposed
owner: Jared
effort: EPV-EFF-001
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-001, EPV-REQ-002, EPV-SPEC-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Weak-crypto, RSA/EC exposure and PQ-readiness assessment for endpoint verification

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers-core:subagent-driven-development (recommended) or superpowers-core:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

## Outcome and Scope
- Outcome: every `verify-*` result (CLI and GUI) carries a crypto assessment with weak-protocol/cipher/certificate findings, RSA/EC exposure findings and a PQ-safe verdict, per EPV-SPEC-001.
- Architecture: a pure `assess` function in `ssl-toolbox-core` reads new raw facts (negotiated group, group probes, public-key algorithm) captured during the handshakes and stores its output in `TlsCheckResult`; ops persists a summary in the audit log; both front-ends render it.
- Tech stack: Rust 2024, openssl 0.10 + openssl-sys 0.9 (vendored OpenSSL 3.5.5), React/TypeScript (Tauri v2).
- Included: everything in EPV-SPEC-001.
- Excluded: exit codes (EPV-ADR-004); PQ key/CSR generation.

## Governing Records
- EPV-EFF-001 — `docs/domains/endpoint-verification/efforts/eff-001-crypto-assessment.md` — the effort this plan is a member of.
- EPV-REQ-001 — `docs/domains/endpoint-verification/requirements/req-001-weak-crypto-detection.md` — weak protocol/cipher/cert detection.
- EPV-REQ-002 — `docs/domains/endpoint-verification/requirements/req-002-rsa-ec-exposure-and-pq-readiness.md` — RSA/EC exposure and PQ readiness.
- EPV-SPEC-001 — `docs/domains/endpoint-verification/specs/spec-001-crypto-assessment.md` — the contract every task implements.
- EPV-ADR-001 … EPV-ADR-005 — `docs/domains/endpoint-verification/decisions/` — detection method, severity, probe security level, exit codes, placement.
- Legacy coverage: ARCHITECTURE.md §6, §10.6, §13; CONTRIBUTING.md (TDD, gates, CHANGELOG).

### Global Constraints
- Gates: `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, `cargo fmt --all --check`, `cargo check -p ssl-toolbox --no-default-features`, `npm run typecheck` (GUI).
- Tests use exact assertions (`assert_eq!`), red before green (CONTRIBUTING.md).
- No network-dependent tests; loopback servers only.
- `ssl-toolbox-ops` stays terminal-free; front-ends never call core for anything an `OpRequest` covers.

## Steps

### Task 1: Core facts and assessment

**Files:**
- Create: `crates/ssl-toolbox-core/src/assessment.rs`, `crates/ssl-toolbox-core/tests/tls_probes.rs`
- Modify: `crates/ssl-toolbox-core/Cargo.toml`, `src/lib.rs`, `src/cert_types.rs`, `src/x509_utils.rs`, `src/tls.rs`, `src/smtp.rs`, `src/mssql.rs`; every `CertDetails {`/`TlsCheckResult {` literal in the workspace (tests in `display.rs`, `audit.rs`, `endpoint.rs`, `tests/ops_behavior.rs`).

**Interfaces:**
- Produces: types and fields in EPV-SPEC-001 *Inputs and Outputs*; `pub fn assess(result: &TlsCheckResult) -> CryptoAssessment`.

**Governing:** EPV-SPEC-001 (all of Inputs and Outputs, Classification, Interfaces rows for handshakes, probes, scan lists, SMTP); EPV-ADR-001, -002, -003, -005.

**Verification:** automated + UAT (hybrid), source CONTRIBUTING.md.

- [ ] **Step 1: Red** — unit tests in `assessment.rs` for EPV-REQ-001 AC-1, AC-2, AC-4 and EPV-REQ-002 AC-1–AC-4, plus finding order; `x509_utils` tests for `public_key_algorithm` (RSA, EC, Ed25519, ML-DSA-65 generated in-test); `tests/tls_probes.rs` loopback servers for EPV-REQ-001 AC-3 (TLS 1.0-only server at security level 0) and EPV-REQ-002 AC-5 (TLS 1.3, groups `X25519MLKEM768` only). Run; they fail.
- [ ] **Step 2: Green** — implement per EPV-SPEC-001. `SSL_get0_group_name` via `openssl_sys` with `foreign_types::ForeignTypeRef::as_ptr`, one `unsafe` block with a SAFETY comment. Make the probe functions callable against `127.0.0.1:<port>` for the tests.
- [ ] **Step 3: Gates** — the Rust gates pass.

### Task 2: Ops audit, CLI rendering and docs

Ruling: EPV-ADR-011 — moved to EPV-PLAN-002 Task 2; not executed under this plan.

**Files:**
- Modify: `crates/ssl-toolbox-ops/src/audit.rs`, `crates/ssl-toolbox/src/display.rs`, `ARCHITECTURE.md` (§6.2 fields, §6.3 scan lists, new §6.7 pointing to EPV-SPEC-001), `CHANGELOG.md` ([Unreleased]), `docs/USER_MANUAL.md` (verify output).

**Interfaces:**
- Consumes: Task 1 types.

**Governing:** EPV-SPEC-001 rows *Audit snapshot*, *CLI render*, *CLI cert lines*; EPV-ADR-004.

**Verification:** automated + UAT (hybrid), source CONTRIBUTING.md.

- [ ] **Step 1: Red** — audit tests (V-4) and display tests (V-5); run; fail.
- [ ] **Step 2: Green** — implement.
- [ ] **Step 3: Gates** — all Rust gates pass; `cargo run -p ssl-toolbox -- verify-https cloudflare.com --full-scan` output captured to `docs/evidence/` (untracked).

### Task 3: GUI

Ruling: EPV-ADR-011 — moved to EPV-PLAN-002 Task 3; not executed under this plan.

**Files:**
- Modify: `crates/ssl-toolbox-gui/ui/src/lib/types.ts`, `src/views/Verify.tsx`, cert-detail rendering in `src/components.tsx` / `src/views/Inspect.tsx` where `public_key_bits` is shown.

**Interfaces:**
- Consumes: the JSON shape in EPV-SPEC-001 (snake_case, enum variant strings).

**Governing:** EPV-SPEC-001 row *GUI*; ARCHITECTURE.md §10.6.

**Verification:** `npm run typecheck`; UAT EPV-REQ-001 AC-6 pending Jared.

- [ ] **Step 1: Implement** types and panel using existing components (`Badge`, panels, pills).
- [ ] **Step 2: Typecheck** passes.

## Dependencies and Risks
- Dependency: Task 2 needs Task 1's types; Task 3 needs only the spec and can run beside Task 1.
- Risk: the vendored OpenSSL omits RC4/NULL/EXPORT at build time; those suites are silently not testable (ARCHITECTURE.md §13). Mitigation: the locally-testable count reports it.
- Risk: loopback ML-KEM server test depends on OpenSSL 3.5 server support; vendored build provides it.

### Review Focus
- Endpoints that negotiate TLS 1.2 RSA key exchange: `key_exchange_group` is None and status must come from the suite, not Unknown.
- Chains without a root (common): authentication must still use intermediate signature algorithms.
- SMTP/SQL Server results: no `version_support`; protocol findings come from the negotiated protocol.
- Old audit log entries: no spurious change lines.
- Cipher names in OpenSSL form (TLS 1.0/1.1 scans) vs IANA form: same findings.

## Verification
Hybrid. Source: CONTRIBUTING.md (TDD, CI gates) — automated tests per task; UAT by Jared for EPV-REQ-001 AC-5/AC-6 and EPV-REQ-002 AC-6.

## Completion Evidence
- Task 1: core assessment, PQ group detection, probe security level, EPV-ADR-007/008 rework — commits c0b96a3..35ce471; `cargo test --workspace` 211 passed / 0 failed, clippy -D warnings, fmt --check, check --no-default-features clean (implementer session, 2026-12-03).
- Tasks 2–3: moved to EPV-PLAN-002 (EPV-ADR-011).

## Open Questions
None.
