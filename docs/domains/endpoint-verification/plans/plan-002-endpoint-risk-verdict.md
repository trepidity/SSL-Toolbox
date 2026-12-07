---
id: EPV-PLAN-002
type: plan
domain: endpoint-verification
status: proposed
owner: Jared
effort: EPV-EFF-001
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-003, EPV-SPEC-001, EPV-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Endpoint risk verdict, NSA tiering, and CLI/GUI delivery of the crypto assessment

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers-core:subagent-driven-development (recommended) or superpowers-core:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

## Outcome and Scope
- Outcome: `verify-*` in CLI and GUI shows an At risk / Interim / Not at risk verdict with NSA-tiered findings, ML-KEM group probes by default, and `--fail-on` for scripts; the audit log tracks the verdict.
- Architecture: extend the pure `assess` (core) with tiering and the verdict; ops persists it; front-ends render the strings `assess` produces verbatim (EPV-ADR-009).
- Tech stack: Rust 2024 / openssl 0.10 (vendored 3.5.5), clap 4, React/TypeScript.
- Included: EPV-SPEC-002 in full; EPV-SPEC-001 rows *Audit snapshot*, *CLI*, *CLI cert lines*, *GUI* (moved from EPV-PLAN-001, EPV-ADR-011).
- Excluded: ARCHITECTURE.md edits (retired by ARC-PLAN-001); batch scanning; JSON output.

## Governing Records
- EPV-EFF-001 — `docs/domains/endpoint-verification/efforts/eff-001-crypto-assessment.md` — the effort this plan is a member of.
- EPV-REQ-003 — `docs/domains/endpoint-verification/requirements/req-003-endpoint-risk-verdict.md` — at-risk obligation.
- EPV-SPEC-002 — `docs/domains/endpoint-verification/specs/spec-002-endpoint-risk-verdict.md` — verdict, tiering, CLI/GUI deltas.
- EPV-SPEC-001 — `docs/domains/endpoint-verification/specs/spec-001-crypto-assessment.md` — base contract.
- EPV-ADR-002, -004, -009, -010, -011, -012 — `docs/domains/endpoint-verification/decisions/`.

### Global Constraints
- Gates: `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, `cargo fmt --all --check`, `cargo check -p ssl-toolbox --no-default-features`; GUI `npm run typecheck`.
- TDD red → green, exact assertions, never weaken an existing test (CONTRIBUTING.md).
- No network in tests; loopback only. gitleaks pre-commit hook: never bypass; restructure literals (consts) if it fires.
- `ssl-toolbox-ops` has no terminal I/O; front-ends never call core for what an `OpRequest` covers.

## Steps

### Task 1: Core tiering, curve, validation findings, verdict, default group probes

**Files:**
- Modify: `crates/ssl-toolbox-core/src/{assessment.rs,cert_types.rs,x509_utils.rs,tls.rs}`, `crates/ssl-toolbox-core/tests/tls_probes.rs`; struct literals elsewhere as needed to compile.

**Interfaces:**
- Produces: `CertDetails.public_key_curve`, `RiskLevel`, `EndpointRisk`, `CryptoAssessment.risk`; new codes `INTERIM_KEY_EXCHANGE`, `INTERIM_CERTIFICATE_KEY`, `CERTIFICATE_INVALID`.

**Governing:** EPV-SPEC-002 Inputs and Outputs, Classification changes, Verdict, *Group probes*; EPV-ADR-002, -010, -012.

**Verification:** hybrid (automated + UAT), source CONTRIBUTING.md.

- [ ] **Step 1: Red** — unit tests for EPV-REQ-003 AC-1–AC-5 and V-2; loopback test V-3 (`full_scan = false`). Update existing tier expectations that EPV-ADR-002 changes (RSA ≥ 2048 → `INTERIM_CERTIFICATE_KEY`, P-384 kx → `INTERIM_KEY_EXCHANGE`) — this is a spec change, cite EPV-ADR-002 in the test.
- [ ] **Step 2: Green** — implement.
- [ ] **Step 3: Gates** pass.

### Task 2: Ops audit and CLI

**Files:**
- Modify: `crates/ssl-toolbox-ops/src/audit.rs`, `crates/ssl-toolbox/src/{main.rs,display.rs}`, CLI tests (`crates/ssl-toolbox/tests/` or `display.rs` tests), `CHANGELOG.md` ([Unreleased]), `docs/USER_MANUAL.md` (verify output, `--fail-on`, verdict) — if the migration has moved it, edit `docs/guides/USER_MANUAL.md`.

**Interfaces:**
- Consumes: Task 1 types.

**Governing:** EPV-SPEC-001 rows *Audit snapshot*, *CLI `render_tls_check_result`*, *CLI cert lines*; EPV-SPEC-002 rows *Audit snapshot*, *CLI verdict*, *CLI PQ probes*, *CLI `--fail-on`*, *CLI cert lines*; EPV-ADR-004, -009.

**Verification:** hybrid, source CONTRIBUTING.md.

- [ ] **Step 1: Red** — audit tests (EPV-SPEC-001 V-4, EPV-SPEC-002 V-5); display tests (EPV-SPEC-001 V-5, EPV-SPEC-002 V-4 verdict lines); `--fail-on` exit-code test (EPV-REQ-003 AC-6).
- [ ] **Step 2: Green** — implement.
- [ ] **Step 3: Gates** pass; capture `cargo run -p ssl-toolbox -- verify-https -H cloudflare.com` and `… --full-scan` output into `docs/evidence/EPV-PLAN-002/` (untracked) if the network is reachable; otherwise note it pending.

### Task 3: GUI

**Files:**
- Modify: `crates/ssl-toolbox-gui/ui/src/lib/types.ts`, `src/views/Verify.tsx`, cert-detail rendering wherever `public_key_bits` is shown (`src/components.tsx`, `src/views/Inspect.tsx`).

**Interfaces:**
- Consumes: JSON shape of EPV-SPEC-001 + EPV-SPEC-002.

**Governing:** EPV-SPEC-001 row *GUI*; EPV-SPEC-002 row *GUI*; EPV-ADR-009.

**Verification:** `npm run typecheck` + `cargo build -p ssl-toolbox-gui`; UAT EPV-REQ-001 AC-6 and EPV-REQ-003 AC-8 pending Jared.

- [ ] **Step 1: Implement** with existing components (`Badge`, panels, pills).
- [ ] **Step 2: Typecheck and build** pass.

## Dependencies and Risks
- Dependency: Task 2 and 3 consume Task 1 types.
- Risk: ARC-PLAN-001 (document migration) runs in a separate worktree and may move `docs/USER_MANUAL.md`; the controller resolves the merge.

### Review Focus
- RSA-PSS keys and EC keys on non-NIST curves (brainpool) must tier correctly.
- Under `--no-verify`, `chain_valid` is absent and must not produce a `CERTIFICATE_INVALID` finding for `chain`; failed hostname and expiry checks must still produce Critical `CERTIFICATE_INVALID` findings and contribute to the verdict (EPV-ADR-030).
- `--fail-on` must not swallow connection errors (exit 1 stays).
- Old audit entries (no `risk_level`, no assessment) produce no spurious change lines.
- A TLS 1.2-only endpoint: no group probes, `NO_TLS13` Warning, verdict from the groupless rules.

## Verification
Hybrid. Source: CONTRIBUTING.md. Automated per task; UAT by Jared: EPV-REQ-001 AC-5/AC-6, EPV-REQ-002 AC-6, EPV-REQ-003 AC-6–AC-8.

## Completion Evidence
- Task 1: tiering, `public_key_curve`, `CERTIFICATE_INVALID`, verdict, default group probes — commits 6ac9c30..e641cdd; workspace tests, clippy, fmt, no-default-features pass (implementer session, 2026-12-03). Rulings EPV-ADR-013..015.
- Task 2: audit snapshot, CLI verdict, PQ box, `--fail-on`, USER_MANUAL, CHANGELOG — commits e418f40..029e4e0; gates pass; live `verify-https -H cloudflare.com`: AT RISK, X25519MLKEM768 negotiated, PQ box without full scan, `--fail-on at-risk` exit 3. Local evidence: docs/evidence/EPV-PLAN-002/ (untracked). Rulings EPV-ADR-016..018.
- Task 3: GUI types, verdict banner, assessment and PQ panels; EPV-ADR-018 core fix — commits 9d9488b..b7edb27; `npm run typecheck`, `npm run build`, `cargo build -p ssl-toolbox-gui` and Rust gates pass. Ruling EPV-ADR-019.
- Pending UAT (Jared): EPV-REQ-001 AC-5/AC-6, EPV-REQ-002 AC-6, EPV-REQ-003 AC-6–AC-8.

## Open Questions
None.
