# architecture

Prefix `ARC`. Workspace architecture, crate boundaries, cross-cutting contracts (parity, threat model, design principles) and the project's engineering process.

## Requirements

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [ARC-REQ-001](requirements/req-001-changes-land-by-pr.md) | Changes land by pull request with an issue reference and a CHANGELOG entry | proposed | No direct commits to main; PR with issue, CHANGELOG entry, resolved review, green CI |
| [ARC-REQ-002](requirements/req-002-issues-track-work.md) | Every feature and bug report is tracked as an issue before work begins | proposed | GitHub Issues record intent; each states test gaps and acceptance criteria |
| [ARC-REQ-003](requirements/req-003-spec-first-records-tests-code.md) | Behavior is defined by records first, then tests, then code | proposed | Records -> tests -> code; the spec wins; no weakening tests to fit code |
| [ARC-REQ-004](requirements/req-004-tdd-red-green-refactor.md) | All code changes follow red-green-refactor TDD | proposed | Red, green, refactor, with tests frozen during green and refactor |
| [ARC-REQ-005](requirements/req-005-no-masked-signals.md) | Tests use exact assertions and fail when the guarded behavior breaks | proposed | No weak upper-bound assertions; every test must fail if its behavior breaks |
| [ARC-REQ-006](requirements/req-006-ci-gates.md) | CI gates pass on every PR, including the sans-Sectigo build | proposed | test, clippy -D warnings, fmt --check, no-default-features check; CI green before merge |
| [ARC-REQ-007](requirements/req-007-front-end-parity.md) | Both front-ends reach every capability through the ops executor | proposed | CLI and GUI have feature parity by construction via OpRequest and ssl_toolbox_ops::run |
| [ARC-REQ-008](requirements/req-008-secret-handling.md) | Secrets are never disclosed or written to configuration files | proposed | Seven secret-handling rules: never printed, never in JSON, masked, 0600, vault atomic |
| [ARC-REQ-009](requirements/req-009-threat-model.md) | ssl-toolbox mitigates the listed threats and does not claim to cover the excluded ones | proposed | Threat -> mitigation table; explicit non-goals (compromised host, side channels, stolen PFX, etc.) |
| [ARC-REQ-010](requirements/req-010-network-timeouts.md) | Every network operation has a hard timeout and is never retried | proposed | Timeouts are non-optional: 10 s for TCP/TLS, no retry; the tool never hangs |
| [ARC-REQ-011](requirements/req-011-pre-push-hook.md) | A local pre-push hook runs fmt and clippy | proposed | .githooks/pre-push runs cargo fmt --check then clippy -D warnings and aborts on failure |

## Decisions

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [ARC-ADR-001](decisions/adr-001-verification-mode-hybrid.md) | Verification mode is hybrid: automated TDD plus owner UAT | proposed | Automated red/green TDD and CI gates, accepted by owner UAT |
| [ARC-ADR-002](decisions/adr-002-hive-methodology-full-adoption.md) | Adopt the hive spec-first methodology in full | proposed | Spec-first, TDD-enforced, PR-gated (hive methodology, Option A Full Adopt) |
| [ARC-ADR-003](decisions/adr-003-changelog-seeded-from-tags.md) | Seed the CHANGELOG from tag history and summarize sparse history | proposed | CHANGELOG back-filled per tag; sparse old releases get one condensed entry, no fabrication |
| [ARC-ADR-004](decisions/adr-004-modern-crypto-default-legacy-opt-in.md) | Modern cryptography is the default; legacy is opt-in only | proposed | RSA-2048, AES-256-CBC, SHA-256 by default; legacy PFX needs --legacy or pfx-legacy |
| [ARC-ADR-005](decisions/adr-005-feature-gate-ca-dependencies.md) | Feature-gate all CA dependencies | proposed | A --no-default-features build yields a working binary with no vendor plugin code linked |
| [ARC-ADR-006](decisions/adr-006-vendored-openssl.md) | Vendor OpenSSL; do not depend on a system OpenSSL | proposed | Statically linked vendored OpenSSL; system trust store still used for chain validation |
| [ARC-ADR-007](decisions/adr-007-fips-not-supported.md) | FIPS 140 mode is not supported | proposed | The vendored OpenSSL has no FIPS provider; FIPS environments use platform-native tools |
| [ARC-ADR-008](decisions/adr-008-single-binary-cli-no-runtime-deps.md) | The CLI is a single binary with no runtime dependencies | proposed | One executable; no JRE, Python or shared libraries beyond libc/kernel32 |
| [ARC-ADR-009](decisions/adr-009-releases-ship-cli-only.md) | Releases ship the CLI only | proposed | Superseded by ARC-ADR-016 (proposed): the workflow also publishes Windows desktop installers |
| [ARC-ADR-010](decisions/adr-010-no-transport-seam-network-verification.md) | Network-dependent verification has no injectable transport seam (known gap) | proposed | `OpRequest::VerifyEndpoint` reaches the network through sockets core constructs itself; no L0 coverage |
| [ARC-ADR-011](decisions/adr-011-ops-single-engine-and-ca-wiring.md) | The ops crate is the single engine and the only place a CA plugin is wired | proposed | Front-ends call ops; only ops constructs a CA plugin; bypassing ops makes front-ends drift |
| [ARC-ADR-012](decisions/adr-012-migration-domain-placement.md) | Legacy sections are placed in the domain of the capability they describe | proposed | Migration call: §3 to key-csr, state.json to workflow |
| [ARC-ADR-013](decisions/adr-013-non-protections-as-excluded-scope.md) | §11.2 non-protections are the threat model's Excluded scope, not decisions | proposed | Migration call |
| [ARC-ADR-014](decisions/adr-014-hive-design-one-time-items.md) | The hive design's deliverables, execution order and success criteria map to no ongoing record | proposed | Migration call |
| [ARC-ADR-015](decisions/adr-015-legacy-contradictions-kept.md) | Contradictions inside ARCHITECTURE.md are kept verbatim as open questions, not resolved | proposed | Contradictions kept as open questions; reconciled against the code on 2026-12-03 (see Follow-up) |
| [ARC-ADR-016](decisions/adr-016-releases-ship-cli-and-windows-installers.md) | Releases ship the CLI and Windows desktop installers | proposed | Supersedes ARC-ADR-009; five CLI archives, MSI and NSIS installers, sha256sums.txt; no macOS/Linux desktop bundles |
| [ARC-ADR-017](decisions/adr-017-core-module-table-matches-code.md) | ARC-SPEC-004 lists every module `ssl-toolbox-core` declares | proposed | Thirteen modules incl. assessment, ldap, vault; dependency list corrected |
| [ARC-ADR-018](decisions/adr-018-front-end-differences-are-three.md) | ARC-REQ-007 counts three deliberate front-end differences | proposed | Count follows the list: secret collection, input supply, rendering |
| [ARC-ADR-019](decisions/adr-019-ci-builds-gui-on-linux.md) | CI installs the Tauri Linux libraries and builds the GUI frontend before the cargo steps | proposed | Root-cause CI fix (#3, PR #4); whole workspace stays under the gates |

## Specifications

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [ARC-SPEC-001](specs/spec-001-workspace-and-crate-roles.md) | Workspace and crate roles | proposed | Six member crates, their roles, shared version/edition, vendored OpenSSL |
| [ARC-SPEC-002](specs/spec-002-cli-crate.md) | CLI crate (`ssl-toolbox`) contract | proposed | Thin clap front-end: required subcommand, no interactive menu, cliclack only for secrets |
| [ARC-SPEC-003](specs/spec-003-ops-crate.md) | Ops crate (`ssl-toolbox-ops`) contract | proposed | Headless engine: OpRequest in, OpResult out, no terminal I/O; module table |
| [ARC-SPEC-004](specs/spec-004-core-crate.md) | Core crate (`ssl-toolbox-core`) module surface | proposed | Core library modules and their public functions; no CA, no async |
| [ARC-SPEC-005](specs/spec-005-ca-trait-crate.md) | CA trait crate (`ssl-toolbox-ca`) public surface | proposed | Exports only CaPlugin, CertProfile, SubmitOptions, CollectFormat; no HTTP, JSON or crypto |
| [ARC-SPEC-006](specs/spec-006-sectigo-crate-boundary.md) | Sectigo crate (`ssl-toolbox-ca-sectigo`) boundary | proposed | Implements CaPlugin against Sectigo REST; handed credentials; compiled only with the sectigo feature |
| [ARC-SPEC-007](specs/spec-007-dependency-rules.md) | Crate dependency rules | proposed | Core never depends on CA; CA never on core; ops never on terminal/UI; front-ends use ops only |
| [ARC-SPEC-008](specs/spec-008-feature-gate-matrix.md) | Feature gate matrix for the `sectigo` feature | proposed | What each crate does with sectigo on and off; no CA plugin compiled error |
| [ARC-SPEC-009](specs/spec-009-l0-test-seams.md) | Declared L0 test seams | proposed | Consumer seams a test may drive and the artifacts it may assert against |
| [ARC-SPEC-010](specs/spec-010-changelog-entry-format.md) | CHANGELOG entry format | proposed | Entry heading, one-or-two-sentence body, types feat/fix/docs/chore/decision |

## Plans

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [ARC-PLAN-001](plans/plan-001-records-migration.md) | Migrate ARCHITECTURE.md, CONTRIBUTING.md rules and docs/superpowers into records | proposed | Legacy → records, narratives → history |

## Efforts

| ID | Title | Status | Summary |
| --- | --- | --- | --- |
| [ARC-EFF-001](efforts/eff-001-records-migration.md) | Migrate legacy governing documents into records | closing | Records migration |
