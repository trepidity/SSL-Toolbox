---
id: ARC-PLAN-001
type: plan
domain: architecture
status: proposed
owner: Jared
effort: ARC-EFF-001
release_scope: [unresolved]
applies_to: [all]
depends_on: []
external_dependencies: []
supersedes: []
superseded_by: []
---
# Migrate ARCHITECTURE.md, CONTRIBUTING.md rules and docs/superpowers into records

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers-core:subagent-driven-development (recommended) or superpowers-core:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

## Outcome and Scope
- Outcome: every governing unit in the legacy documents is a record under `docs/domains/`; the narratives move to `docs/history/`; no instruction file, README or guide points at a legacy document as authority.
- Architecture: one record per governing unit, in the domain that owns the behaviour; the history copy of ARCHITECTURE.md carries a section → record map.
- Tech stack: Markdown records per superpowers-core:project-records (`references/templates.md`, `references/layout.md`, `scripts/check-records`).
- Included: `ARCHITECTURE.md` (all sections), governing rules in `CONTRIBUTING.md`, `docs/superpowers/specs/2026-04-17-hive-methodology-adoption-design.md`, `docs/superpowers/boards/2026-04-15-interactive-workflow-hardening-execution-board.md`, the move of `docs/USER_MANUAL.md` to `docs/guides/`.
- Excluded: behaviour changes of any kind; code other than doc-reference comments.

## Governing Records
- ARC-EFF-001 — `docs/domains/architecture/efforts/eff-001-records-migration.md` — the effort this plan is a member of.
- superpowers-core:project-records, sections *Legacy layouts*, *Instruction-file pointers*, *Designs, guides, history and evidence* — the migration rules.

### Global Constraints
- Nothing is dropped: each governing unit becomes a record that quotes or restates the original and names its source in Evidence: `Source: ARCHITECTURE.md §<n> at commit <hash>` (or the other file).
- New records are `proposed`. One unit per record; one known tradeoff per decision record.
- Domains and prefixes: `architecture` ARC (core concepts, crate boundaries, dependency rules, feature gates, test seams, front-end parity, threat model, design principles, release scope, contribution and verification rules, methodology); `key-csr` CSR (§3 configuration model, §4 keys and CSRs); `pfx` PFX (§5); `endpoint-verification` EPV (§6 — **use numbers from 101 upward**; 001–099 are reserved for the in-flight EPV effort); `format-tools` FMT (§7); `ca` CA (§8 trait, §9 Sectigo); `workflow` WFL (§10 except §10.6 → ARC). §13 known tradeoffs → decision records in the owning domain.
- Do not edit these files' content (another plan is changing them): `crates/ssl-toolbox-core/src/{assessment.rs,cert_types.rs,x509_utils.rs,tls.rs}`, `crates/ssl-toolbox-core/tests/tls_probes.rs`, `crates/ssl-toolbox-ops/src/audit.rs`, `crates/ssl-toolbox/src/{main.rs,display.rs}`, `crates/ssl-toolbox-gui/ui/src/{lib/types.ts,views/Verify.tsx,components.tsx,views/Inspect.tsx}`, `CHANGELOG.md`, and the content of `docs/USER_MANUAL.md` (a `git mv` is fine). List the `ARCHITECTURE.md §` references left in those files in Completion Evidence; the controller rewrites them after merge.
- Existing `endpoint-verification` records 001–012 already cover the crypto assessment; §6 records describe the pre-existing probe/report behaviour and cite them where they overlap.

## Steps

### Task 1: Records for every governing unit

**Files:**
- Create: `docs/domains/{architecture,key-csr,pfx,endpoint-verification,format-tools,ca,workflow}/**`; domain indexes; `docs/domains/README.md` rows.

**Interfaces:**
- Produces: a section → record ID map (every `##`/`###` of ARCHITECTURE.md, every rule in CONTRIBUTING.md, every decision/rule in the hive design).

**Governing:** project-records *Legacy layouts*.

**Verification:** documents only (no code behaviour); `check-records` 0 failures; the map has no unmapped section.

- [ ] **Step 1:** Read the legacy documents whole; draft the map.
- [ ] **Step 2:** Write the records and index rows; run check-records.

### Task 2: Retire the narratives and repoint references

**Files:**
- Move: `ARCHITECTURE.md` → `docs/history/ARCHITECTURE.md`; `docs/superpowers/**` → `docs/history/superpowers/**`; `docs/USER_MANUAL.md` → `docs/guides/USER_MANUAL.md`.
- Modify: `CONTRIBUTING.md` (rules restated briefly, citing record IDs; "records → tests → code"), `README.md` links and spec-first section, `AGENTS.md` (standing constraints → record IDs; verification source → the ARC record; no legacy pointer), `docs/README.md` (Legacy row `None.`, guide listed), `docs/overview.md` (narrative summary), doc-reference comments in code files not on the excluded list (`ARCHITECTURE.md §x` → record ID).

**Verification:** check-records 0 failures; `git grep -n "ARCHITECTURE.md"` shows only history, CHANGELOG history entries and the excluded files.

- [ ] **Step 1:** `git mv` the files; first line of each history file: `> History: superseded by <IDs> on 2026-12-03. Not governing.`; the ARCHITECTURE.md history copy gets the section → record map under that line.
- [ ] **Step 2:** Repoint references; run check-records; commit.

## Dependencies and Risks
- Dependency: none.
- Risk: runs in a separate worktree beside EPV-PLAN-002; the controller merges. Mitigation: excluded-file list; EPV number range 101+.

### Review Focus
- A rule stated only in a table cell or a "Accepted because" paragraph must still become a record.
- Duplicates with EPV-SPEC-001/002 must be cited, not restated differently.

## Verification
Documents only. check-records output and the unmapped-section check; Jared reviews the map.

## Completion Evidence
- Migrated (source commit 6ac9c30; Task 1 commit 24dcc13, Task 2 commit 166fc35): 101 records, all `proposed`. architecture 32 (11 REQ, 11 ADR, 10 SPEC; ARC-REQ-001..011, ARC-ADR-001..011, ARC-SPEC-001..010), key-csr 20 (2 REQ, 7 ADR, 11 SPEC), pfx 7 (1 REQ, 2 ADR, 4 SPEC), endpoint-verification 11 (EPV-REQ-101, EPV-ADR-101..104, EPV-SPEC-101..106), format-tools 2 (FMT-SPEC-001..002), ca 18 (2 REQ, 4 ADR, 12 SPEC), workflow 11 (2 REQ, 3 ADR, 6 SPEC). New domains key-csr CSR, pfx PFX, format-tools FMT, ca CA and workflow WFL are in `docs/domains/README.md`.
- Section to record map: `docs/history/ARCHITECTURE.md` (every `##`/`###`/`####` heading, 73 headings plus the title and Spec-first note, none unmapped). CONTRIBUTING.md rules map to ARC-REQ-001..006, ARC-REQ-011, ARC-SPEC-010; the hive design's rules map to ARC-REQ-001..006, ARC-SPEC-010, ARC-ADR-002, ARC-ADR-003 (table appended to the history copy, `## Records`); the verification mode is ARC-ADR-001 (cited by AGENTS.md).
- Moved with `git mv`: `ARCHITECTURE.md` to `docs/history/ARCHITECTURE.md` (header plus map; relative links repointed), the hive design to `docs/history/superpowers/specs/`, the hardening board to `docs/history/superpowers/boards/` (history headers), `docs/USER_MANUAL.md` to `docs/guides/USER_MANUAL.md` (content unchanged). `CONTRIBUTING.md` is now a contributor guide citing the records; `README.md`, `AGENTS.md` (constraint cites ARC-REQ-001, verification cites ARC-ADR-001, no legacy pointer), `docs/README.md` (Legacy row `None.`), `docs/overview.md` updated.
- `check-records .`: `check-records: 0 failures` after each commit.
- Code comments repointed (non-excluded files) to record IDs; comment-only diff.
- Remaining `ARCHITECTURE.md` references in the excluded files, for the controller to rewrite after merge (proposed replacements in brackets): `crates/ssl-toolbox-core/src/cert_types.rs:140` `ARCHITECTURE.md` §4.5 [CSR-ADR-003, CSR-SPEC-010]; `crates/ssl-toolbox-core/tests/tls_probes.rs:199` §13 [EPV-ADR-006, EPV-ADR-101]; `crates/ssl-toolbox-gui/ui/src/lib/types.ts:491` §11.3 rule 1 [ARC-REQ-008 FR-1, FR-6]; `crates/ssl-toolbox/src/main.rs:7` §2.1a, §10.6 [ARC-SPEC-003, ARC-REQ-007]; `main.rs:1120` §11.3 rule 1 [ARC-REQ-008 FR-1, FR-6]; `main.rs:1568` §10.6 [ARC-REQ-007]. Also in the in-flight EPV records (another plan owns them): EPV-ADR-001, -003, -004, -005, -006, -007, -008, -009, -011, EPV-PLAN-001, EPV-PLAN-002, EPV-REQ-001, EPV-SPEC-001 (including its `Legacy, governing until migrated: ARCHITECTURE.md §6, §10.6` governing line, now covered by EPV-SPEC-101..106 and ARC-REQ-007); CHANGELOG.md has one history reference.
- Open questions raised by the migration (kept in the records, for Jared): ARC-ADR-009 (CLI-only releases versus Windows installers now published), CA-SPEC-004 vs CA-SPEC-012 (token cache), CA-SPEC-001/002 vs CA-SPEC-007 (CollectFormat variants), ARC-SPEC-004 (module table predates vault, ldap, assessment), CSR-SPEC-001 (five versus six layers), ARC-REQ-007 (two versus three differences), WFL-SPEC-005 and WFL-SPEC-006 (board-resolved behaviours the legacy text did not state), EPV-SPEC-106 (`--no-verify` and `validation`).

## Open Questions
None.
