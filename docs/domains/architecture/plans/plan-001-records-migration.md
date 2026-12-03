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
None.

## Open Questions
None.
