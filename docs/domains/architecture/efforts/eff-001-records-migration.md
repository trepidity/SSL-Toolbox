---
id: ARC-EFF-001
type: effort
domain: architecture
status: closing
owner: Jared
base: d320f12
review: no
members: [ARC-PLAN-001]
---
# Migrate legacy governing documents into records

## Outcome
Every governing statement of ssl-toolbox lives in a record under docs/domains/, and the legacy narratives are history.
Jared, 2026-12-03: "Complete the document migration too for ssl-toolkit"

## Done When
1. ARCHITECTURE.md, CONTRIBUTING.md's rules and docs/superpowers/* are migrated per ARC-PLAN-001; docs/README.md has no Legacy row entries; check-records prints 0 failures; nothing governing was dropped (section → record map in docs/history/ARCHITECTURE.md).

## Members
- ARC-PLAN-001 — migration of ARCHITECTURE.md, CONTRIBUTING.md rules, docs/superpowers/*, USER_MANUAL.md move — coded (06b2f03)

## Closure
- Review: none (review: no).
- Merged into feat/crypto-assessment-pq at 7e7d0e1; remaining legacy references repointed in 432cd65; check-records 0 failures; Rust and TS gates pass.
- Migration calls: ARC-ADR-012, ARC-ADR-013, ARC-ADR-014, ARC-ADR-015 (proposed).
- Open questions for Jared, kept in their records (ARC-ADR-015): ARC-ADR-009 (CLI-only releases vs Windows installers), CA-SPEC-001/002 vs CA-SPEC-007 (CollectFormat), ARC-SPEC-004, CSR-SPEC-001, ARC-REQ-007, WFL-SPEC-005/006, EPV-SPEC-106.
- Resolved by owner: token cache (CA-ADR-005, accepted).
- Pending: Jared's acceptance.
