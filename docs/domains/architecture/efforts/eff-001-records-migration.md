---
id: ARC-EFF-001
type: effort
domain: architecture
status: closing
owner: Jared
base: 53ab31c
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
- ARC-PLAN-001 — migration of ARCHITECTURE.md, CONTRIBUTING.md rules, docs/superpowers/*, USER_MANUAL.md move — coded (166fc35)

## Closure
- Review: none (review: no).
- Merged into feat/crypto-assessment-pq at 5ab1fa2; remaining legacy references repointed in 5001946; check-records 0 failures; Rust and TS gates pass.
- Migration calls: ARC-ADR-012, ARC-ADR-013, ARC-ADR-014, ARC-ADR-015 (proposed).
- Open questions reconciled against the code on 2026-12-03 (each a proposed record; ARC-ADR-015): ARC-ADR-009 superseded by ARC-ADR-016 (releases); CA-SPEC-001 by CA-ADR-006 and CA-SPEC-002 by CA-ADR-007 (trait, CollectFormat); CSR-SPEC-001 by CSR-ADR-008, with CSR-ADR-009 and CSR-ADR-010 for two stale facts found on the way; ARC-SPEC-004 by ARC-ADR-017; ARC-REQ-007 by ARC-ADR-018; WFL-SPEC-005 by WFL-ADR-004 and WFL-SPEC-006 by WFL-ADR-005; EPV-SPEC-106 by EPV-ADR-020. Still open for Jared: EPV-ADR-020 (whether `--no-verify` should skip chain validation only), the unimplemented IWH-07 replay fallback (WFL-SPEC-005), and the soft 200-file scan cap (WFL-ADR-005).
- Resolved by owner: token cache (CA-ADR-005, accepted).
- Pending: Jared's acceptance.
