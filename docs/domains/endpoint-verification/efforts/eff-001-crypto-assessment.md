---
id: EPV-EFF-001
type: effort
domain: endpoint-verification
status: closing
owner: Jared
base: f65bd29
review: yes
members: [EPV-PLAN-001, EPV-PLAN-002]
---
# Weak-crypto and post-quantum readiness checks for endpoint verification

## Outcome
Verifying any endpoint in SSL-Toolbox tells you which weak protocols, ciphers and certificate crypto it uses, where it still depends on RSA or elliptic-curve cryptography, and whether it is post-quantum safe.
Verifying an endpoint also says whether it is at risk, and the CLI runs the PQ checks.
Jared, 2026-12-03: "Add a check to SSLToolbox for weak cyphers, and include checks for what is mentioned in this X post. Add checks for post quantum safe"
Jared, 2026-12-03: "Write the plan and spec for ssl-toolkit so that it is able to idnetify if an endpoint is at risk or not … make sure the ssltoolkit CLI supports these PQ checks"

## Done When
1. EPV-REQ-001 AC-1–AC-6, EPV-REQ-002 AC-1–AC-6 and EPV-REQ-003 AC-1–AC-8 hold; the gates in EPV-SPEC-001 V-6 pass.

## Members
- EPV-PLAN-001 — core assessment (Task 1; Tasks 2–3 moved, EPV-ADR-011) — coded (35ce471)
- EPV-PLAN-002 — risk verdict, NSA tiering, audit, CLI and GUI — coded (b7edb27)

## Closure
- Review: Claude (Opus), 2026-12-03, verdict "With fixes" (0 Critical, 3 Important, 7 Minor; 10 declined-to-judge lines). Local evidence: .superpowers/sdd/eff-001-crypto-assessment/closure-review.md (untracked).
- Remediation (one round, Sonnet implementer, directed by Jared: "Remediate all findings"): rulings EPV-ADR-021..035; code commits f5de5ca..d57a175; records fixes for EPV-REQ-002 tiering and stale ADR text. Every finding fixed; none left open.
- Declined-to-judge lines ruled: EPV-ADR-021 (exit code, supersedes EPV-ADR-016), EPV-ADR-027 (`--out` ANSI, fixed), EPV-ADR-028 (unsent root, deferred), EPV-ADR-029 (self-signed heuristic, declined); the rest are governed by EPV-ADR-002, -006, -010, -101, EPV-SPEC-001, EPV-SPEC-103, ARC-REQ-007 FR-4, or owner UAT.
- Private path in EPV-ADR-002 (review Important 3) removed from branch history before any push; commit citations in records remapped.
- Gates after remediation: cargo test/clippy/fmt/no-default-features, GUI typecheck and build pass; check-records --base f65bd29: 0 failures. Live evidence: docs/evidence/EPV-EFF-001-remediation/ (untracked).
- Pending: Jared's UAT (EPV-REQ-001 AC-5/AC-6, EPV-REQ-002 AC-6, EPV-REQ-003 AC-6–AC-8, plus GUI changes from EPV-ADR-030/031/032) and acceptance.
