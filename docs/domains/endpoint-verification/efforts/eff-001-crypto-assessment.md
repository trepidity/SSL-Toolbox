---
id: EPV-EFF-001
type: effort
domain: endpoint-verification
status: building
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
- EPV-PLAN-002 — risk verdict, NSA tiering, audit, CLI and GUI — coded (c3753e3)

## Closure
None.
