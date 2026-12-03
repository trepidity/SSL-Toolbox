---
id: EPV-EFF-001
type: effort
domain: endpoint-verification
status: building
owner: Jared
base: f65bd29
review: yes
members: [EPV-PLAN-001]
---
# Weak-crypto and post-quantum readiness checks for endpoint verification

## Outcome
Verifying any endpoint in SSL-Toolbox tells you which weak protocols, ciphers and certificate crypto it uses, where it still depends on RSA or elliptic-curve cryptography, and whether it is post-quantum safe.
Jared, 2026-12-03: "Add a check to SSLToolbox for weak cyphers, and include checks for what is mentioned in this X post. Add checks for post quantum safe"

## Done When
1. EPV-REQ-001 AC-1–AC-6 and EPV-REQ-002 AC-1–AC-6 hold; the gates in EPV-SPEC-001 V-6 pass.

## Members
- EPV-PLAN-001 — assessment in core, audit, CLI and GUI — open

## Closure
None.
