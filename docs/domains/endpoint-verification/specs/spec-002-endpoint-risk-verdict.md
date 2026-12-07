---
id: EPV-SPEC-002
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-003, EPV-SPEC-001]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Endpoint risk verdict, NSA-tiered RSA/EC findings and CLI PQ checks

## Scope
- Included: additions to EPV-SPEC-001's types and classification; the risk verdict; default ML-KEM group probes; CLI `--fail-on` and verdict rendering; audit snapshot of the verdict; GUI verdict banner. Everything EPV-SPEC-001 says still holds unless changed here.
- Excluded: batch scanning, JSON output.
- Builder's discretion: curve-name extraction method; verdict reason ordering beyond the rule below.

## Governing Records
- EPV-REQ-003 — the at-risk obligation.
- EPV-SPEC-001 — base contract (types, codes, probes, audit, CLI, GUI).
- EPV-ADR-002 — NSA tiering. EPV-ADR-004 — `--fail-on`, exit 3. EPV-ADR-010 — default group probes. EPV-ADR-012 — validation failures in the verdict. EPV-ADR-009 — wording lives in `assessment.rs`; front-ends render verbatim.

## Inputs and Outputs
| Name | Direction | Type or shape | Constraints |
| --- | --- | --- | --- |
| `CertDetails.public_key_curve` | output | `Option<String>`, `#[serde(default)]` | EC keys only: `P-256`, `P-384`, `P-521` for the NIST curves, else OpenSSL's short name (e.g. `brainpoolP384r1`); `None` otherwise |
| `RiskLevel` | output | enum `NotAtRisk`, `Interim`, `AtRisk` (variant-name strings) | Ord: AtRisk > Interim > NotAtRisk |
| `EndpointRisk` | output | `{ level: RiskLevel, at_risk: bool, reasons: Vec<String> }` | `Default`: NotAtRisk, false, empty — only for deserializing old data |
| `CryptoAssessment.risk` | output | `EndpointRisk`, `#[serde(default)]` | Always computed by `assess` |

### Classification changes to EPV-SPEC-001
| Code | Severity | Category | Fires when |
| --- | --- | --- | --- |
| `CLASSICAL_KEY_EXCHANGE` | Critical | KeyExchange | Status Vulnerable and the group is not interim: X25519, X448, P-256/secp256r1/prime256v1, any other curve except P-384/P-521, `ffdhe2048`, static RSA, or groupless TLS ≤1.2 ECDHE/ECDH, or DHE below 3072 bits or of unknown size (EPV-ADR-025) |
| `INTERIM_KEY_EXCHANGE` (new) | Warning | KeyExchange | Status Vulnerable and the group is `secp384r1`, `secp521r1`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144` or `ffdhe8192`, or groupless DHE with `peer_temp_key_bits` ≥ 3072 (EPV-ADR-025) (case-insensitive; `P-384`/`P-521` aliases — EPV-ADR-015, proposed) |
| `RSA_EC_CERTIFICATE_KEY` | Critical | Certificate | Key is DSA, Ed25519, Ed448, EC with `public_key_curve` not `P-384`/`P-521` (incl. `None`), or RSA below 2048 (also `WEAK_RSA_KEY`) — EPV-ADR-013, proposed |
| `INTERIM_CERTIFICATE_KEY` (new) | Warning | Certificate | Key is RSA/RSA-PSS ≥ 2048 bits, or EC P-384/P-521. RSA 2048 message names it the legacy minimum and RSA-3072/P-384 the interim floor |
| `WEAK_EC_KEY` | Critical | Certificate | EC under 256 bits (unchanged; also gets `RSA_EC_CERTIFICATE_KEY`) |
| `CERTIFICATE_INVALID` (new) | Critical | Certificate | `validation` is Some and a present check has `passed == false` (an absent check, e.g. `chain_valid: None` under `--no-verify` per EPV-ADR-030, never fires); one finding per failed check; subject `hostname`, `expiry` or `chain`; message is that check's own message |
`PQ_KEY_EXCHANGE` stays Info; its message adds `(CNSA 2.0 grade)` when any listed group (negotiated or probe-accepted) is `SecP384r1MLKEM1024` or `MLKEM1024` — EPV-ADR-014, proposed.

### Verdict
- `level`: `AtRisk` if any finding is Critical; else `Interim` if any is Warning; else `NotAtRisk`. `at_risk = level == AtRisk`.
- `reasons`: `"<CODE> <subject>"` for each finding of the deciding severity (Critical for AtRisk, Warning for Interim), in finding order; empty for NotAtRisk.

## States and Transitions
None.

## Interfaces
| Interface | Participants | Contract |
| --- | --- | --- |
| Group probes | core → server | `connect_and_check` runs `probe_pq_groups` whenever TLS 1.3 is supported, with or without `full_scan` (EPV-ADR-010). SMTP/SQL Server unchanged (negotiated group only) |
| Audit snapshot | ops | `ValidationSnapshot` gains `#[serde(default)] risk_level: Option<RiskLevel>`; comparison when both are Some: `Risk level changed from <A> to <B>.` (labels `at risk`, `interim`, `not at risk`) |
| CLI verdict | CLI | First lines inside `┌─ Security Assessment ─`: `│  Verdict:        AT RISK` (red) / `INTERIM — stopgap crypto, plan migration` (yellow) / `NOT AT RISK` (green), then the EPV-SPEC-001 lines. For AtRisk/Interim, the reasons are the CRITICAL/WARNING finding lines already printed (no duplicate list) |
| CLI PQ probes | CLI | The `PQ key exchange groups` block (EPV-SPEC-001) renders whenever `pq_group_probes` is non-empty, in its own box `┌─ Post-Quantum Key Exchange ─` placed after `TLS Version Support`, not only under full scan |
| CLI `--fail-on` | CLI | `verify-https`, `verify-ldaps`, `verify-smtp`, `verify-sql-server` accept `--fail-on <at-risk|interim>` (clap `ValueEnum`). After rendering, exit 3 if `level >= threshold` (`interim` threshold: Interim or AtRisk). Help text: `Exit with status 3 when the endpoint risk is at or above this level` |
| CLI cert lines | CLI | `Public Key: <algorithm>[ <curve>] <bits>-bit` (curve shown for EC) |
| GUI | GUI | `types.ts` mirrors `public_key_curve`, `RiskLevel`, `EndpointRisk`, `risk`. Verify view: verdict banner at the top of results (AtRisk bad, Interim warn, NotAtRisk good tone) with reasons; PQ group probes shown whenever present |

## Error Behavior
| Condition | Observable response | Recovery or retry |
| --- | --- | --- |
| Old JSON / audit entry without `risk` | Default `NotAtRisk`/None; no comparison line | Next run |
| `--fail-on` with a failed connection | Error printed, exit 1 (no verdict), with or without `--fail-on` — EPV-ADR-021, proposed | None |
| `--no-verify` | Chain trust validation is skipped (`chain_valid: None`); no `CERTIFICATE_INVALID` finding has subject `chain`. Hostname and expiry still run; each failure produces a Critical `CERTIFICATE_INVALID` finding and contributes to the verdict (EPV-ADR-030). Other assessment findings and the `--fail-on` policy are unchanged. | None |

## Verification Obligations
1. V-1 — EPV-REQ-003 AC-1–AC-5 by unit tests of `assess` (exact codes, severities, level, reasons).
2. V-2 — `public_key_curve` for P-256, P-384 and an Ed25519 cert (None) by x509 tests.
3. V-3 — Default group probes: loopback TLS 1.3 server restricted to `X25519MLKEM768`, `connect_and_check(.., full_scan=false)` reports it supported.
4. V-4 — CLI: display test for the verdict lines; integration test for `--fail-on` exit 3 vs 0 against a loopback server (or the ops/CLI seam the crate already tests).
5. V-5 — Audit comparison test for a risk change and for old entries.
6. V-6 — Gates as EPV-SPEC-001 V-6.
7. V-7 — UAT: EPV-REQ-003 AC-6–AC-8.

## Evidence
None.

## Open Questions
None.
