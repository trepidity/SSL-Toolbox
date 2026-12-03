---
id: EPV-SPEC-001
type: specification
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification]
depends_on: [EPV-REQ-001, EPV-REQ-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Endpoint crypto assessment: weak crypto, RSA/EC exposure and PQ readiness

## Scope
- Included: new data on `TlsCheckResult` and `CertDetails`; the pure `ssl_toolbox_core::assessment::assess` function; probe-handshake changes in `ssl_toolbox_core::tls`; SMTP result construction; audit snapshot and comparison; CLI and GUI rendering.
- Excluded: exit codes (EPV-ADR-004; opt-in `--fail-on` in EPV-SPEC-002); PQ key generation; composite certificate OIDs (reported Unknown).
- Builder's discretion: how the SPKI algorithm is extracted (PKey id, DER OID walk or both), as long as the output values below hold; internal helper names; test fixture construction.

## Governing Records
- EPV-REQ-001 — weak protocol, cipher and certificate detection.
- EPV-REQ-002 — RSA/EC exposure and PQ readiness.
- EPV-ADR-001 — negotiated group via `SSL_get0_group_name`; per-group ML-KEM probes in full scan.
- EPV-ADR-002 — RSA/EC/FFDH key exchange and RSA/EC/EdDSA/DSA certificate keys are Critical.
- EPV-ADR-003 — probe handshakes run at OpenSSL security level 0 with a permissive cipher list.
- EPV-ADR-004 — findings do not change exit codes.
- EPV-ADR-005 — the assessment is computed in core and carried inside `TlsCheckResult`.
- EPV-ADR-006 … EPV-ADR-009 — unloadable weak suites, CBC finding scope, legacy-only endpoints, finding wording.
- EPV-SPEC-102 — report fields; EPV-SPEC-103 — full-scan model; ARC-REQ-007 — front-end parity.

## Inputs and Outputs
New types in `ssl_toolbox_core::cert_types` (re-exported from the crate root). All derive `Debug, Clone, PartialEq, Eq, Serialize, Deserialize`; enums also `Copy` and serialize as their variant name (e.g. `"Critical"`). Field names are snake_case on the wire.

| Name | Direction | Type or shape | Constraints |
| --- | --- | --- | --- |
| `FindingSeverity` | output | enum `Info`, `Warning`, `Critical` | Ord: Critical > Warning > Info |
| `FindingCategory` | output | enum `Protocol`, `Cipher`, `KeyExchange`, `Certificate` | sort order is declaration order |
| `PqStatus` | output | enum `Vulnerable`, `Hybrid`, `PostQuantum`, `Unknown` | |
| `SecurityFinding` | output | `{ code: String, severity, category, subject: String, message: String }` | `code` is one of the codes in *Classification*; `subject` names the protocol, suite, group or certificate |
| `PqReadiness` | output | `{ key_exchange: PqStatus, key_exchange_detail: String, authentication: PqStatus, authentication_detail: String, pq_safe: bool, negotiated_key_exchange: String }` | Default: Unknown, "", Unknown, "", false, ""; `negotiated_key_exchange` (`#[serde(default)]`) is the Negotiated Connection box text — EPV-ADR-031, proposed |
| `CryptoAssessment` | output | `{ findings: Vec<SecurityFinding>, pq: PqReadiness }` | `Default`; findings sorted severity desc, then category, then insertion order |
| `KeyExchangeGroupProbe` | output | `{ group: String, supported: bool }` | |
| `CertDetails.public_key_algorithm` | output | `String`, `#[serde(default)]` | One of `RSA`, `RSA-PSS`, `EC`, `Ed25519`, `Ed448`, `DSA`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-<params>` (e.g. `SLH-DSA-SHA2-128s`), else OpenSSL's short name for the OID, else `Unknown`. ML-DSA OIDs 2.16.840.1.101.3.4.3.17–19; SLH-DSA 2.16.840.1.101.3.4.3.20–31 |
| `TlsCheckResult.key_exchange_group` | output | `Option<String>`, `#[serde(default)]` | `SSL_get0_group_name` of the default handshake; `None` when OpenSSL returns NULL (e.g. static RSA key exchange) |
| `TlsCheckResult.pq_group_probes` | output | `Vec<KeyExchangeGroupProbe>`, `#[serde(default)]` | Populated by HTTPS/LDAPS when TLS 1.3 is supported (EPV-ADR-010); else empty |
| `TlsCheckResult.assessment` | output | `CryptoAssessment`, `#[serde(default)]` | Set by every `connect_and_check*` before returning: `assess(&result)` |
| `assess` | function | `pub fn assess(result: &TlsCheckResult) -> CryptoAssessment` in `ssl_toolbox_core::assessment` | Pure; reads `cipher`, `version_support`, `cipher_scan`, `cert_chain`, `key_exchange_group`, `pq_group_probes`; ignores `assessment` |

### Classification
Cipher names may be IANA (`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`) or OpenSSL (`ECDHE-RSA-AES128-SHA`); matching is case-insensitive and handles both. Applied to the negotiated suite and every suite in `cipher_scan[*].supported_ciphers`; one finding per (code, suite name), deduplicated; subject `<suite> (<protocol>)`.

| Code | Severity | Category | Fires when |
| --- | --- | --- | --- |
| `LEGACY_PROTOCOL` | Critical | Protocol | `version_support` has TLS 1.0 or TLS 1.1 supported (one finding each); or `version_support` empty and negotiated protocol is `SSLv3`, `TLSv1` or `TLSv1.1` |
| `NO_TLS13` | Warning | Protocol | Negotiated protocol is not `TLSv1.3` and either `version_support` is empty or it reports TLS 1.3 unsupported (a negotiated TLS 1.3 proves support — EPV-ADR-024, proposed). Message says PQ hybrid key exchange requires TLS 1.3 |
| `WEAK_CIPHER` | Critical | Cipher | NULL, EXPORT/`EXP`, anonymous (`_anon_`, `ADH-`, `AECDH-`), RC4, single DES, 3DES (`3DES`, `DES-CBC3`, `DES_EDE`), RC2, IDEA, MD5 MAC, or secret bits < 128 (bits 0 with name `Unknown` excluded) |
| `CBC_MODE_CIPHER` | Warning | Cipher | CBC block-cipher suite only (stream and NULL suites excluded) — EPV-ADR-007, proposed |
| `NO_FORWARD_SECRECY` | Warning | Cipher | Static RSA key exchange: IANA `TLS_RSA_WITH_`; OpenSSL name not starting `ECDHE-`, `DHE-`, `EDH-`, `ADH-`, `AECDH-` and not a TLS 1.3 suite |
| `TRUNCATED_TAG_CIPHER` | Warning | Cipher | `CCM_8` / `CCM8` |
| `LEGACY_ONLY_ENDPOINT` | Critical | Protocol | Default handshake failed twice and the probe-profile fallback succeeded (HTTPS/LDAPS) — EPV-ADR-008, EPV-ADR-023, proposed |
| `CLASSICAL_KEY_EXCHANGE` | Critical | KeyExchange | Key exchange status Vulnerable and not interim (tiering: EPV-SPEC-002, EPV-ADR-002). Subject: the group, or the suite's key exchange for TLS ≤ 1.2 with no group |
| `PQ_KEY_EXCHANGE` | Info | KeyExchange | Key exchange status Hybrid or PostQuantum; subject lists the PQ group(s) observed |
| `KEY_EXCHANGE_UNKNOWN` | Warning | KeyExchange | Key exchange status Unknown |
| `WEAK_RSA_KEY` | Critical | Certificate | `RSA`/`RSA-PSS` and bits < 2048 |
| `WEAK_EC_KEY` | Critical | Certificate | `EC` and bits < 256 |
| `DSA_KEY` | Critical | Certificate | `DSA` |
| `WEAK_SIGNATURE` | Critical | Certificate | Signature algorithm contains md2, md4, md5 or sha1 (case-insensitive) and the cert is not self-signed (`common_name == issuer`, as `display.rs::is_self_signed`) |
| `RSA_EC_CERTIFICATE_KEY` | Critical | Certificate | Tiered by EPV-SPEC-002 / EPV-ADR-002: Critical tier only (DSA, EdDSA, EC other than P-384/P-521); RSA ≥ 2048 and P-384/P-521 become `INTERIM_CERTIFICATE_KEY` (Warning) |

Messages, derived subjects and detail strings: as implemented in `assessment.rs` — EPV-ADR-009, proposed. Protocols in subjects and messages read `SSL 3.0`/`TLS 1.0`…`TLS 1.3` — EPV-ADR-026, proposed. Certificate subject: `<position> <common_name>` where position is `leaf`, `intermediate N` or `root` by chain index (last cert self-signed = `root`).

Key exchange status:
- Group name contains `MLKEM` (case-insensitive) with a classical prefix (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, …) → Hybrid; pure `MLKEM512/768/1024` → PostQuantum; any other group (`x25519`, `x448`, `secp*`, `prime256v1`, `brainpool*`, `ffdhe*`) → Vulnerable.
- Group `None`: TLS 1.2 or older suite → Vulnerable (detail names ECDHE, DHE or RSA from the suite); otherwise Unknown.
- When a group was negotiated, status is that group's classification; probe-accepted groups are capability only (EPV-ADR-022, proposed). When none was negotiated, status is the best of every supported `pq_group_probes` entry and the suite rule (PostQuantum > Hybrid > Vulnerable > Unknown). Detail: `<negotiated group or "none">` plus `; server also accepts <groups>` when probes add groups.

Authentication status, over every cert in `cert_chain`: empty chain → Unknown. Each cert contributes its key algorithm, and its signature algorithm unless self-signed. PostQuantum only if every contribution is ML-DSA/SLH-DSA (signature names containing `ML-DSA`/`MLDSA`/`SLH-DSA`/`SLHDSA`); Vulnerable if any contribution is RSA/EC/EdDSA/DSA (key algorithms above; signatures containing `RSA`, `ecdsa`, `ED25519`, `ED448`, `DSA` not preceded by `ML-`/`SLH-`); otherwise Unknown. Detail lists the leaf key (`RSA 2048`), and `chain signed with <alg>` for distinct classical signatures.

`pq_safe = key_exchange ∈ {Hybrid, PostQuantum} && authentication == PostQuantum`.

## States and Transitions
None.

## Interfaces
| Interface | Participants | Contract |
| --- | --- | --- |
| Default handshake (`connect_and_check`, SMTP, SQL Server) | core → server | Unchanged: OpenSSL 3.5 defaults (offers X25519MLKEM768 first). After handshake `key_exchange_group` is read with `SSL_get0_group_name` (openssl-sys, `ossl320`) |
| Probe handshakes (`probe_tls_versions`, cipher scan, group probes) | core → server | Security level 0; version probes use cipher list `ALL:COMPLEMENTOFALL:@SECLEVEL=0` (TLS ≤1.2) and default TLS 1.3 suites. EPV-ADR-003 |
| Full-scan cipher lists | core | TLS 1.0/1.1 and TLS 1.2 lists gain weak suites: `RC4-SHA`, `RC4-MD5`, `ECDHE-RSA-RC4-SHA`, `ECDHE-ECDSA-RC4-SHA`, `DES-CBC-SHA`, `EDH-RSA-DES-CBC-SHA`, `EDH-RSA-DES-CBC3-SHA`, `ECDHE-RSA-DES-CBC3-SHA`, `IDEA-CBC-SHA`, `SEED-SHA`, `NULL-SHA`, `NULL-MD5`, `NULL-SHA256` (1.2 only), `EXP-RC4-MD5`, `EXP-DES-CBC-SHA`, `ADH-AES128-SHA`, `ADH-AES256-GCM-SHA384` (1.2 only), `AECDH-AES128-SHA`. The locally-testable filter (now evaluated at security level 0) still drops what the vendored build lacks; `tested_cipher_count` changes accordingly |
| Group probes | core → server | HTTPS/LDAPS, TLS 1.3 supported (every check since EPV-ADR-010, proposed; originally full scan only): for each of `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512`, `MLKEM768`, `MLKEM1024` accepted locally by `set_groups_list`, a TLS 1.3-pinned handshake with only that group; `supported` = handshake succeeded |
| SMTP result | core | `connect_and_check_smtp` builds its result with `tls::check_result_from_tls_stream`, so the cipher uses the standard name (EPV-SPEC-102) and gains `key_exchange_group` |
| Audit snapshot | ops | `ValidationSnapshot` gains `#[serde(default)] assessment_recorded: bool` (true for new snapshots), `key_exchange_group: Option<String>`, `pq_safe: bool`, `finding_codes: Vec<String>` (`"<CODE> <subject>"`, sorted). Comparison runs only when both snapshots have `assessment_recorded`: `Key exchange group changed from X to Y.`, `PQ-safe changed from no to yes.`, and `compare_set` on findings labelled `Security findings` |
| CLI `render_tls_check_result` | CLI | "Negotiated Connection" gains `│  Key Exchange: <group or Unknown>`. Full-scan section lists group probes as `│  [+] X25519MLKEM768: Yes` under `PQ key exchange groups`. New box `┌─ Security Assessment ─` after validation: `│  Key Exchange:   <Status> — <detail>`, `│  Authentication: <Status> — <detail>`, `│  PQ-safe:        YES/NO` (green/red), blank line, then one line per finding `│  [CRITICAL] <subject>: <message>` (red), `[WARNING]` (yellow), `[INFO]` (plain); `│  No weak protocols, ciphers or keys found.` when no Critical/Warning |
| CLI cert lines | CLI | `Public Key Bits: N` becomes `Public Key: <public_key_algorithm> <bits>-bit` (algorithm `Unknown` when empty) |
| GUI `types.ts` + Verify view | GUI | `types.ts` mirrors every new type and field. Verify view shows a "Security assessment" panel: three verdict rows (key exchange, authentication, PQ-safe) with `Badge` tones (PostQuantum/Hybrid/yes → good, Vulnerable/no → bad, Unknown → neutral), findings list Critical first with tone per severity, key exchange group in the negotiated-connection list, and group probes as pills in the full-scan panel. Cert views show `public_key_algorithm` next to key bits |

## Error Behavior
| Condition | Observable response | Recovery or retry |
| --- | --- | --- |
| `SSL_get0_group_name` returns NULL | `key_exchange_group = None`; status from suite per Classification | None |
| A group not supported by the vendored OpenSSL | Probe omitted from `pq_group_probes` | None |
| Old audit entries without assessment fields | No assessment comparison lines; no spurious changes | Next run compares |
| Old JSON without new fields | Deserializes with defaults | None |
| Default handshake fails (HTTPS/LDAPS) | Retry once with the default profile (EPV-ADR-023; a DNS/TCP-connect failure returns at once); if that fails, retry with probe profile; on success assess and add `LEGACY_ONLY_ENDPOINT`; else original error — EPV-ADR-008, proposed | None |
| Suite not loadable by the vendored OpenSSL (RC4, DES, 3DES, IDEA, SEED, EXPORT) | Not probed by the full scan; classified only if negotiated — EPV-ADR-006, proposed | None |

## Verification Obligations
1. V-1 — EPV-REQ-001 AC-1, AC-2, AC-4 and EPV-REQ-002 AC-1–AC-4 using unit tests of `assess` with constructed results; expected exact finding codes, severities and order (`assert_eq!`).
2. V-2 — EPV-REQ-001 AC-3 and EPV-REQ-002 AC-5 using loopback `SslAcceptor` servers in a core integration test; expected exact probe results.
3. V-3 — `public_key_algorithm` for RSA, EC, Ed25519 and ML-DSA-65 certificates generated in-test; expected exact strings.
4. V-4 — Audit comparison: old snapshot without assessment → no new lines; changed group → exact line; verified by ops unit tests.
5. V-5 — CLI rendering: exact presence and order of the Security Assessment lines; display unit test.
6. V-6 — Gates: `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, `cargo fmt --all --check`, `cargo check -p ssl-toolbox --no-default-features`, `npm run typecheck` in `crates/ssl-toolbox-gui/ui`.
7. V-7 — UAT: EPV-REQ-001 AC-5, AC-6; EPV-REQ-002 AC-6 against a public hybrid-capable endpoint.

## Evidence
None.

## Open Questions
None.
