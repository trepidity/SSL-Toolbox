# Chain-only `--no-verify`: owner UAT checklist

**Owner:** Jared. **Manual execution and behavioral acceptance:** pending.

This guide makes the chain-only contract in [EPV-SPEC-106](../domains/endpoint-verification/specs/spec-106-no-verify-semantics.md) executable for review. It is a tracked guide, not a governing record or an acceptance record. Its 16 cases cover this correction; they do not replace the broader outstanding acceptance criteria in [EPV-EFF-001](../domains/endpoint-verification/efforts/eff-001-crypto-assessment.md). Automated gates and owner acceptance are separate under [ARC-ADR-001](../domains/architecture/decisions/adr-001-verification-mode-hybrid.md).

## Expected contract

For every successfully constructed current report, hostname and leaf validity checks run. `--no-verify` skips only the post-handshake chain trust check:

| Result | Normal run | With `--no-verify` |
| --- | --- | --- |
| `validation` | Present | Present |
| `hostname_match`, `expiry_check` | Present and evaluated | Present and evaluated |
| `chain_valid` | Present and evaluated | `None`; JSON `null` |
| Failed retained check | Critical `CERTIFICATE_INVALID` | Critical `CERTIFICATE_INVALID` |
| Skipped chain | Not applicable | `not checked (--no-verify)`; no certificate-invalid `chain` finding |

The date check applies to the leaf's not-before and not-after values. It does not independently check intermediate/root dates when chain validation is skipped. Every failed present check contributes its own original message and subject (`hostname`, `expiry`, or `chain`). Failed hostname/expiry checks make the verdict `AT RISK` even when chain validation is skipped. Other crypto findings remain eligible; valid leaf checks do not guarantee a clean overall verdict.

The probe handshake itself is unverified in both modes. A certificate validation failure normally produces a report; it is different from an unrecovered connection, SMTP/TDS upgrade, or TLS-handshake failure.

## Build and automated evidence

Use the PR checkout and its lockfiles. Follow the platform prerequisites in [README](../../README.md), including the native Tauri/webview dependencies for GUI work. From the repository root:

```sh
npm --prefix crates/ssl-toolbox-gui/ui ci
npm --prefix crates/ssl-toolbox-gui/ui run build
cargo build --locked -p ssl-toolbox
cargo test --locked --workspace
cargo clippy --locked --workspace -- -D warnings
cargo fmt --all --check
cargo check --locked -p ssl-toolbox --no-default-features
npm --prefix crates/ssl-toolbox-gui/ui run typecheck
```

Run the repository's official `check-records` validator with the actual PR base using the installed `superpowers-core:project-records` skill. Record an unavailable tool or missing prerequisite explicitly. Supplemental record checks do not establish that the official gate passed.

For a focused check of the existing regression coverage:

```sh
cargo test --locked -p ssl-toolbox-core --test tls_probes no_verify_
cargo test --locked -p ssl-toolbox-core --lib chain_not_checked_still_reports_hostname_and_expiry_failures
cargo test --locked -p ssl-toolbox-core --lib each_failed_validation_check_is_its_own_finding_in_check_order
cargo test --locked -p ssl-toolbox-core --test tls_probes smtp_result_uses_standard_cipher_name_and_records_group
cargo test --locked -p ssl-toolbox --bin ssl-toolbox no_verify_help_text_names_chain_validation_only
cargo test --locked -p ssl-toolbox --bin ssl-toolbox render_validation_shows_an_unchecked_chain_as_not_checked
cargo test --locked -p ssl-toolbox --test fail_on
```

Retain test names/counts: a filter matching zero tests is not coverage. These commands are instructions, not claims of successful execution. The PR's verification evidence must name the actual commit, commands, results, and any blocked checks. Leave all manual cases below pending until they are performed.

To start the desktop app, with the Tauri CLI installed:

```sh
cd crates/ssl-toolbox-gui
cargo tauri dev
```

Return to the repository root for the remaining shell commands.

## Controlled endpoints and evidence capture

Use endpoints you control or are authorized to inspect. Prepare stable fixtures with matching DNS names and deliberately different certificates. Do not assume a public test site's certificate, protocol settings, or availability will remain unchanged between runs.

Prepare these leaf variants: currently valid/trusted, currently valid/untrusted, wrong hostname, coherently expired, coherently not-yet-valid, and wrong hostname plus invalid dates. Use intervals comfortably away from the current time: for example, expired from 30 days ago to one day ago; future from one day ahead to 30 days ahead. Record the fingerprint and interval of the leaf actually presented. The untrusted test CA must remain untrusted in the selected environment; this checklist does not require changing the trust store.

For protocol coverage, provide HTTPS, LDAPS, SMTP with STARTTLS, SQL Server direct TLS (TDS 8.0 strict mode), and SQL Server PRELOGIN/TDS 7.x endpoints. SQL routes are selected by server configuration and the existing connector fallback; there is no CLI route-selection flag. Record the server configuration or transport trace that establishes which route was exercised. Do not claim both SQL routes from one successful connection.

Run the following in **Bash** from the repository root. It preserves nonzero process exits without losing them to a pipeline. Evidence is untracked and must not be committed.

```bash
NV_BIN="$PWD/target/debug/ssl-toolbox"
NV_EVIDENCE="$PWD/docs/evidence/no-verify-uat/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$NV_EVIDENCE"
git rev-parse HEAD > "$NV_EVIDENCE/commit.txt"

# Replace these examples with your controlled fixture names and actual ports.
NV_TRUSTED_HOST='trusted.example.test'
NV_UNTRUSTED_HOST='untrusted.example.test'
NV_WRONG_HOST='wrong-name.example.test'
NV_EXPIRED_HOST='expired.example.test'
NV_FUTURE_HOST='future.example.test'
NV_COMBINED_HOST='wrong-name-expired.example.test'
NV_HTTPS_PORT=443

nv_run() {
    local nv_case="$1" nv_command="$2" nv_host="$3" nv_port="$4" nv_exit
    shift 4
    if "$NV_BIN" "$nv_command" --host "$nv_host" --port "$nv_port" \
        --out "$NV_EVIDENCE/$nv_case.report.txt" "$@" \
        > "$NV_EVIDENCE/$nv_case.stdout.txt" \
        2> "$NV_EVIDENCE/$nv_case.stderr.txt"; then
        nv_exit=0
    else
        nv_exit=$?
    fi
    printf 'case=%s exit=%s\n' "$nv_case" "$nv_exit" \
        | tee "$NV_EVIDENCE/$nv_case.exit.txt"
}
```

The `.example.test` names are placeholders, not configured endpoints. Use a unique case ID for each run so evidence is not overwritten. Inspect the saved report and stdout/stderr after each command. On Windows, use the corresponding `.exe` binary and shell/path conventions, or run equivalent commands in a suitable Bash environment.

The CLI prints finding severity, subject and message rather than the literal finding code. To check codes after a run, inspect its audit entry's `result.finding_codes` for strings such as `CERTIFICATE_INVALID hostname`. The audit sorts those strings; use the report/core result, not audit ordering, to check hostname-before-expiry order. This optional Python 3 command displays the latest matching entry; confirm its timestamp and `kind` belong to the run being reviewed:

```bash
python3 - "$NV_WRONG_HOST" "$NV_HTTPS_PORT" <<'PY'
import json
import pathlib
import sys

entries = [json.loads(line) for line in
           (pathlib.Path.home() / ".ssl-toolbox/validation-log.jsonl").read_text().splitlines()
           if line.strip()]
matches = [entry for entry in entries
           if entry["host"] == sys.argv[1] and entry["port"] == int(sys.argv[2])]
if not matches:
    raise SystemExit("No matching audit entry; check the endpoint and execution evidence.")
print(json.dumps(matches[-1], indent=2))
PY
```

## Sixteen-case checklist

The case IDs identify this checklist, not new governing records. Mark each case **pass**, **fail**, **not run**, or **unavailable with reason** in the execution record below.

### DOC-01 — Record and approval consistency

- [ ] Read SPEC-106, SPEC-102, SPEC-002, SPEC-104, REQ-101, ADR-012, ADR-020/030, and the domain index. Confirm the current contract is chain-only and the old all-checks description is clearly historical. Verify the actual PR diff, references and lifecycle links. ADR-030 remains proposed; EFF-001 remains closing; owner UAT is still pending. Record the official records-check result separately from this review.

### NV-01 — Trusted default-path control

```bash
nv_run NV-01 verify-https "$NV_TRUSTED_HOST" "$NV_HTTPS_PORT"
```

- [ ] Hostname, expiry and chain all pass. No `CERTIFICATE_INVALID` finding; connection and presented-chain details are available. Other crypto findings can still affect the verdict. Exit is 0 without a threshold.

### NV-02 — Trust-only difference

```bash
nv_run NV-02-default verify-https "$NV_UNTRUSTED_HOST" "$NV_HTTPS_PORT"
nv_run NV-02-skipped verify-https "$NV_UNTRUSTED_HOST" "$NV_HTTPS_PORT" --no-verify
```

- [ ] Both runs use the same currently valid, correctly named leaf. Default reports a failed chain and a `CERTIFICATE_INVALID` finding for `chain`. Flagged reports passing hostname/expiry, an unchecked chain and no certificate-invalid finding. Certificate/crypto details remain in both. Both runs exit 0 without a threshold.

### NV-03 — Wrong hostname remains a failure

```bash
nv_run NV-03 verify-https "$NV_WRONG_HOST" "$NV_HTTPS_PORT" --no-verify
```

- [ ] Hostname fails, expiry passes, chain is unchecked; the certificate-invalid subjects are exactly `hostname`. Its Critical finding keeps the hostname-check message, and the verdict is `AT RISK`.

### NV-04 — Expired leaf remains a failure

```bash
nv_run NV-04 verify-https "$NV_EXPIRED_HOST" "$NV_HTTPS_PORT" --no-verify
```

- [ ] Matching hostname passes. Expiry fails with the expired message; chain is unchecked; the certificate-invalid subjects are exactly `expiry`. Verdict is `AT RISK`. Confirm not-before precedes not-after in the actual expired fixture.

### NV-05 — Not-yet-valid leaf remains a failure

```bash
nv_run NV-05 verify-https "$NV_FUTURE_HOST" "$NV_HTTPS_PORT" --no-verify
```

- [ ] Matching hostname passes. Expiry fails with the not-yet-valid message; chain is unchecked; the certificate-invalid subjects are exactly `expiry`. Verdict is `AT RISK`.

### NV-06 — Both retained checks fail independently

```bash
nv_run NV-06 verify-https "$NV_COMBINED_HOST" "$NV_HTTPS_PORT" --no-verify
```

- [ ] Certificate-invalid subjects are `hostname`, then `expiry`; both findings are Critical and keep their original check messages. No certificate-invalid `chain` finding. Both retained failures contribute reasons to `AT RISK`.

### NV-07 — Serialized result and persisted audit

- [ ] Use automated serialized-result evidence or an inspected GUI/core response to confirm `validation` is an object, both leaf subchecks are objects, and `chain_valid` is explicit JSON `null`. Inspect the corresponding entry in `~/.ssl-toolbox/validation-log.jsonl`: `certificate_validation_requested` is false and leaf summaries remain available while the chain summary is null. Match the entry by endpoint and timestamp. The stored flag name is unchanged. There is no CLI `--json` option; do not infer the entire core wire shape from the different audit-summary shape.

### NV-08 — Probes and full scan retain their protocol scope

```bash
nv_run NV-08-default verify-https "$NV_TRUSTED_HOST" "$NV_HTTPS_PORT"
nv_run NV-08-skipped verify-https "$NV_TRUSTED_HOST" "$NV_HTTPS_PORT" --no-verify
nv_run NV-08-full-default verify-https "$NV_TRUSTED_HOST" "$NV_HTTPS_PORT" --full-scan
nv_run NV-08-full-skipped verify-https "$NV_TRUSTED_HOST" "$NV_HTTPS_PORT" --no-verify --full-scan
```

- [ ] Repeat this matrix for LDAPS. TLS-version results remain present. PQ probes run when TLS 1.3 support is established, within the locally understood group set; repeat against a TLS-1.2-only fixture and confirm no PQ probes. Cipher scans appear when requested. Record fixture settings instead of demanding identical live probe counts from independently changing servers.

### NV-09 — LDAPS, SMTP and both SQL routes

Set the actual fixture host and port for each command; the values below are examples:

```bash
nv_run NV-09-ldaps verify-ldaps 'ldap.example.test' 636 --no-verify
nv_run NV-09-smtp verify-smtp 'smtp.example.test' 587 --no-verify
nv_run NV-09-sql-direct verify-sql-server 'sql-direct.example.test' 1433 --no-verify
nv_run NV-09-sql-prelogin verify-sql-server 'sql-prelogin.example.test' 1433 --no-verify
```

- [ ] For **each route**, repeat NV-02 through NV-04 using that protocol's fixtures and unique case IDs. All successful reports retain hostname/expiry and explicitly skip chain trust. SMTP/SQL have no TLS-version, PQ-group, or cipher-scan results; only negotiated connection data is available. Confirm SMTP's STARTTLS sequence and the configured SQL route. SQL certificate inspection sends no LOGIN7. Shared-helper tests alone do not mark these real-protocol cases passed.

### NV-10 — Help and available flags

```bash
for nv_command in verify-https verify-ldaps verify-smtp verify-sql-server; do
    "$NV_BIN" "$nv_command" --help > "$NV_EVIDENCE/$nv_command.help.txt"
done
```

- [ ] All four show `Skip certificate chain (trust) validation`. Only HTTPS/LDAPS offer `--full-scan`. Confirm unsupported-option rejection through parser tests or help inspection; it is not a transport-error test.

### NV-11 — Retained failures and exit thresholds

```bash
nv_run NV-11-none verify-https "$NV_EXPIRED_HOST" "$NV_HTTPS_PORT" --no-verify
nv_run NV-11-at-risk verify-https "$NV_EXPIRED_HOST" "$NV_HTTPS_PORT" --no-verify --fail-on at-risk
nv_run NV-11-interim verify-https "$NV_EXPIRED_HOST" "$NV_HTTPS_PORT" --no-verify --fail-on interim
```

- [ ] Full report and `AT RISK` in all runs; captured exits are **0, 3, 3**. Repeat for wrong hostname. Confirm the retained-check finding is present, not merely an unrelated crypto reason. Automated controlled assessment/exit evidence must isolate the retained failure's contribution where other crypto findings already make a live endpoint at risk.

### NV-12 — Operational failures remain errors

- [ ] Use controlled refused-connection, failed SMTP STARTTLS, SQL refusal-to-negotiate-encryption and unrecovered TLS-failure fixtures. Run the appropriate `nv_run` command both normally and with `--no-verify`, with and without each `--fail-on` threshold. Each final operation failure produces error text, exit **1**, and no security verdict. If normal retry/fallback succeeds, assess its successful result instead. Do not use an arbitrary public host's outage as the fixture.

### NV-13 — CLI, saved report and audit labels

- [ ] Review the files from passing and failing flagged cases. Both leaf rows remain visible. Chain uses an unchecked marker and `not checked (--no-verify)`, never a pass. The saved report header reads `Chain validation: skipped (--no-verify)`; a normal run reads `enabled`. Saved reports contain no ANSI color escapes. Match findings to the retained check messages and match the audit entry to the run. A report's operation-success audit status does not mean its certificate findings passed.

### NV-14 — Owner GUI verification and History

- [ ] Jared opens Verify, selects the protocol and fixture, and turns off `Validate certificate chain (trust)`. Repeat correct-name, wrong-name, expired and future cases. Hostname/expiry stay visible; failing cases show `AT RISK` with the relevant reason; chain has skipped wording and styling. Confirm certificate and negotiated-connection details remain. In History, confirm `Chain validation: skipped (--no-verify)`. Repeat the applicable protocol routes. Capture screenshots and explicit owner disposition; a typecheck is not GUI acceptance.

### NV-15 — Conditional missing-peer-certificate edge

- [ ] If a supported controlled anonymous-TLS setup can complete without a peer certificate, inspect it with chain skipped. Expected: hostname and expiry are present failures saying `No peer certificate presented`, chain is absent, and both Critical findings make `AT RISK`. If the handshake cannot complete, NV-12 applies. Mark this edge unavailable if the local TLS configuration cannot exercise it. Separately retain automated evidence that historical/synthetic `validation: None` produces no certificate-invalid finding; that absent outer value is not the current successful `--no-verify` path.

## Execution and acceptance record

Store one record per case/run under the untracked evidence directory. Do not commit endpoint-specific evidence or credentials.

```text
Case/run ID:
Result: not run | pass | fail | unavailable with reason
Operator and execution time/timezone:
Commit/build; OS/OpenSSL context:
Command or GUI steps; protocol route and flags:
Endpoint, actual leaf fingerprint, not-before and not-after:
Trust/transport fixture setup:
Expected result:
Observed check states, certificate-invalid subjects/messages, verdict and exit:
Evidence paths (stdout/stderr/report/audit excerpt/screenshots/test output):
Defect or unavailable reason:
Owner disposition: pending | accepted | rejected
Owner name/date and exact scope of acceptance:
```

Filter machine-readable findings by `code == "CERTIFICATE_INVALID"` before comparing exact subjects; other findings must not be accidentally excluded. A skipped chain is not proof of trust. Runtime evidence, automated gates, and owner acceptance must each identify the build they concern. Keep [EFF-001](../domains/endpoint-verification/efforts/eff-001-crypto-assessment.md)'s broader UAT and acceptance pending until the owner explicitly disposes of those obligations.
