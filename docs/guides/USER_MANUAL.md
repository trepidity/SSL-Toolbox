# ssl-toolbox User Manual

## Table of Contents

- [Getting Started](#getting-started)
  - [Installation](#installation)
  - [First Run](#first-run)
  - [Configuration](#configuration)
- [Interactive Mode](#interactive-mode)
- [CLI Commands](#cli-commands)
  - [init](#init)
  - [generate](#generate)
  - [new-config](#new-config)
  - [config](#config)
  - [view-config](#view-config)
  - [save-config](#save-config)
  - [pfx](#pfx)
  - [pfx-legacy](#pfx-legacy)
  - [view-cert](#view-cert)
  - [view-csr](#view-csr)
  - [view-pfx](#view-pfx)
  - [verify-https](#verify-https)
  - [verify-ldaps](#verify-ldaps)
  - [verify-smtp](#verify-smtp)
  - [convert](#convert)
  - [identify](#identify)
  - [ca list-profiles](#ca-list-profiles)
  - [ca submit](#ca-submit)
  - [ca collect](#ca-collect)
- [Configuration In Depth](#configuration-in-depth)
  - [Config File Locations](#config-file-locations)
  - [config.json Reference](#configjson-reference)
  - [sectigo.json Reference](#sectigojson-reference)
  - [Environment Variables](#environment-variables)
  - [Layering and Precedence](#layering-and-precedence)
- [Workflows](#workflows)
  - [Generate a CSR and Key](#workflow-generate-a-csr-and-key)
  - [Submit to Sectigo and Create PFX](#workflow-submit-to-sectigo-and-create-pfx)
  - [Verify a TLS Endpoint](#workflow-verify-a-tls-endpoint)
  - [Convert Certificate Formats](#workflow-convert-certificate-formats)
  - [Migrate a PFX to Legacy Format](#workflow-migrate-a-pfx-to-legacy-format)
- [OpenSSL Config File Format](#openssl-config-file-format)
- [Certificate Formats](#certificate-formats)
- [Troubleshooting](#troubleshooting)

---

## Getting Started

### Installation

**Build from source** (requires Rust 1.85+):

```bash
cargo build --release -p ssl-toolbox
```

The binary is at `target/release/ssl-toolbox`. Copy it to a directory on your `PATH`:

```bash
cp target/release/ssl-toolbox /usr/local/bin/   # macOS/Linux
```

OpenSSL is vendored into the build -- there are no runtime dependencies or system OpenSSL requirements.

**Without Sectigo CA support** (smaller binary, no network dependencies):

```bash
cargo build --release -p ssl-toolbox --no-default-features
```

### First Run

1. **Initialize config files** with your organization defaults:

   ```bash
   ssl-toolbox init --global    # creates ~/.ssl-toolbox/config.json and sectigo.json
   ```

2. **Edit `~/.ssl-toolbox/config.json`** to set your default CSR values:

   ```json
   {
     "country": "US",
     "state": "Texas",
     "locality": "Dallas",
     "organization": "Acme Corp",
     "org_unit": "Engineering",
     "email": "certs@acme.com"
   }
   ```

3. **See what the CLI can do**:

   ```bash
   ssl-toolbox --help
   ```

   A subcommand is required -- see [CLI Commands](#cli-commands) below. For a
   graphical interface, use the SSL Toolbox desktop app instead; it exposes the
   same operations.

### Configuration

ssl-toolbox looks for config in two directories, merged in order:

1. `~/.ssl-toolbox/` -- user-level defaults (shared across all projects)
2. `./.ssl-toolbox/` -- project-level overrides (per-directory)

Environment variables and CLI flags override both. See [Configuration In Depth](#configuration-in-depth) for full details.

---

## Interactive Mode

Running `ssl-toolbox` with no arguments opens a menu-driven interface. Each action prompts for all required inputs with defaults pulled from your config files.

**Menu options:**

| # | Action | Description |
|---|---|---|
| 0 | Create Key | Build a standalone encrypted `.key` file |
| 1 | Generate CSR | Use an existing `.key` or create one first, then write a `.csr` |
| 2 | Create PFX | Combine a key + signed cert (+ optional chain) into a `.pfx` |
| 3 | Create Legacy PFX | Re-encrypt an existing PFX with TripleDES-SHA1 |
| 4 | Generate New OpenSSL Config | Answer prompts (CN, SANs, key size, etc.) to build a `.cnf` |
| 5 | Generate Config from Cert/CSR | Extract a `.cnf` from an existing `.crt` or `.csr` file |
| 6 | View Certificate Details | Display CN, SANs, issuer, and validity for a cert file |
| 7 | View CSR Details | Display CN and SANs for a CSR file |
| 8 | View PFX Contents | Decrypt a PFX and show all certificates inside |
| 9 | Verify HTTPS Endpoint | Connect to an HTTPS server and report TLS details |
| 10 | Verify LDAPS Endpoint | Connect to an LDAPS server and report TLS details |
| 11 | Verify SMTP Endpoint | Connect via SMTP STARTTLS and report TLS details |
| 12 | Convert Certificate Format | Convert between PEM, DER, and Base64 |
| 13 | Identify Certificate Format | Auto-detect a file's certificate format |
| 14 | CA: Submit CSR | Submit a CSR to Sectigo for signing *(Sectigo feature only)* |
| 15 | CA: List Profiles | List available certificate types from Sectigo *(Sectigo feature only)* |
| 99 | Exit | Close the application |

Options 14 and 15 only appear when the binary is built with the `sectigo` feature (the default).

**Smart defaults:** When generating a new OpenSSL config (option 3), each prompt shows the default value from your config file. Press Enter to accept a default, or type a new value.

**Path suggestions:** When the tool can guess an output filename (e.g., `server.cnf` leads to `server.key` and `server.csr`), it suggests it as a default.

---

## CLI Commands

Every command accepts the global `--debug` flag for verbose output:

```bash
ssl-toolbox --debug <command> [args]
```

Choose unused filenames for new keys, CSRs, configs, PFX files, collected certificates, exports and reports. These operations do not overwrite existing files, including symbolic links. To edit an existing config with a backup, use `save-config` or the desktop config editor.

### init

Generate template configuration files.

```bash
ssl-toolbox init             # creates .ssl-toolbox/ in current directory
ssl-toolbox init --global    # creates ~/.ssl-toolbox/
```

| Flag | Description |
|---|---|
| `--global` | Write to `~/.ssl-toolbox/` instead of `./.ssl-toolbox/` |

Creates two files (skips any that already exist):

- `config.json` -- CSR default values
- `sectigo.json` -- Sectigo plugin settings

### key

Generate an encrypted RSA private key.

```bash
ssl-toolbox key --key server.key
ssl-toolbox key --key server.key --password "s3cret"
```

| Flag | Required | Description |
|---|---|---|
| `--key`, `-k` | Yes | Output path for the private key |
| `--password`, `-p` | No | Key encryption password (prompted if omitted) |

**Details:**
- Generates a 2048-bit RSA key
- Key is encrypted with AES-256-CBC (PKCS#8 format)

### generate

Generate a CSR from an OpenSSL configuration file. If the target key file already exists, the tool uses it. If it does not exist, the tool offers to create a new key first.

```bash
ssl-toolbox generate --conf openssl.cnf --key server.key --csr server.csr
ssl-toolbox generate --conf openssl.cnf --key server.key --csr server.csr --password "s3cret"
```

| Flag | Required | Description |
|---|---|---|
| `--conf`, `-c` | Yes | Path to OpenSSL `.cnf` config file |
| `--key`, `-k` | Yes | Path to the private key to use, or create if missing |
| `--csr` | Yes | Output path for the CSR |
| `--password`, `-p` | No | Existing key password, or new key password if a key must be created |

**Details:**
- Reuses the specified key when it already exists
- Prompts to create a new encrypted key when the specified key does not exist
- CSR is signed with SHA-256
- Follows `distinguished_name` and `req_extensions` in `[req]`, then `subjectAltName = @section` in the extensions section. The conventional defaults are `[req_distinguished_name]` and `[alt_names]`.
- Missing referenced sections, inline SAN lists and unsupported SAN types stop generation. Workspace previews and generation do not follow `.include` or expand `$ENV::` values. Use a self-contained config to generate a CSR.
- Supports all standard X.509 name fields: `C`, `ST`, `L`, `O`, `OU`, `CN`, `emailAddress`
- SAN types: `DNS.N`, `IP.N`, `email.N`, `URI.N`

### new-config

Interactively build a new OpenSSL configuration file from scratch.

```bash
ssl-toolbox new-config
ssl-toolbox new-config --out server.cnf
```

| Flag | Required | Description |
|---|---|---|
| `--out`, `-o` | No | Output file path (prompted if omitted, defaults to `<CN>.cnf`) |

**Prompts include:**
- Common Name (CN)
- Country, State, Locality, Organization, OU, Email (defaults from config)
- Additional DNS SANs (enter blank to stop)
- IP SANs (enter blank to stop)
- Key size: 2048 (default) or 4096
- Extended Key Usage: Server Auth, Client Auth, or Both (mTLS)

The CN is automatically included as `DNS.1` in the SANs section.

A summary is displayed before writing. You must confirm to proceed.

### config

Generate an OpenSSL configuration file from an existing certificate or CSR.

```bash
ssl-toolbox config --input server.crt --out server.cnf
ssl-toolbox config --input server.csr --out server.cnf --is-csr
```

| Flag | Required | Description |
|---|---|---|
| `--input`, `-i` | Yes | Input certificate (`.crt`, `.cer`, `.pem`) or CSR (`.csr`) file |
| `--out`, `-o` | Yes | Output `.cnf` file path |
| `--is-csr` | No | Treat input as a CSR instead of a certificate |

Extracts the subject distinguished name and SANs (DNS, IP, email, URI) from the input and writes a valid OpenSSL config file that can be used with `generate`.

### view-config

Print an existing OpenSSL config, followed by a summary of what the toolbox reads from it.

```bash
ssl-toolbox view-config --input request.cnf
```

| Flag | Required | Description |
|---|---|---|
| `--input`, `-i` | Yes | Config file to read (`.cnf`, `.conf`, `.cfg`) |

The file is printed byte-for-byte and never modified. The summary below it reports the common name, subject fields, key size, extended key usage, and the DNS/IP SANs, then lists **every** section found — including sections the toolbox does not interpret, so you can see what would be preserved by an edit.

Warnings are advisory. The one worth acting on is a CN that is not also in the SAN list: current TLS clients match on SANs alone, so such a config produces a certificate that fails hostname verification for the very name you typed.

The DN and SAN sections are located by following `distinguished_name` and `subjectAltName = @…`, so a config using non-standard section names is read correctly.

Subject fields are recognised in either spelling — `CN` and `commonName`, `O` and `organizationName`, and so on — and an OpenSSL ordering prefix such as `0.organizationName` is understood, with multiple ordered values shown joined by commas.

The full OpenSSL config grammar (`config(5)`) is understood, so what the panel reports is what OpenSSL sees:

- Entries above the first `[section]` (the default section) are read, and are the fallback for unqualified variables.
- `$var`, `${var}`, `$section::var`, `${section::var}` and `$ENV::VAR` are expanded. An undefined reference is left as written and flagged.
- Double quotes preserve whitespace; single quotes are literal (the only way to write a literal `$`). A `#` inside quotes is data, not a comment.
- `\` escapes the next character, and a trailing `\` continues the value on the next line.
- `.include` is followed, relative to the file's own directory. An include that cannot be read is reported rather than silently skipped.
- `.pragma` is recognised but not applied, and is reported so you know the reading may differ from OpenSSL's.

All seven SAN types OpenSSL can express are read and shown with their type: `DNS`, `IP`, `email`, `URI`, `RID`, `otherName`, and `dirName` (whose section reference is resolved to the DN it holds). A key in the SAN section that is not a recognised type — `DSN.1` instead of `DNS.1`, say — contributes nothing to the certificate, so it is called out under warnings.

### save-config

Replace an existing OpenSSL config, keeping the previous contents alongside it.

```bash
# from a file
ssl-toolbox save-config --out request.cnf --from edited.cnf

# from stdin (the default)
cat edited.cnf | ssl-toolbox save-config --out request.cnf
```

| Flag | Required | Description |
|---|---|---|
| `--out`, `-o` | Yes | Config file to write |
| `--from` | No | File to read the replacement text from; `-` (default) reads stdin |

The text is written **verbatim** — comments, ordering, and any hand-tuned sections survive exactly as submitted. Nothing is regenerated or reformatted.

Before writing, the previous contents are copied to `<out>.bak` and that path is reported. If the backup cannot be written, the save is abandoned and the original file is left untouched. Saving to a path that does not exist yet creates no `.bak`.

### pfx

Create a PFX/PKCS12 file from a private key and signed certificate.

```bash
ssl-toolbox pfx --key server.key --cert server.crt --out server.pfx
ssl-toolbox pfx --key server.key --cert server.crt --out server.pfx --chain chain.crt
ssl-toolbox pfx --key server.key --cert server.crt --out server.pfx --legacy
```

| Flag | Required | Description |
|---|---|---|
| `--key`, `-k` | Yes | Path to private key file |
| `--cert`, `-c` | Yes | Path to signed certificate file |
| `--out`, `-o` | Yes | Output PFX file path |
| `--chain` | No | Separate chain/intermediate certificate file |
| `--legacy` | No | Use TripleDES-SHA1 encryption instead of modern AES-256-SHA256 |

**Password prompts:**
1. Private key password (press Enter if the key is not encrypted)
2. PFX export password (used to protect the output PFX)

**Certificate chain handling:**
- A PEM chain can put the leaf first or last. The tool selects the last certificate that does not issue another certificate in the file, then includes the others as the chain.
- `--chain` supplies intermediates only when the certificate file contains a single certificate.

**When to use `--legacy`:** Older systems like Windows Server 2012, Java 8, and some hardware appliances cannot read modern PFX files. The `--legacy` flag uses TripleDES-SHA1 encryption for compatibility.

### pfx-legacy

Convert an existing PFX to legacy TripleDES-SHA1 format.

```bash
ssl-toolbox pfx-legacy --input modern.pfx --out legacy.pfx
```

| Flag | Required | Description |
|---|---|---|
| `--input`, `-i` | Yes | Input PFX file path |
| `--out`, `-o` | Yes | Output legacy PFX file path |

Prompts for the input PFX password and a password for the output file. The input and output passwords can differ.

### view-cert

Display details of a certificate file.

```bash
ssl-toolbox view-cert --input server.crt
```

| Flag | Required | Description |
|---|---|---|
| `--input`, `-i` | Yes | Certificate file path (`.crt`, `.cer`, `.pem`, `.der`) |

Shows:
- Common Name, Issuer, Validity period
- Subject Alternative Names
- If the file contains a chain: certificates are displayed in the same order they appear in the file, with roles inferred from that order when possible

Accepts both PEM and DER encoded files.

### view-csr

Display details of a CSR file.

```bash
ssl-toolbox view-csr --input server.csr
```

| Flag | Required | Description |
|---|---|---|
| `--input`, `-i` | Yes | CSR file path |

Shows the Common Name and all SANs (DNS, IP, email, URI). Accepts PEM and DER formats.

### view-pfx

Display the certificates inside a PFX/PKCS12 file.

```bash
ssl-toolbox view-pfx --input server.pfx
```

| Flag | Required | Description |
|---|---|---|
| `--input`, `-i` | Yes | PFX file path |

Prompts for the PFX password, then displays all certificates (leaf, intermediates, root) with their details.

### verify-https

Verify the TLS certificate and connection for an HTTPS endpoint.

```bash
ssl-toolbox verify-https --host example.com
ssl-toolbox verify-https --host example.com --port 8443
ssl-toolbox verify-https --host example.com --no-verify
ssl-toolbox verify-https --host example.com --out verify-https.txt
ssl-toolbox verify-https --host example.com --export-certs example-certs
ssl-toolbox verify-https --host example.com --fail-on at-risk
```

| Flag | Required | Description |
|---|---|---|
| `--host`, `-H` | Yes | Hostname to connect to |
| `--port`, `-p` | No | Port number (default: 443) |
| `--no-verify` | No | Skip certificate chain (trust) validation. The hostname and expiry checks still run, and the certificate details are still shown |
| `--full-scan` | No | Probe each protocol version against the locally testable cipher-suite set |
| `--out`, `-o` | No | Save the verification report to a file |
| `--export-certs DIR` | No | Save the returned certificate chain as one PEM file per certificate in `DIR` |
| `--fail-on LEVEL` | No | Exit with status 3 when the endpoint risk is at or above `LEVEL` (`at-risk` or `interim`). Without it, findings never change the exit status. Also accepted by `verify-ldaps`, `verify-smtp` and `verify-sql-server` |

**Output includes:**
- Negotiated protocol version, cipher suite and key exchange group (`Key Exchange:`; for a TLS 1.2 DHE suite the server's DH size, such as `DHE 2048`, and `RSA` for static RSA key exchange; `Unknown` otherwise)
- TLS version support table (TLS 1.0, 1.1, 1.2, 1.3)
- **Post-Quantum Key Exchange** box (HTTPS and LDAPS, whenever the server supports TLS 1.3, with or without `--full-scan`): one line per ML-KEM group the toolbox offered, `[+]` if the server accepted it and `[-]` if not
- Optional full protocol/cipher-suite scan with `--full-scan` for HTTPS and LDAPS across the locally testable cipher set
- Full certificate chain with SANs. Each certificate's key is shown as `Public Key: <algorithm> <bits>-bit`, with the curve for EC keys (for example `Public Key: EC P-384 384-bit`)
- Certificate validation: hostname match, expiry check, chain verification (`not checked (--no-verify)` when the chain check is skipped)
- **Security Assessment** box, last (see below)
- Optional PEM export of the returned certificate chain, written in displayed chain order

**Security Assessment.** The box opens with the endpoint verdict, then post-quantum status, then one line per finding, most severe first:

```text
┌─ Security Assessment ───────────────────────────────────────
│  Verdict:        AT RISK
│  Key Exchange:   Hybrid — X25519MLKEM768
│  Authentication: Vulnerable — EC P-256
│  PQ-safe:        NO
│
│  [CRITICAL] leaf example.com: Certificate key is EC P-256, ...
│  [WARNING] intermediate 2 Example Root: Certificate key is EC P-384, ...
│  [INFO] X25519MLKEM768: Key exchange uses a post-quantum ML-KEM group.
└────────────────────────────────────────────────────────────────
```

| Verdict | Meaning |
|---|---|
| `AT RISK` (red) | At least one Critical finding: weak protocol, cipher or key; classical-only key exchange; an RSA/EC/EdDSA/DSA certificate key outside the interim tier; or a failed certificate check |
| `INTERIM — stopgap crypto, plan migration` (yellow) | No Critical findings, but at least one Warning, for example RSA 2048 or 3072 or P-384 keys, which are stopgaps rather than post-quantum safe |
| `NOT AT RISK` (green) | No Critical or Warning findings |

`PQ-safe: YES` (green) needs a hybrid or pure post-quantum key exchange and a chain that is post-quantum end to end (ML-DSA or SLH-DSA). With no Critical or Warning findings the box also prints `No weak protocols, ciphers or keys found.` The finding lines are the reasons behind the verdict.

The key exchange status is that of the group the server actually negotiated with the toolbox's default client. A server that merely accepts a post-quantum group on a probe, yet selects a classical one, reads `Vulnerable` (the finding names the groups it accepts); the probe results are listed as `server also accepts ...`. Key exchange findings are tiered: `P-384`, `P-521`, `ffdhe3072` and larger finite-field groups, and TLS 1.2 DHE of 3072 bits or more, are Warnings (interim); X25519, P-256, `ffdhe2048`, DHE below 3072 bits or of unknown size, and static RSA are Critical.

`--no-verify` skips the chain (trust) validation only. The hostname and expiry checks still run and are reported, so an expired or wrong-name certificate still appears as a `CERTIFICATE_INVALID` finding and counts toward the verdict; the chain line reads `not checked (--no-verify)` and cannot produce a finding.

**Exit codes.** `verify-*` exits 1 when the connection, the STARTTLS or TDS upgrade, or the TLS handshake fails, with or without `--fail-on`; the error is printed and no verdict is shown. Findings and the verdict never change the exit status on their own. With `--fail-on at-risk` the command exits 3 when the verdict is `AT RISK`; with `--fail-on interim` it exits 3 for `AT RISK` or `INTERIM`. The full report is printed first.

**Saved reports.** A report written with `--out` starts with a Validation Audit header whose `Chain validation:` line reads `enabled` or `skipped (--no-verify)`. The report is plain text: it carries no ANSI colour codes, though the terminal output keeps its colours.

Connection timeout is 10 seconds for both TCP and TLS handshake.

**Hostname validation** follows RFC 6125:
- SANs are checked first; CN is only used as fallback when no DNS SANs exist
- Wildcard certificates (`*.example.com`) match one level of subdomain only

### verify-ldaps

Verify the TLS certificate for an LDAPS endpoint. Same behavior and flags as [verify-https](#verify-https).
Optionally, it can also run an anonymous or authenticated LDAPS RootDSE base search to confirm base directory configuration.

```bash
ssl-toolbox verify-ldaps --host ldap.example.com
ssl-toolbox verify-ldaps --host ldap.example.com --port 3269
ssl-toolbox verify-ldaps --host ldap.example.com --ldap-config-test
ssl-toolbox verify-ldaps --host ldap.example.com --ldap-config-test --ldap-bind-dn "cn=reader,dc=example,dc=com"
ssl-toolbox verify-ldaps --host ldap.example.com --out verify-ldaps.txt
ssl-toolbox verify-ldaps --host ldap.example.com --export-certs ldap-certs
ssl-toolbox verify-ldaps --host ldap.example.com --fail-on interim
```

| Flag | Required | Description |
|---|---|---|
| `--host`, `-H` | Yes | LDAP server hostname |
| `--port`, `-p` | No | Port number (default: 636) |
| `--no-verify` | No | Skip certificate chain (trust) validation (hostname and expiry are still checked) |
| `--full-scan` | No | Probe each protocol version against the locally testable cipher-suite set |
| `--ldap-config-test` | No | Run a RootDSE base search over LDAPS |
| `--ldap-port` | No | Override the LDAPS port for `--ldap-config-test` (defaults to `--port`, normally 636) |
| `--ldap-bind-dn` | No | Bind DN for authenticated RootDSE search; omit for anonymous bind |
| `--ldap-bind-password` | No | Password for `--ldap-bind-dn`; prompted if omitted |
| `--out`, `-o` | No | Save the verification report to a file |
| `--export-certs DIR` | No | Save the returned certificate chain as one PEM file per certificate in `DIR` |
| `--fail-on LEVEL` | No | Exit with status 3 when the endpoint risk is at or above `LEVEL` (`at-risk` or `interim`) |

For all verification commands, a literal IP address must match an IP subject alternative name (SAN). A DNS SAN or common name containing the same text does not count. `--no-verify` skips the diagnostic chain check only. An authenticated LDAP bind always verifies trust and identity on the actual bind connection, including when `--ldap-port` selects another port.

### verify-smtp

Verify a TLS certificate via SMTP STARTTLS.

```bash
ssl-toolbox verify-smtp --host smtp.example.com
ssl-toolbox verify-smtp --host smtp.example.com --port 25
ssl-toolbox verify-smtp --host smtp.example.com --out verify-smtp.txt
ssl-toolbox verify-smtp --host smtp.example.com --fail-on at-risk
```

| Flag | Required | Description |
|---|---|---|
| `--host`, `-H` | Yes | SMTP server hostname |
| `--port`, `-p` | No | Port number (default: 587) |
| `--no-verify` | No | Skip certificate chain (trust) validation (hostname and expiry are still checked) |
| `--out`, `-o` | No | Save the verification report to a file |
| `--fail-on LEVEL` | No | Exit with status 3 when the endpoint risk is at or above `LEVEL` (`at-risk` or `interim`) |

The report ends with the same Security Assessment box as `verify-https`; SMTP and SQL Server report the negotiated key exchange group only, with no per-group ML-KEM probes.

Unlike `verify-https` and `verify-ldaps`, this command speaks the SMTP protocol: it connects on plaintext, sends EHLO, checks for STARTTLS support, and upgrades the connection before extracting TLS details.

### convert

Convert a certificate between formats.

```bash
ssl-toolbox convert --input cert.pem --output cert.der --format der
ssl-toolbox convert --input cert.der --output cert.pem --format pem
ssl-toolbox convert --input cert.pem --output cert.b64 --format base64
```

| Flag | Required | Description |
|---|---|---|
| `--input`, `-i` | Yes | Input certificate file |
| `--output`, `-o` | Yes | Output file path |
| `--format`, `-f` | Yes | Target format: `pem`, `der`, or `base64` |

**Conversion directions:**

| Input | Target | Notes |
|---|---|---|
| PEM | DER | Strips headers, decodes base64 to binary ASN.1 |
| DER | PEM | Encodes binary to base64 with `-----BEGIN/END CERTIFICATE-----` headers |
| PEM | Base64 | Raw base64 with no PEM headers (line-wrapped at 76 characters) |

### identify

Auto-detect the format of a certificate file.

```bash
ssl-toolbox identify --input somefile.crt
```

| Flag | Required | Description |
|---|---|---|
| `--input`, `-i` | Yes | File to identify |

Prints one of: PEM, DER, PKCS12/PFX, Base64, or Unknown.

Detection works by checking for PEM headers, attempting DER and PKCS12 parsing, and falling back to base64 heuristics.

### ca list-profiles

List available certificate types from Sectigo. *(Requires `sectigo` feature.)*

```bash
ssl-toolbox ca list-profiles
```

Authenticates with Sectigo using your OAuth credentials, fetches available SSL certificate types for your organization, and displays each profile's name, ID, and available validity terms.

### ca submit

Submit a CSR to Sectigo for signing. *(Requires `sectigo` feature.)*

```bash
ssl-toolbox ca submit --csr server.csr
ssl-toolbox ca submit --csr server.csr --out request-id.txt --description "Production cert"
ssl-toolbox ca submit --csr server.csr --product-code 4491
```

| Flag | Required | Description |
|---|---|---|
| `--csr`, `-c` | Yes | One signed PEM CSR, without other PEM blocks |
| `--out`, `-o` | No | New file for the returned request ID, not the certificate |
| `--description`, `-d` | No | Comment/description attached to the certificate order |
| `--product-code`, `-p` | No | Sectigo certificate type ID (uses config default if omitted) |
| `--term-days` | No | Lifetime in days allowed by the profile |

**Behavior:**
1. Validates the CSR and its signature locally before contacting Sectigo.
2. Submits the request and prints the returned ID. Save this ID for `ca collect`; `ca requests` lists locally remembered orders.
3. If a description update, local history write or optional ID file write fails after enrollment, the tool prints a warning alongside the ID. Do not resubmit just to retry that step.

If `--product-code` is not set and `SECTIGO_PRODUCT_CODE` is not in the environment or config, the submission fails. Run `ssl-toolbox ca list-profiles` to see the available product codes, or pick one in the desktop app's CA screens.

### ca collect

Download a signed certificate by its request ID. *(Requires `sectigo` feature.)*

```bash
ssl-toolbox ca collect --id 12345 --out cert.crt
ssl-toolbox ca collect --id 12345 --out cert.crt --format chain
```

| Flag | Required | Description |
|---|---|---|
| `--id`, `-i` | Yes | Sectigo SSL request ID |
| `--out`, `-o` | Yes | Output file path |
| `--format`, `-f` | No | Download format (default: `chain`) |

| Format | Contents |
|---|---|
| `cert` | End-entity certificate only (PEM) |
| `cert-issuer-after` | Certificate followed by its issuer (PEM) |
| `chain` | Certificate and chain (PEM) |
| `pkcs7`, `pkcs7-pem` | PKCS#7 bundle (binary DER or PEM, respectively) |
| `intermediates`, `root-first` | Issuers only, with the root last or first, respectively |

For a remembered order, collection compares the leaf public key with the stored CSR fingerprint before writing. Older records may need the original CSR file. A mismatch stops the write. There is no CSR comparison for issuer-only formats or IDs without a local order.

---

## Configuration In Depth

### Config File Locations

ssl-toolbox searches two directories for JSON config files:

| Location | Scope | Created by |
|---|---|---|
| `~/.ssl-toolbox/` | User-level (all projects) | `ssl-toolbox init --global` |
| `./.ssl-toolbox/` | Project-level (current directory) | `ssl-toolbox init` |

Both directories are optional. If neither exists, all values default to empty strings and prompts will have no prefilled defaults.

### config.json Reference

Controls default values for CSR subject fields -- the `new-config` command's prompts, and the pre-filled form in the desktop app's New config screen.

```json
{
  "country": "US",
  "state": "Texas",
  "locality": "Dallas",
  "organization": "Acme Corp",
  "org_unit": "Engineering",
  "email": "certs@acme.com"
}
```

| Field | Type | Description |
|---|---|---|
| `country` | String | Two-letter ISO country code |
| `state` | String | State or province name |
| `locality` | String | City or locality |
| `organization` | String | Legal organization name |
| `org_unit` | String | Organizational unit / department |
| `email` | String | Contact email address |

All fields are optional. Omitted or empty fields result in prompts with no default value (the user must type a value).

### sectigo.json Reference

Configures the Sectigo CA plugin. Only needed when using `ca` subcommands.

```json
{
  "api_base": "https://admin.enterprise.sectigo.com",
  "org_id": "12345",
  "product_code": "4491",
  "token_url": "https://auth.sso.sectigo.com/auth/realms/apiclients/protocol/openid-connect/token"
}
```

| Field | Type | Default | Description |
|---|---|---|---|
| `api_base` | String | `https://admin.enterprise.sectigo.com` | Sectigo Certificate Manager API base URL |
| `org_id` | String | *(empty)* | Your Sectigo organization ID |
| `product_code` | String | *(empty)* | Default certificate type/profile ID |
| `token_url` | String | *(empty)* | OAuth 2.0 token endpoint URL |

### Environment Variables

Environment variables override config file values. Secrets (OAuth credentials) should only be set via environment variables or `.env` files -- never in JSON config.

| Variable | Overrides | Description |
|---|---|---|
| `SCM_CLIENT_ID` | *(secret, .env only)* | Sectigo OAuth client ID |
| `SCM_CLIENT_SECRET` | *(secret, .env only)* | Sectigo OAuth client secret |
| `SCM_TOKEN_URL` | `sectigo.json` `token_url` | OAuth token endpoint |
| `SECTIGO_API_BASE` | `sectigo.json` `api_base` | Sectigo API base URL |
| `SECTIGO_ORG_ID` | `sectigo.json` `org_id` | Sectigo organization ID |
| `SECTIGO_PRODUCT_CODE` | `sectigo.json` `product_code` | Default certificate type ID |

The tool loads `.env` files automatically from the current directory using `dotenvy`.

### Layering and Precedence

When the same value is defined in multiple places, the last one wins:

```
Compiled defaults (empty strings)
  < ~/.ssl-toolbox/config.json
    < ./.ssl-toolbox/config.json
      < Environment variables / .env
        < CLI flags
```

**Example:** If `~/.ssl-toolbox/config.json` sets `"state": "Texas"` but `./.ssl-toolbox/config.json` sets `"state": "California"`, the prompt will default to `California`.

**Merging rule for config files:** Only non-empty fields from a higher-priority file override lower-priority values. An empty string in a project-level config does **not** clear a user-level default.

---

## Workflows

### Workflow: Generate a CSR and Key

**Step 1:** Create an OpenSSL config file interactively:

```bash
ssl-toolbox new-config --out myserver.cnf
```

Fill in the prompts. The tool generates a complete OpenSSL config with your subject, SANs, key size, and extended key usage.

**Step 2:** Create the key:

```bash
ssl-toolbox key --key myserver.key
```

You will be prompted for a password to encrypt the private key (AES-256-CBC).

**Step 3:** Generate the CSR:

```bash
ssl-toolbox generate --conf myserver.cnf --key myserver.key --csr myserver.csr
```

If `myserver.key` does not exist yet, the tool offers to create it before generating the CSR.

**Step 4:** Submit the CSR to your CA for signing, or use the Sectigo integration (see below).

### Workflow: Submit to Sectigo and Create PFX

**Prerequisites:** Configure Sectigo credentials in `.env` and settings in `.ssl-toolbox/sectigo.json`.

```bash
# Submit once and save the request ID
ssl-toolbox ca submit --csr myserver.csr --out request-id.txt --description "Production web server"

# After issuance, collect the signed certificate and chain
ssl-toolbox ca collect --id "$(cat request-id.txt)" --out myserver.crt

# Create PFX for deployment
ssl-toolbox pfx --key myserver.key --cert myserver.crt --out myserver.pfx
```

If the signed `.crt` contains a full chain (common with Sectigo), the tool automatically extracts the leaf cert and includes intermediates in the PFX.

### Workflow: Verify a TLS Endpoint

```bash
# Quick check
ssl-toolbox verify-https --host www.example.com

# LDAPS server on non-standard port
ssl-toolbox verify-ldaps --host ldap.corp.local --port 3269

# SMTP with STARTTLS
ssl-toolbox verify-smtp --host mail.example.com

# SQL Server (TDS encryption negotiation; default port 1433)
ssl-toolbox verify-sql-server --host sql.example.com

# Self-signed or internal CA (skip chain validation; hostname and expiry are still checked)
ssl-toolbox verify-https --host internal.corp.local --no-verify
```

The output shows:
- Negotiated cipher suite and protocol
- Which TLS versions the server supports (1.0 through 1.3)
- Whether the hostname matches the certificate
- Whether the certificate is expired
- Whether the chain verifies against the system trust store
- A verdict (`AT RISK`, `INTERIM` or `NOT AT RISK`) with the findings behind it; add `--fail-on at-risk` to make a script fail on an at-risk endpoint (exit 3)

### Workflow: Convert Certificate Formats

```bash
# PEM to DER (for systems that need binary format)
ssl-toolbox convert --input cert.pem --output cert.der --format der

# DER back to PEM
ssl-toolbox convert --input cert.der --output cert.pem --format pem

# PEM to raw Base64 (no headers, line-wrapped at 76 chars)
ssl-toolbox convert --input cert.pem --output cert.b64 --format base64

# Not sure what format a file is?
ssl-toolbox identify --input mystery.crt
```

### Workflow: Migrate a PFX to Legacy Format

Some older systems (Windows Server 2012, Java 8, certain hardware load balancers) cannot read PFX files created with modern AES-256 encryption.

```bash
# Convert an existing modern PFX to legacy TripleDES-SHA1
ssl-toolbox pfx-legacy --input modern.pfx --out legacy.pfx
```

Or create a legacy PFX directly from key + cert:

```bash
ssl-toolbox pfx --key server.key --cert server.crt --out legacy.pfx --legacy
```

---

## OpenSSL Config File Format

The `generate` command reads OpenSSL-style `.cnf` files. The `new-config` and `config` commands produce them. Here is the full format:

```ini
[ req ]
default_bits        = 2048
default_md          = sha256
string_mask         = utf8only
distinguished_name  = req_distinguished_name
req_extensions      = v3_req
prompt              = no

[ req_distinguished_name ]
countryName             = US
stateOrProvinceName     = Texas
localityName            = Dallas
organizationName        = Acme Corp
organizationalUnitName  = Engineering
commonName              = app.example.com
emailAddress            = certs@acme.com

[ v3_req ]
basicConstraints        = CA:FALSE
keyUsage                = critical, digitalSignature, keyEncipherment
extendedKeyUsage        = serverAuth
subjectKeyIdentifier    = hash
subjectAltName          = @alt_names

[ alt_names ]
DNS.1 = app.example.com
DNS.2 = www.example.com
DNS.3 = api.example.com
IP.1 = 10.0.1.50
```

**Supported sections:**

| Section | Purpose |
|---|---|
| `[req]` | Request options (bits, digest, extensions) |
| `[req_distinguished_name]` | Subject fields |
| `[v3_req]` | X.509v3 extensions (key usage, SANs) |
| `[alt_names]` | Subject Alternative Names |

**Supported distinguished name fields:**

| Short | Long | Description |
|---|---|---|
| `C` | `countryName` | 2-letter country code |
| `ST` | `stateOrProvinceName` | State or province |
| `L` | `localityName` | City or locality |
| `O` | `organizationName` | Organization |
| `OU` | `organizationalUnitName` | Organizational unit |
| `CN` | `commonName` | Common name (FQDN) |
| | `emailAddress` | Contact email |

**Supported SAN types:**

| Prefix | Example | Description |
|---|---|---|
| `DNS.N` | `DNS.1 = example.com` | DNS hostname |
| `IP.N` | `IP.1 = 10.0.1.50` | IP address (v4 or v6) |
| `email.N` | `email.1 = admin@example.com` | Email address |
| `URI.N` | `URI.1 = https://example.com` | URI |

**Extended Key Usage options:**

| Value | Use case |
|---|---|
| `serverAuth` | TLS server certificates (most common) |
| `clientAuth` | TLS client certificates |
| `serverAuth, clientAuth` | Mutual TLS (mTLS) |

---

## Certificate Formats

| Format | Extension(s) | Description |
|---|---|---|
| **PEM** | `.pem`, `.crt`, `.cer`, `.key` | Base64-encoded with `-----BEGIN/END-----` headers. Human-readable. Most common on Linux. |
| **DER** | `.der`, `.cer` | Raw binary ASN.1 encoding. Used by Java and some Windows tools. |
| **PFX/PKCS12** | `.pfx`, `.p12` | Binary container holding a private key, certificate, and optional chain. Password-protected. Used for deployment. |
| **Base64** | `.b64` | Raw base64 without PEM headers. Occasionally used for embedding in JSON/XML. |
| **PKCS7** | `.p7b`, `.p7c` | Certificate-only container (no private key). Sometimes used by CAs for chain delivery. |

---

## Troubleshooting

### "Private key is encrypted but no password was provided"

The private key file is AES-encrypted. Enter the password you used when generating the key. If the key is not encrypted, press Enter at the prompt.

### "Key values mismatch"

The private key and certificate don't correspond to each other. Verify you're using the correct key for the certificate. This often happens when the wrong `.crt` file is selected (e.g., an intermediate instead of the leaf).

### "SCM_CLIENT_ID not set"

The Sectigo CA commands require OAuth credentials. Create a `.env` file:

```env
SCM_CLIENT_ID=your_client_id
SCM_CLIENT_SECRET=your_client_secret
```

### "SCM_TOKEN_URL not set"

Set the token URL either in `.env` or in `.ssl-toolbox/sectigo.json`:

```json
{
  "token_url": "https://auth.sso.sectigo.com/auth/realms/apiclients/protocol/openid-connect/token"
}
```

### "No CA plugin compiled"

You built the binary with `--no-default-features`. Rebuild with the Sectigo feature:

```bash
cargo build --release -p ssl-toolbox
```

### Certificate chain issues with PFX

Both leaf-first and issuer-first chains work. If a file includes multiple unrelated certificates, leaf selection is ambiguous. Use the individual certificate that matches your private key and provide the intermediates separately:

```bash
ssl-toolbox pfx --key server.key --cert leaf-only.crt --out server.pfx --chain intermediates.crt
```

### TLS verification shows "chain verification failed"

The server's certificate chain could not be verified against your system's trust store. Common causes:

- Self-signed certificate -- use `--no-verify` to skip chain validation and still see cert details (hostname and expiry are still checked)
- Missing intermediate certificates on the server
- Internal/private CA not in the system trust store
- Expired root or intermediate certificate

### Connection timeout during TLS verification

The tool uses a 10-second timeout for both TCP connection and TLS handshake. If the server is unreachable or a firewall blocks the port, the connection will time out. Verify network connectivity and port access.

### Debug output

Add `--debug` for additional diagnostics. Check the output for private hostnames and paths before sharing it:

```bash
ssl-toolbox --debug verify-https --host example.com
ssl-toolbox --debug ca requests
```
