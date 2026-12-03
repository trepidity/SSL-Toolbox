---
id: CSR-SPEC-011
type: specification
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr]
depends_on: [CSR-SPEC-008]
external_dependencies: []
supersedes: []
superseded_by: []
---
# OpenSSL configuration grammar and `summarize_conf` contract

## Scope
- Included: `config::summarize_conf(text, base_dir) -> ConfigSummary` and the grammar it implements.
- Excluded: Writing configs (CSR-SPEC-009).

## Governing Records
- CSR-SPEC-008 — SAN kinds read into `ConfigSummary::sans`.
- CSR-REQ-002 — view and edit.

## Inputs and Outputs
`summarize_conf` implements the OpenSSL configuration format as defined by OpenSSL's `config(5)`. This format is not an RFC — RFC 5280 governs certificate and SAN semantics (CSR-SPEC-008), while the file syntax is OpenSSL's own. The parser is a tokenizer, not a line splitter, because every construct below defeats splitting:

| Construct | Behaviour |
| --- | --- |
| Default section | Entries above the first `[section]` belong to the unnamed default section, and are the fallback for unqualified `$name` lookups. Shown as `(default)`. |
| Comments | `#` to end of line, only outside quotes. `;` is not a comment (Windows INI convention) and treating it as one truncates `otherName.N = OID;UTF8:value`. |
| Double quotes | Preserve whitespace; escapes and `$` expansion still apply. |
| Single quotes | Literal — no escapes, no expansion. The only way to write a literal `$`. |
| Escapes | `\` escapes the next character; `\n`, `\r`, `\t`, `\b` are recognised. An escaped character is always significant, whitespace included. |
| Line continuation | A trailing unescaped `\` joins the next physical line. `\\` at end of line does not. |
| Variable expansion | `$name`, `${name}`, `$section::name`, `${section::name}`. Unbraced names are alphanumerics, `_`, and `::` — `.` terminates, or `$host.$domain` would read the name as `host.`. Expansion happens as the file is read, so only already-defined entries resolve, matching OpenSSL. An undefined reference is left literal and warned about. |
| `$ENV::name` | Reads the process environment. Unset expands to empty, with a warning. |
| `.include` | Followed, resolved relative to the directory of the file being read (nested includes resolve relative to their own file). Depth capped at 8 against include cycles. An unreadable include is warned about, never silent. |
| `.pragma` | Consumed as a directive so it cannot appear as data, and reported — this reader does not apply pragmas, so one that changes parsing means the panel may differ from what OpenSSL sees. |

Whitespace around a value is insignificant unless it came from inside quotes or from an escape.

`summarize_conf` is a read-only reading of the text, used to describe the file, never to rewrite it. `base_dir` is where relative `.include` paths resolve from; `None` disables includes. Contract:

- Every field is `Option`, because someone else wrote the file and any field may be absent.
- Section names are followed, not assumed: `[req] distinguished_name` and `subjectAltName = @...` may point at any section, and a config naming its DN section `[dn]` is valid OpenSSL. Conventional names (`req_distinguished_name`, `alt_names`) are the fallback only.
- DN attribute names are accepted in every spelling OpenSSL accepts. Short and long forms are equivalent (`CN` / `commonName`, `O` / `organizationName`, `ST` / `stateOrProvinceName`, ...), matched case-insensitively. Reading only the short form reports an empty subject for a config that fully specifies one — and `openssl req` itself writes the long form.
- An `N.` ordering prefix (`0.organizationName`, `1.organizationName`) is syntax, not part of the attribute name. Both values belong to the subject, so both are reported, joined with `, `. A repeat of the same raw key is an override: last one wins.
- Repeated keys resolve last-wins, matching OpenSSL.
- Every SAN type in CSR-SPEC-008 is read into `ConfigSummary::sans` with its `SanKind`. A key in the SAN section that is not a recognised type — `DSN.1`, a plausible typo for `DNS.1` — contributes nothing to the certificate, so it is reported as a warning rather than dropped.
- `sections` lists every section header in file order, including ones the tool does not interpret, so the operator can see what is being preserved rather than trusting that the panel shows everything.

## States and Transitions
None.

## Interfaces
Input: config text and optional `base_dir`; output: `ConfigSummary` (all fields `Option`, `sans`, `sections`, warnings).

## Error Behavior
`summarize_conf` never fails. An unparseable config still returns a summary with warnings, because a file the tool cannot read is still a file it must let you open and fix.

Warnings are advisory and never block a save: an unmodelled section is present; no CN; CN absent from the SAN list (current TLS clients match SANs only, so such a config yields a cert that fails hostname verification for the very name the operator typed); no SAN section; undefined variable reference; unset `$ENV::name`; unreadable `.include`; `.pragma`; unrecognised SAN key; missing `dirName` section.

## Verification Obligations
1. V-1 — Verify at the ops-executor seam (`config_format` tests) one case per grammar row plus each contract bullet; expected result: the behaviours above.
2. V-2 — Verify that an unparseable config returns a summary with warnings and does not error; expected result: yes.

## Evidence
Source: ARCHITECTURE.md §4.5 (Configuration file grammar and the summarize_conf contract). at commit 067d558.

## Open Questions
None.
