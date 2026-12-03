---
id: ARC-REQ-008
type: requirement
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [CSR-SPEC-003, WFL-SPEC-002]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Secrets are never disclosed or written to configuration files

## Scope
- Included: secrets: `SCM_CLIENT_ID`, `SCM_CLIENT_SECRET`, key passphrases, PFX passphrases, tokens and the vault passphrase.
- Excluded: None.

## Business Requirements
1. BR-1 — A secret cannot leak through output, logs, error messages, configuration files or a front-end boundary. (Design principle 3: tokens, passwords, client IDs and client secrets are never emitted to stdout, stderr, logs or error messages — regardless of `--debug`.)

## Functional Requirements
1. FR-1 — Secrets (`SCM_CLIENT_ID`, `SCM_CLIENT_SECRET`, key passphrases, PFX passphrases) are never printed to stdout or stderr, including under `--debug`.
2. FR-2 — Secrets are never written to JSON configuration files. The CA plugin config file is for non-secret operational parameters only. The credential vault is a separate file, is not a configuration file, and holds ciphertext — endpoint settings and credentials travel through two distinct code paths precisely so no future "save everything" handler can merge them.
3. FR-3 — Passphrases entered at interactive prompts are masked (`cliclack::password`).
4. FR-4 — On Unix, state files containing recent paths and workflow memory are written with mode `0o600` inside a `0o700` directory (WFL-SPEC-002).
5. FR-5 — Error messages about missing secrets name the env variable, never its expected value.
6. FR-6 — The client ID is a secret for display purposes. Only its length crosses a front-end boundary — `CredentialStatus` carries `client_id_length` and deliberately has no field for the value, so no UI can render it and no log line can capture it.
7. FR-7 — A vault write is atomic in effect: sealing happens before the file is touched, and the serialized plaintext buffer is zeroized whether sealing succeeded or failed (CSR-SPEC-003).

## Acceptance Criteria
1. AC-1 — Given any command run with `--debug`, when it handles a credential or passphrase, then no secret value appears on stdout, stderr or in a log line; verified at the CLI seam (ARC-SPEC-009).
2. AC-2 — Given the settings save path, when endpoint settings are saved, then no `*.json` file contains a credential; verified at the ops-executor seam by the credential tests.
3. AC-3 — Given `CredentialStatus` serialized to a front-end, when inspected, then it carries `client_id_length` and no client ID value; verified by the ops-executor seam.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §11.3 (rules 1-7), §12 principle 3. at commit 067d558. Rule numbers 1-7 are FR-1..FR-7 here.

## Open Questions
None.
