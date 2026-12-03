---
id: CSR-ADR-005
type: decision
domain: key-csr
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [key-csr, ca, architecture]
depends_on: [CSR-SPEC-003]
external_dependencies: []
supersedes: []
superseded_by: []
---
# The vault passphrase is user-held, prompted for, cached per process, and unrecoverable

## Scope
who holds the vault key and how long an unlocked vault lives.

## Question and Context
The vault is encrypted, so something must hold the key. On a single-user desktop the only custodian that is not itself a secret-on-disk is the user.

## Decision
The passphrase is prompted for and cached for the life of the process: once per app launch in the GUI, once per invocation in the CLI. There is no recovery path if it is lost; the remedy is `ca login` again with the credentials reissued by the CA. Unlocking lasts for the life of the process, not for a timeout; `ca lock` / the Lock button drop it early; nothing does so automatically.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| User passphrase (chosen) | No secret-on-disk key; honest security claim | No recovery; prompt per launch |
| Key derived from machine or user identifiers | No prompt | Recoverable by anyone with the file and this source code — obfuscation labelled as encryption, worse than plaintext because it invites misplaced trust |

## Rationale
A key derived from machine or user identifiers would be recoverable by anyone with the file and this source code — obfuscation labelled as encryption, which is worse than plaintext because it invites misplaced trust.

## Consequences
- Positive: Honest protection at rest.
- Negative: Lost passphrase means re-issuing credentials; an unlocked vault on an unattended desktop stays unlocked until process exit.
- Follow-up: None.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §3.1 (Vault passphrase), §11.2. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
