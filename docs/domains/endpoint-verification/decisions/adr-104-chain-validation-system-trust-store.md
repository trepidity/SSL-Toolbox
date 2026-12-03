---
id: EPV-ADR-104
type: decision
domain: endpoint-verification
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [endpoint-verification, architecture]
depends_on: [EPV-SPEC-102]
external_dependencies: []
supersedes: []
superseded_by: []
---
# Chain validation uses the host system trust store

## Scope
which trust anchors chain validation uses.

## Question and Context
Even though OpenSSL is vendored, `validate_chain` calls `X509StoreBuilder::set_default_paths`, which reads the host's CA bundle (`/etc/ssl/certs`, macOS Keychain exports, Windows cert store on some builds, etc.). Embed a trust store instead?

## Decision
Use the host's CA bundle. A future `--ca-bundle` flag could override this per-invocation if demand appears.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Host trust store (chosen) | The owner's own source of truth; principle of least surprise; internal CAs trusted | Varies by host |
| Embedded Mozilla bundle | Reproducible | Goes stale between releases |
| Embedded trust store distrusting enterprise CAs | Self-contained | Distrusts every enterprise internal CA by default |

## Rationale
Accepted because: building a trust store into the binary means either shipping Mozilla's bundle (which then goes stale between releases) or distrusting every enterprise internal CA by default. The host trust store is already the owner's source of truth for what they trust; re-using it is the principle of least surprise.

## Consequences
- Positive: Enterprise CAs work.
- Negative: Results depend on the host.
- Follow-up: Add a `--ca-bundle` flag if demand appears.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (Chain validation still uses the system trust store), §11.4, §6.2. at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
None.
