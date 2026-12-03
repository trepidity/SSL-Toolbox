---
id: ARC-ADR-009
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: []
external_dependencies: []
supersedes: []
superseded_by: []
---
# Releases ship the CLI only

## Scope
what the release workflow publishes.

## Question and Context
Ship desktop bundles in releases?

## Decision
Releases ship the CLI only. `.github/workflows/release.yml` builds the five CLI targets and attaches `sha256sums.txt`. It produces no desktop bundles — the GUI is buildable from source (see README) but not released.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| CLI only (chosen) | No signing/notarisation/WebView2 workstream; the CLI is what runs on servers and jump hosts | GUI not released |
| Also ship desktop bundles | GUI users get installers | macOS signing and notarisation plus a Windows installer that bootstraps WebView2, each with its own signing identity and secret handling |

## Rationale
Accepted because: shipping the desktop app means macOS signing and notarisation plus a Windows installer that bootstraps WebView2, each with its own signing identity and secret handling. That is a release-engineering workstream, not a build flag, and the CLI is what runs on the servers and jump hosts most operators reach for. Closing this means adding `tauri build` jobs per platform and the signing material to go with them.

## Consequences
- Positive: Smaller release scope.
- Negative: No released GUI.
- Follow-up: Add `tauri build` jobs and signing material if the desktop app is to be released.

## Dependencies
None.

## Evidence
Source: ARCHITECTURE.md §13 (Releases ship the CLI only). at commit 067d558. Conflicts: none found; read the domain decision indexes and the other ARCHITECTURE.md sections.

## Open Questions
The repository history disagrees with this recorded decision: commit be40d86 "fix(release): publish Windows desktop installers" and `.github/workflows/release.yml` (job "Build Windows desktop installer", `cargo tauri build --bundles msi,nsis`) now publish Windows desktop installers. Whether this decision is superseded for Windows is for the owner.
