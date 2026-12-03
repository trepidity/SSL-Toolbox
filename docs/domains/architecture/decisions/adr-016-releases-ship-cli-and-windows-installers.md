---
id: ARC-ADR-016
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-ADR-009]
external_dependencies: []
supersedes: [ARC-ADR-009]
superseded_by: []
---
# Releases ship the CLI and Windows desktop installers

## Scope
What `.github/workflows/release.yml` publishes on a `v*` tag. Excludes macOS and Linux desktop bundles, which are not published.

## Question and Context
ARC-ADR-009 recorded "Releases ship the CLI only". Commit be40d86 ("fix(release): publish Windows desktop installers", authored under the owner's own git identity, shipped as v2.1.2) added a Windows desktop installer job to the release workflow, and the release has published installers since. ARC-ADR-015 kept the contradiction as an open question.

## Decision
A tagged release publishes, in one GitHub Release:
- The CLI as one archive per target: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin` (`.tar.gz`) and `x86_64-pc-windows-msvc` (`.zip`), each containing the binary, README and licences.
- The Windows desktop app as an MSI and an NSIS installer, built with `cargo tauri build --bundles msi,nsis` on `windows-latest`.
- `sha256sums.txt` covering the CLI archives, the `.msi` and the `*-setup.exe`.

macOS and Linux desktop bundles are not built or published; on those platforms the GUI is built from source (README). The release job depends on both the CLI build matrix and the Windows installer job, so a failed installer build blocks the release.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| CLI plus Windows installers (chosen; what the workflow does) | Windows GUI users get installers; CLI targets unchanged | The workflow has no signing step for the installers; macOS and Linux GUI users build from source |
| CLI only (ARC-ADR-009) | Smallest release scope | Contradicted by be40d86 and the workflow |
| Desktop bundles for all platforms | Complete GUI distribution | macOS signing and notarisation and per-platform signing material, none of which the workflow has |

## Rationale
The workflow and the owner-authored commit are the observed truth; ARC-ADR-009's reasoning (signing is a release-engineering workstream) still explains why macOS and Linux bundles remain unpublished.

## Consequences
- Positive: the record matches what a release contains.
- Negative: a Windows installer build failure blocks the whole release; the workflow has no signing step for the installers.
- Follow-up: Add macOS and Linux `tauri build` jobs and signing material if those desktop bundles are to be released.

## Dependencies
ARC-ADR-009.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against commit be40d86 (2026-08-13, author schruted345, CHANGELOG v2.1.2 "publish Windows desktop installers") and `.github/workflows/release.yml`: `build` matrix of five CLI targets, job `gui-windows` ("Build Windows desktop installer", `cargo tauri build --bundles msi,nsis`), job `release` with `needs: [prepare, build, gui-windows]`, checksum step over `ssl-toolbox-*.tar.gz`, `ssl-toolbox-*.zip`, `*.msi`, `*-setup.exe`. No signing step appears in the workflow. Conflicts: ARC-ADR-009 (proposed), superseded by this record in the same commit; read the architecture decision index, ARC-ADR-007, ARC-ADR-008, ARC-ADR-015.

## Open Questions
None.
