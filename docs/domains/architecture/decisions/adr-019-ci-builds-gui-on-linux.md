---
id: ARC-ADR-019
type: decision
domain: architecture
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [all]
depends_on: [ARC-REQ-001, ARC-REQ-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# CI installs the Tauri Linux libraries and builds the GUI frontend before the cargo steps

## Scope
The GitHub Actions CI workflow (`.github/workflows/ci.yml`), both jobs. Not the release workflow.

## Question and Context
Every CI run on `main` from 2026-08-14 failed at Clippy and Generate coverage, so no PR could meet ARC-REQ-001 FR-6 or ARC-REQ-006 FR-1. The Linux runner lacked `gio-2.0` and the other GTK/WebKit libraries the Tauri GUI crate links. With those installed, `tauri::generate_context!` also needs `frontendDist` (`crates/ssl-toolbox-gui/ui/dist`, gitignored) to exist. Separately, `base64_decode` in core failed current stable's `clippy::question_mark`.

## Decision
Both CI jobs install `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev` and `librsvg2-dev`, set up Node (LTS, npm cache) and run `npm ci && npm run build` in the UI before any cargo step. `base64_decode` uses `?`. Landed as its own PR (#4, issue #3) before #2, on Jared's choice: "Fix CI first".

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Install libraries and build the frontend (chosen) | Whole workspace is checked, tested and covered as the gates state; GUI typecheck runs in CI | About a minute of apt and npm per job |
| Exclude `ssl-toolbox-gui` from CI cargo steps | Faster | GUI crate unchecked; gates no longer cover `--workspace` as ARC-REQ-006 states |
| Commit a placeholder `ui/dist` | No Node in CI | A tracked build artifact that can drift from the real frontend |

## Rationale
The gates name `--workspace`; the root-cause fix gives CI what the workspace needs to build rather than narrowing what CI checks.

## Consequences
- Positive: CI is green again; the GUI typecheck now runs on every PR.
- Negative: Longer CI jobs.
- Follow-up: None.

## Dependencies
ARC-REQ-001, ARC-REQ-006.

## Evidence
Made by Claude (Opus) on Jared's behalf on 2026-12-03 while merging #2; the separate-PR route is Jared's ruling. Failure seen in run 47160535544 (`The system library gio-2.0 required by crate gio-sys was not found`) and the pre-push clippy failure at `crates/ssl-toolbox-core/src/convert.rs:117`; PR #4 run 47161564315 passed both jobs. Conflicts: none found; read the architecture decision index, ARC-REQ-001, ARC-REQ-006.

## Open Questions
None.
