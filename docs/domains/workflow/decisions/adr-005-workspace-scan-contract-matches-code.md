---
id: WFL-ADR-005
type: decision
domain: workflow
status: proposed
owner: Jared
release_scope: [unresolved]
applies_to: [workflow]
depends_on: [WFL-SPEC-006]
external_dependencies: []
supersedes: []
superseded_by: []
---
# WFL-SPEC-006 states the scan behaviours the code implements, including its soft file cap

## Scope
The board-resolved scan behaviours (IWH-04, IWH-05) and the classification and cap rules of WFL-SPEC-006. Not recent jobs (WFL-ADR-004).

## Question and Context
The hardening board resolved two scan fixes the legacy text never stated (compound PEM names classified by suffix; no descent into symlinks), and WFL-SPEC-006 listed them as open questions. Reading `scan_dir` and `detect_artifact_kind` for them showed three more places where the spec's wording differs from the code.

## Decision
WFL-SPEC-006 states, as the code does:
- IWH-04: a `.pem` whose stem ends in `key` or `csr` as a whole token (bare, or after `.`, `_` or `-`) is `Key` or `Csr`; any other `.pem` is `Cert`. Implemented and tested (`detect_artifact_kind_handles_chain_and_legacy_names`).
- IWH-05: every symlink is skipped, directories and files alike, so the scan never leaves the root through one. Implemented; the directory case is tested (`workspace_scan_skips_symlinked_directories_outside_root`, Unix only).
- Chain precedence: a file whose name contains `chain` with extension `crt`, `cer`, `pem`, `p7b` or `p7c` is `Chain` before any other rule. A `.p7b` or `.p7c` without `chain` in its name is not classified at all. The legacy table showed `.crt`/`.cer` chain handling but not `.pem`.
- The 200-file limit is soft: it is checked when a directory scan starts and after each subdirectory returns, not per file. The scan stops descending once 200 files are collected, but a single directory is read in full, so a result can exceed 200. Depth is capped at four levels below the root (a depth above 4 returns).
- Verification: the extension table, compound-name and symlink-directory rules have tests; the 200-file limit and the depth limit have none.

## Alternatives
| Option | Benefits | Costs or limitations |
| --- | --- | --- |
| Describe the code as it is (chosen) | The contract is true and testable | The soft cap reads as less strict than "capped at 200" |
| Keep "capped at 200 files" | Faithful to legacy text | Wrong for a directory holding more than 200 matching files |
| Change the code to a hard cap | Matches the legacy wording | Code change; not a documentation call |

## Rationale
The code is the observed truth; whether the cap should be hard is a product call the owner can make separately.

## Consequences
- Positive: WFL-SPEC-006 can be checked against `workflow.rs`.
- Negative: a very large flat directory can make the scan, and a UI listing it, larger than 200 entries.
- Follow-up: decide whether the cap should be hard, and add tests for the cap and the depth limit.

## Dependencies
WFL-SPEC-006.

## Evidence
Made by Claude (Sonnet) on Jared's behalf on 2026-12-03 while reconciling ARC-PLAN-001 open questions (ARC-ADR-015); not reviewed by the owner. Verified against `crates/ssl-toolbox-ops/src/workflow.rs` lines 497-526 (`scan_dir`: depth and 200 checks at 498, symlink skip at 512, per-subdirectory re-check at 523-525, no per-file check), 539-544 (`should_skip_dir`), 546-583 (`detect_artifact_kind`), 585-591 (`has_named_suffix`), tests at 1222-1240 and 1242-1267. Board IWH-04/IWH-05: docs/history/superpowers/boards/2026-04-15-interactive-workflow-hardening-execution-board.md. Conflicts: none found; read the workflow decision index, WFL-SPEC-006, WFL-REQ-001.

## Open Questions
None.
