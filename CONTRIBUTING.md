# Contributing to ssl-toolbox

This is a contributor guide. It restates the rules briefly; the **records under `docs/domains/` are the spec** (map: [docs/README.md](docs/README.md)), and each rule below names the record that governs it. If this guide and a record disagree, the record wins.

```
records (define behavior) -> tests (encode behavior) -> code (satisfies tests)
```

## Issues

Track every feature and bug as a GitHub Issue before work begins. An issue states which tests are missing or need updating, the testable behavior the change should produce, and whether any record needs updating. A PR without an issue is not merged. — [ARC-REQ-002](docs/domains/architecture/requirements/req-002-issues-track-work.md)

## Spec first, then tests, then code

- The records define behavior. Tests encode the records; code satisfies the tests. If the code and a record disagree, the record wins: fix the record first (if it is wrong), then the tests, then the code. — [ARC-REQ-003](docs/domains/architecture/requirements/req-003-spec-first-records-tests-code.md)
- Any behavioral change updates its records in the same PR. Changing a recorded known tradeoff means updating that decision record in the same PR (same record).
- Red, green, refactor: write the tests and watch them fail; write the minimum code to pass without touching the tests; then refactor with assertions unchanged. Never modify a test to make code pass. — [ARC-REQ-004](docs/domains/architecture/requirements/req-004-tdd-red-green-refactor.md)
- No masked signals: exact assertions (`assert_eq!(result, Ok(expected))`, not `assert!(result.is_ok())`; no `count > 0` when the count is known); every test must fail if the behavior it guards breaks. — [ARC-REQ-005](docs/domains/architecture/requirements/req-005-no-masked-signals.md)
- Tests are written at the declared seams. — [ARC-SPEC-009](docs/domains/architecture/specs/spec-009-l0-test-seams.md). Verification mode (automated TDD plus owner UAT): [ARC-ADR-001](docs/domains/architecture/decisions/adr-001-verification-mode-hybrid.md).

## CI gates

CI runs on every push and PR and must be green before merge: `cargo test --workspace`; `cargo clippy --workspace -- -D warnings`; `cargo fmt --all --check`; `cargo check -p ssl-toolbox --no-default-features` (the sans-Sectigo build, which must also pass for any PR touching `ssl-toolbox-ca-sectigo` or the `sectigo` feature). — [ARC-REQ-006](docs/domains/architecture/requirements/req-006-ci-gates.md)

### Local pre-push

```bash
git config core.hooksPath .githooks
```

`.githooks/pre-push` runs `cargo fmt --all -- --check` then `cargo clippy --workspace -- -D warnings` and aborts the push on failure. Run tests locally with `cargo test --workspace`. — [ARC-REQ-011](docs/domains/architecture/requirements/req-011-pre-push-hook.md)

## Pull requests

All changes land by PR against `main`; direct commits to `main` are not permitted. Each PR references its issue (`Closes #N` or `Ref #N`), adds a `CHANGELOG.md` entry under `[Unreleased]`, updates the records it changes, resolves every review comment and has green CI. — [ARC-REQ-001](docs/domains/architecture/requirements/req-001-changes-land-by-pr.md)

## CHANGELOG format

Each PR adds one entry per issue under `## [Unreleased]`:

```markdown
### <type>: <short description> (`<commit-sha>`) — closes #N

One or two sentences describing what changed and why.
Reference [#N](https://github.com/trepidity/SSL-Toolbox/issues/N) for full context.
```

Types: `feat`, `fix`, `docs`, `chore`, `decision` (a decision with no code change, kept long-term). — [ARC-SPEC-010](docs/domains/architecture/specs/spec-010-changelog-entry-format.md)
