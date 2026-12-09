# baomem

An in-process OpenBao 2.7.3 test double for Go (README.md). The hepdevorg organization's AGENTS.md
and owner decisions ([planning](https://github.com/hepdevorg/planning)) apply here.

## Fidelity first

- The contract (`contract/`) is the product. A behavior baomem promises is a contract case; a case
  passes against a real `bao server -dev` 2.7.3 (`make contract`) before baomem implements it.
- To add or change behavior: write the case, run `make contract` and make the case match what the
  real server answers (statuses, exact error messages, fields), then implement it in baomem until
  `make test` passes. Never change an expectation to suit baomem.
- Every case must be able to fail for a real bug: name the regression it catches, break baomem to
  see it fail, and record that mutation in the PR. No tests that only restate the code.
- A behavior baomem does not implement answers `501` through `notImplemented` (paths OpenBao serves
  are listed in `unimplemented.go`), has a request in `TestUnimplementedAnswers501`, and a row in
  README's capabilities table. A row is "Supported" only when a contract case covers it. Never fake
  an answer.
- Moving to a new OpenBao release: change `BAO_VERSION` and its digests in the Makefile and
  `version` in `core.go`, run `make contract`, and fix baomem where the contract shows a change.

## Code

- Shared mutable state uses `github.com/puzpuzpuz/xsync/v4` maps or `sync/atomic`; never mutexes
  (including `xsync.RBMutex`) or lock substitutes. Stored entries (tokens, keys, roles, secret IDs)
  are immutable: a change stores a copy through `Compute`.
- Strict golangci-lint v2.15.0 with `wsl_v5`, gofumpt and golines; lint never fails. No TODO,
  FIXME or "later" comments; no comments that restate the code.
- No `time.Sleep`: tests move baomem's clock with `Server.Advance`, the real harness waits on a
  timer.
- No backwards compatibility until the owner revokes that rule: change the API and update the
  callers (hepos repositories pin a version).

## Verification and PRs

- Before every push: `make fast` (under 10 s, no Docker, no network).
- Merge evidence: the CI run (`.github/workflows/ci.yml`: `make gate` on Linux and macOS) green
  at the PR head, plus `make gate` run locally at that head, both linked or recorded in the PR with
  the mutation proof. `make contract` runs a local `bao` process, not a container.
- The workflow runs on GitHub-hosted runners with `pull_request` (never `pull_request_target`),
  read-only permissions and no secrets; actions are pinned by full commit SHA.
- Work in a worktree (`git -C baomem worktree add ../wt/baomem-<topic> -b <branch> origin/main`),
  open PRs as drafts, write commit messages to a file (`git commit -F`), and merge with
  `gh pr merge <n> --squash --match-head-commit <sha>` once CI is green at `<sha>`.
- Releases are tags `vX.Y.Z` on `main`, named in the release notes with the OpenBao version they
  match.
