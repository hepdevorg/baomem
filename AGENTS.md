# baomem

An in-process OpenBao 2.7.3 test double for Go, and the contract suite that holds it to the real
server. The hepdevorg organization's AGENTS.md and owner decisions
([planning](https://github.com/hepdevorg/planning)) apply here too.

## Layout

- Package `baomem` (repository root): the double. `core.go` is the request pipeline (namespace
  resolution, token check, ACL, routing, response wrapping); one file per area: `sys.go`,
  `token.go`, `policy.go`, `approle.go`, `wrapping.go`, `transit.go` and `transitkey.go`.
- `unimplemented.go`: every path OpenBao 2.7.3 serves that baomem does not.
- `contract/`: the exported suite, one file per area; `contract/openbao_test.go` (build tag
  `contract`) runs it against a real `bao server -dev`.
- `internal/keywrap`: RFC 5649 key wrap for transit's BYOK import.
- `defaultpolicy.hcl`: OpenBao's default policy, MPL-2.0; everything else is MIT.
- `skills/`: Agent Skills for consumers and contributors. Adding or changing a capability follows
  [`skills/baomem-contract`](skills/baomem-contract/SKILL.md).

## Fidelity rules

- The contract is the product. A capability is Supported in the README table only when a contract
  case checks it and passes against the real `bao server -dev` 2.7.3 (`make contract`) and against
  baomem (`make test`). Expectations come from the real server; baomem follows them.
- Every OpenBao path baomem does not serve answers `501` through `notImplemented`: list it in
  `unimplemented.go`, add a request to `TestUnimplementedAnswers501`, and mark its README row
  Not implemented. Paths OpenBao itself does not serve keep OpenBao's own errors.
- A divergence found by probing both servers also gets a probe in `contract/differential_test.go`,
  which `make contract` runs against both and requires identical statuses and error messages.
- Every test can go red for a real bug; prove it by breaking the code, and record the mutation in
  the PR.
- Go blocks in README.md and `skills/` are copied verbatim from `example_test.go` or the contract;
  `TestDocumentedCodeCompiles` fails when one drifts. Edit the code first, then copy it.
- Moving to a new OpenBao release: `BAO_VERSION` and its digests in the Makefile, `version` in
  `core.go`, then `make contract` and fix what it shows.

## Code

- Shared state lives in `github.com/puzpuzpuz/xsync/v4` maps and `sync/atomic`; stored entries
  (tokens, keys, roles, secret IDs) are immutable values replaced through `Compute`. Mutexes and
  lock substitutes are out, as the org rules require.
- Lint is golangci-lint v2.15.0, pinned and installed by the Makefile, with the rules in
  `.golangci.yml`; it stays at 0 issues.
- Comments carry only a why the code cannot show, in one line where possible; open work goes to an
  issue.
- Time moves through `Server.Advance` in tests and a timer in the real harness.
- Breaking changes are allowed (org rule: no backwards compatibility); consumers pin a tag.

## Merging

- `make fast` before every push; `make help` lists the targets.
- Merge evidence: CI formatting, lint, tests under `-race` and real OpenBao contracts green on
  Linux and macOS at the PR head, plus a local `make gate` at that head, recorded in the PR with
  the mutation proof.
- Work in `../wt/baomem-<topic>` worktrees, open PRs as drafts, and merge with
  `gh pr merge <n> --squash --match-head-commit <sha>`.

## Releasing

1. Wait for the CI run of the merge commit on `main` to go green.
2. Tag it: `git tag -a vX.Y.Z -m "baomem vX.Y.Z: OpenBao <version> behavior" <sha>`, then
   `git push origin vX.Y.Z`.
3. `gh release create vX.Y.Z --verify-tag` with notes naming the OpenBao version and the PRs.
4. Check consumers can fetch it: `go get github.com/hepdevorg/baomem@vX.Y.Z` in a scratch module.
