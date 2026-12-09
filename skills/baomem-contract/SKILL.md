---
name: baomem-contract
description: Adding or changing a capability of baomem itself. Use when baomem lacks an OpenBao behavior, answers differently from OpenBao, or a row of its capabilities table changes.
---

# Adding a capability to baomem

The contract (`contract/`) is what baomem promises. A behavior enters it only as observed on a real
`bao server -dev` 2.7.3; baomem then follows. Work in a worktree of `hepdevorg/baomem`.

## Steps

1. Fetch the real server once: `make bao`.
2. Write the case in the area's file under `contract/` (and its `...Cases()` list): API calls with
   the exact status, error messages and fields you expect. Each case runs in a namespace of its own;
   `e.advance` moves time on both targets. An existing case, for the shape:

```go
		{"a token expires at the end of its TTL", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "auth/token/create",
				map[string]any{"policies": []string{"default"}, "ttl": "1s"}).ok(t)
			token := e.admin.as(created.text(t, "auth", "client_token"))
			token.call(http.MethodGet, "auth/token/lookup-self", nil).ok(t)
			e.advance(2 * time.Second)
			token.call(http.MethodGet, "auth/token/lookup-self", nil).unauthenticated(t)
		}},
```

3. Run `make contract`. Done when the case passes against the real server: correct every
   expectation the real server contradicts; the real answer is the truth.
4. Implement it in baomem until `make test` passes. If the path answered 501, remove it from
   `unimplemented.go` and from `TestUnimplementedAnswers501`.
5. Break the new code on purpose and see the case go red; record that mutation in the PR.
6. Mark the README capabilities row Supported, citing the case; a behavior without a case stays
   Partial.
7. Run `make gate`, open a draft PR with the evidence, and merge once CI is green at its head.

Done when the case passes against both targets, the mutation is recorded, and the row is updated.
