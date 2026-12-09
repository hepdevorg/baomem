---
name: baomem-migrate-from-container
description: Moving a Go repository's OpenBao tests from a bao container or dev server onto baomem. Use when a fast test tier must run OpenBao tests without Docker, or when replacing an openbaotest-style helper that reaches a disposable OpenBao.
---

# Migrating OpenBao tests to baomem

The fast tier runs the tests against baomem; the integration tier keeps running the same tests
against the container. Neither copy of a test is deleted.

## Steps

1. Inventory the repository's OpenBao surface: its client, its test helpers and the operator
   scripts that configure OpenBao. Check every path and parameter against the capabilities table
   in baomem's README. Done when each one is Supported, Partial, or listed as a gap; a test that
   needs a gap stays in the integration tier, or the gap is added first (`baomem-contract`).
2. Pin the release: `go get github.com/hepdevorg/baomem@<version>`.
3. Make the test helper choose its server: the container when the integration tier's variables
   are set, else a double per test:

```go
// openBao answers the OpenBao a test runs against: the server the
// integration tier starts (OPENBAO_ADDR and OPENBAO_TOKEN), else a double
// of its own.
func openBao(t *testing.T) (address, rootToken string) {
	t.Helper()

	if address, ok := os.LookupEnv("OPENBAO_ADDR"); ok {
		return address, os.Getenv("OPENBAO_TOKEN")
	}

	bao := baomem.New(t)

	return bao.URL, bao.RootToken
}
```

4. Port the operator configuration to API calls in the helper: mounts, the repository's own policy
   files read from disk, roles and keys. The double runs no `bao` CLI, and `sys/audit` lists no
   devices, so a script's audit check stays with the container.
5. Move the tests from the integration build tag into the default build, and run the fast tier;
   then run the integration tier with the container variables set, so the same tests also pass
   against real OpenBao.

Done when the fast tier runs every migrated test with no Docker, the integration tier runs the
same tests against the container, and both are green.
