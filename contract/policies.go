package contract

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

func policyCases() []testCase {
	return []testCase{
		{"policies are written, read, listed and deleted", func(t *testing.T, e *env) {
			rules := `path "transit/decrypt/k" { capabilities = ["update"] }`
			e.policy("Reader", rules)

			read := e.admin.call(http.MethodGet, "sys/policies/acl/reader", nil).ok(t)
			read.equal(t, "reader", "data", "name")
			read.equal(t, rules, "data", "policy")

			list := e.admin.call("LIST", "sys/policies/acl", nil).ok(t).texts(t, "data", "keys")
			if !slices.Equal(list, []string{"default", "reader"}) {
				t.Fatalf("policies %v", list)
			}

			e.admin.call(http.MethodDelete, "sys/policies/acl/reader", nil).status(t, http.StatusNoContent)
			e.admin.call(http.MethodGet, "sys/policies/acl/reader", nil).fails(t, http.StatusNotFound)
			e.admin.call(http.MethodDelete, "sys/policies/acl/default", nil).
				fails(t, http.StatusBadRequest, "cannot delete default policy")
			e.admin.call(http.MethodDelete, "sys/policies/acl/root", nil).
				fails(t, http.StatusBadRequest, "cannot delete \"root\" policy")
			e.admin.call(http.MethodPut, "sys/policies/acl/root", map[string]any{"policy": rules}).
				fails(t, http.StatusBadRequest, "cannot update \"root\" policy")
		}},
		{"malformed policies are refused", func(t *testing.T, e *env) {
			full := e.ns + "/x/+*"
			for _, c := range []struct{ rules, message string }{
				{
					`path "x" { capabilities = ["bogus"] }`,
					`failed to parse policy: path "x": path "x": invalid capability "bogus"`,
				},
				{`path "x" {`, "failed to parse policy: At 1:12: object expected closing RBRACE got: EOF"},
				{
					`path "x/+*" { capabilities = ["read"] }`,
					`failed to parse policy: path "x/+*": path "` + full + `": invalid use of wildcards ('+*' is forbidden)`,
				},
				{`path "x" {
  capabilities = ["update"]
  min_wrapping_ttl = "10m"
  max_wrapping_ttl = "1m"
}`, `failed to parse policy: path "x": max_wrapping_ttl cannot be less than min_wrapping_ttl`},
				{`bogus "x" {}`, "failed to parse policy: 1 error occurred:\n\t* invalid key \"bogus\" on line 0\n\n"},
			} {
				e.admin.call(http.MethodPut, "sys/policies/acl/bad", map[string]any{"policy": c.rules}).
					fails(t, http.StatusBadRequest, c.message)
			}
		}},
		{"the most specific path rule decides", func(t *testing.T, e *env) {
			for _, name := range []string{"a", "ab", "b"} {
				e.admin.call(http.MethodPost, "transit/keys/"+name, map[string]any{}).ok(t)
			}

			e.policy("globs", `
path "transit/keys/*" { capabilities = ["read"] }
path "transit/keys/a*" { capabilities = ["deny"] }
path "transit/keys/ab" { capabilities = ["read"] }
path "transit/+/b" { capabilities = ["deny"] }
path "transit/encrypt/+" { capabilities = ["update"] }
path "transit/encrypt/*" { capabilities = ["deny"] }
path "transit/encrypt/b" { capabilities = ["deny"] }
`)
			globs := e.token("globs")
			globs.call(http.MethodGet, "transit/keys/a", nil).denied(t)
			globs.call(http.MethodGet, "transit/keys/ab", nil).ok(t)
			globs.call(http.MethodGet, "transit/keys/b", nil).ok(t)
			globs.call(http.MethodPost, "transit/encrypt/a", map[string]any{"plaintext": "aGVwYQ=="}).ok(t)
			globs.call(http.MethodPost, "transit/encrypt/b", map[string]any{"plaintext": "aGVwYQ=="}).denied(t)
		}},
		{"deny in one policy beats a grant in another", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{}).ok(t)
			e.policy("grant", `path "transit/keys/k" { capabilities = ["read"] }`)
			e.policy("deny", `path "transit/keys/k" { capabilities = ["deny"] }`)
			e.token("grant").call(http.MethodGet, "transit/keys/k", nil).ok(t)
			e.token("grant", "deny").call(http.MethodGet, "transit/keys/k", nil).denied(t)
		}},
		{"create and update are told apart by existence", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/existing", map[string]any{}).ok(t)
			e.role("existing", map[string]any{"token_policies": "default"})
			e.policy("updater", `path "transit/keys/*" { capabilities = ["update"] }
path "transit/encrypt/*" { capabilities = ["update"] }
path "auth/approle/role/*" { capabilities = ["update"] }`)
			e.policy("creator", `path "transit/keys/*" { capabilities = ["create"] }
path "transit/encrypt/*" { capabilities = ["create"] }
path "auth/approle/role/*" { capabilities = ["create"] }`)

			updater, creator := e.token("updater"), e.token("creator")
			plaintext := map[string]any{"plaintext": "aGVwYQ=="}

			updater.call(http.MethodPost, "transit/keys/fresh", map[string]any{}).ok(t)
			creator.call(http.MethodPost, "transit/keys/other", map[string]any{}).denied(t)
			updater.call(http.MethodPost, "transit/encrypt/existing", plaintext).ok(t)
			updater.call(http.MethodPost, "transit/encrypt/upserted", plaintext).denied(t)
			creator.call(http.MethodPost, "transit/encrypt/upserted", plaintext).ok(t)
			creator.call(http.MethodPost, "transit/encrypt/upserted", plaintext).denied(t)
			updater.call(http.MethodPost, "auth/approle/role/existing", map[string]any{"token_ttl": "1h"}).
				status(t, http.StatusNoContent)
			updater.call(http.MethodPost, "auth/approle/role/new", map[string]any{}).denied(t)
			creator.call(http.MethodPost, "auth/approle/role/new", map[string]any{}).status(t, http.StatusNoContent)
			creator.call(http.MethodPost, "auth/approle/role/existing", map[string]any{}).denied(t)
		}},
		{"allowed and denied parameters", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{}).ok(t)
			e.admin.call(http.MethodPost, "transit/keys/k/rotate", nil).ok(t)
			e.policy("tuner", `
path "transit/keys/+/config" {
  capabilities = ["update"]
  allowed_parameters = {
    "min_decryption_version" = ["1", "2"]
    "deletion_allowed" = []
  }
  denied_parameters = {
    "deletion_allowed" = [true]
  }
}
path "transit/keys/k/rotate" {
  capabilities = ["update"]
  denied_parameters = { "*" = [] }
}
path "transit/encrypt/k" {
  capabilities = ["update"]
  allowed_parameters = { "plaintext" = ["aGVw*"] }
}
`)
			tuner := e.token("tuner")
			path := "transit/keys/k/config"
			tuner.call(http.MethodPost, path, map[string]any{"min_decryption_version": "2"}).ok(t)
			tuner.call(http.MethodPost, path, map[string]any{"min_decryption_version": 2}).denied(t)
			tuner.call(http.MethodPost, path, map[string]any{"min_decryption_version": "3"}).denied(t)
			tuner.call(http.MethodPost, path, map[string]any{"deletion_allowed": false}).ok(t)
			tuner.call(http.MethodPost, path, map[string]any{"deletion_allowed": true}).denied(t)
			tuner.call(http.MethodPost, path, map[string]any{"exportable": true}).denied(t)
			tuner.call(http.MethodPost, path, map[string]any{"MIN_DECRYPTION_VERSION": "2"}).ok(t)
			tuner.call(http.MethodPost, "transit/keys/k/rotate", nil).ok(t)
			tuner.call(http.MethodPost, "transit/keys/k/rotate", map[string]any{"x": 1}).denied(t)
			tuner.call(http.MethodPost, "transit/encrypt/k", map[string]any{"plaintext": "aGVwYQ=="}).ok(t)
			tuner.call(http.MethodPost, "transit/encrypt/k", map[string]any{"plaintext": "eGVwYQ=="}).denied(t)
		}},
		{"the default policy lets a token look itself up and unwrap", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "auth/token/create", map[string]any{"policies": []string{}}).ok(t)
			created.equal(t, []string{"default"}, "auth", "policies")
			token := e.admin.as(created.text(t, "auth", "client_token"))
			token.call(http.MethodGet, "auth/token/lookup-self", nil).ok(t)
			token.call(http.MethodPost, "sys/wrapping/wrap", map[string]any{"a": "b"}, "X-Vault-Wrap-TTL", "60").ok(t)
			token.call(http.MethodGet, "sys/policies/acl/default", nil).denied(t)
		}},

		{"a path rule stops at its expiration", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{}).ok(t)

			expiration := time.Now().Add(3 * time.Second).UTC().Format(time.RFC3339)
			e.policy("brief", `path "transit/keys/k" {
  capabilities = ["read"]
  expiration = "`+expiration+`"
}`)
			brief := e.token("brief")
			brief.call(http.MethodGet, "transit/keys/k", nil).ok(t)
			e.advance(5 * time.Second)
			brief.call(http.MethodGet, "transit/keys/k", nil).denied(t)
		}},
	}
}
