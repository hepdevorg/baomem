package contract

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func tokenCases() []testCase {
	return []testCase{
		{"a created token looks itself up and renews", func(t *testing.T, e *env) {
			e.policy("p", `path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }`)
			created := e.admin.call(http.MethodPost, "auth/token/create", map[string]any{
				"policies": []string{"p"}, "no_default_policy": true, "ttl": "1h", "num_uses": 0,
				"meta": map[string]any{"purpose": "contract"}, "display_name": "Worker",
			}).ok(t)
			created.equal(t, []string{"p"}, "auth", "policies")
			created.equal(t, []string{"p"}, "auth", "token_policies")
			created.equal(t, 3600, "auth", "lease_duration")
			created.equal(t, true, "auth", "renewable")
			created.equal(t, "service", "auth", "token_type")
			created.equal(t, false, "auth", "orphan")
			created.equal(t, map[string]any{"purpose": "contract"}, "auth", "metadata")

			token := created.text(t, "auth", "client_token")
			if !strings.HasPrefix(token, "s.") {
				t.Fatalf("token %q is not a service token", token)
			}

			self := e.admin.as(token)
			lookup := self.call(http.MethodGet, "auth/token/lookup-self", nil).ok(t)
			lookup.equal(t, token, "data", "id")
			lookup.equal(t, created.text(t, "auth", "accessor"), "data", "accessor")
			lookup.equal(t, []string{"p"}, "data", "policies")
			lookup.equal(t, "auth/token/create", "data", "path")
			lookup.equal(t, "token-Worker", "data", "display_name")
			lookup.equal(t, 3600, "data", "creation_ttl")
			lookup.equal(t, "service", "data", "type")
			lookup.equal(t, map[string]any{"purpose": "contract"}, "data", "meta")

			if ttl := lookup.number(t, "data", "ttl"); ttl < 3500 || ttl > 3600 {
				t.Fatalf("ttl %d", ttl)
			}

			renewed := self.call(http.MethodPost, "auth/token/renew-self", map[string]any{"increment": "2h"}).ok(t)
			renewed.equal(t, token, "auth", "client_token")
			renewed.equal(t, 7200, "auth", "lease_duration")
			self.call(http.MethodGet, "sys/policies/acl/p", nil).denied(t)
		}},
		{"a token expires at the end of its TTL", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "auth/token/create",
				map[string]any{"policies": []string{"default"}, "ttl": "1s"}).ok(t)
			token := e.admin.as(created.text(t, "auth", "client_token"))
			token.call(http.MethodGet, "auth/token/lookup-self", nil).ok(t)
			e.advance(2 * time.Second)
			token.call(http.MethodGet, "auth/token/lookup-self", nil).unauthenticated(t)
		}},
		{"a token with uses is revoked by its last use, a denied use included", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "auth/token/create",
				map[string]any{"policies": []string{"default"}, "num_uses": 3}).ok(t)
			created.equal(t, 3, "auth", "num_uses")

			token := e.admin.as(created.text(t, "auth", "client_token"))
			token.call(http.MethodGet, "sys/policies/acl/default", nil).denied(t)
			token.call(http.MethodGet, "auth/token/lookup-self", nil).ok(t).equal(t, 1, "data", "num_uses")
			token.call(http.MethodGet, "auth/token/lookup-self", nil).ok(t).equal(t, -1, "data", "num_uses")
			token.call(http.MethodGet, "auth/token/lookup-self", nil).unauthenticated(t)
		}},
		{"a periodic token renews up to its explicit max TTL", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "auth/token/create", map[string]any{
				"policies": []string{"default"}, "period": "3s", "explicit_max_ttl": "4s",
			}).ok(t)
			created.equal(t, 3, "auth", "lease_duration")

			token := e.admin.as(created.text(t, "auth", "client_token"))
			e.advance(2 * time.Second)

			renewed := token.call(http.MethodPost, "auth/token/renew-self", nil).ok(t)
			if lease := renewed.number(t, "auth", "lease_duration"); lease < 1 || lease > 2 {
				t.Fatalf("lease %d after renewal near the explicit max TTL", lease)
			}

			warnings := renewed.texts(t, "warnings")
			if len(warnings) != 1 ||
				!strings.HasPrefix(warnings[0], `TTL of "3s" exceeded the effective max_ttl of "`) ||
				!strings.HasSuffix(warnings[0], `"; TTL value is capped accordingly`) {
				t.Fatalf("warnings %q", warnings)
			}
		}},
		{"a token revokes itself and its children", func(t *testing.T, e *env) {
			e.policy("parent", `path "auth/token/create" { capabilities = ["update"] }
path "auth/token/revoke-self" { capabilities = ["update"] }`)
			parent := e.token("parent")
			child := parent.call(http.MethodPost, "auth/token/create",
				map[string]any{"policies": []string{"parent"}, "no_default_policy": true}).ok(t)
			parent.call(http.MethodPost, "auth/token/create", map[string]any{"policies": []string{"other"}}).
				fails(t, http.StatusBadRequest, "child policies must be subset of parent")

			childToken := parent.as(child.text(t, "auth", "client_token"))
			parent.call(http.MethodPost, "auth/token/revoke-self", nil).status(t, http.StatusNoContent)
			parent.call(http.MethodPost, "auth/token/revoke-self", nil).unauthenticated(t)
			childToken.call(http.MethodPost, "auth/token/revoke-self", nil).unauthenticated(t)
		}},
		{"the root token looks up other tokens by token and accessor", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "auth/token/create",
				map[string]any{"policies": []string{"default"}}).ok(t)
			token, accessor := created.text(t, "auth", "client_token"), created.text(t, "auth", "accessor")
			e.admin.call(http.MethodPost, "auth/token/lookup", map[string]any{"token": token}).ok(t).
				equal(t, accessor, "data", "accessor")

			byAccessor := e.admin.call(http.MethodPost, "auth/token/lookup-accessor",
				map[string]any{"accessor": accessor}).ok(t)
			byAccessor.equal(t, "", "data", "id")
			e.admin.call(http.MethodPost, "auth/token/revoke-accessor", map[string]any{"accessor": accessor}).
				status(t, http.StatusNoContent)
			e.admin.as(token).call(http.MethodGet, "auth/token/lookup-self", nil).unauthenticated(t)
			e.admin.call(http.MethodPost, "auth/token/lookup", map[string]any{"token": token}).
				fails(t, http.StatusForbidden, "bad token")
		}},
	}
}
