package contract

import (
	"net/http"
	"strings"
	"testing"
)

func namespaceCases() []testCase {
	return []testCase{
		{"namespaces nest and resolve from the header and the path", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "sys/namespaces/team", map[string]any{
				"custom_metadata": map[string]any{"owner": "hepa"},
			}).ok(t)
			created.equal(t, e.ns+"/team/", "data", "path")
			created.equal(t, map[string]any{"owner": "hepa"}, "data", "custom_metadata")

			id := created.text(t, "data", "id")
			again := e.admin.call(http.MethodPost, "sys/namespaces/team", nil).ok(t)
			again.equal(t, id, "data", "id")

			e.admin.in(e.ns+"/team").call(http.MethodPost, "sys/namespaces/child", nil).ok(t).
				equal(t, e.ns+"/team/child/", "data", "path")

			child := e.ns + "/team/child"
			e.root.in(child).call(http.MethodPost, "sys/mounts/transit", map[string]any{"type": "transit"}).
				status(t, http.StatusNoContent)
			e.root.in(child).call(http.MethodPost, "transit/keys/k", map[string]any{"type": "ed25519"}).ok(t)

			for _, c := range []client{
				e.root.in(child), e.root.in("/" + child + "/"), e.root.in(e.ns + "/team"), e.root.in(e.ns), e.root,
			} {
				prefix := strings.TrimPrefix(child, strings.Trim(c.namespace, "/"))
				prefix = strings.TrimPrefix(prefix, "/")

				if prefix != "" {
					prefix += "/"
				}

				c.call(http.MethodGet, prefix+"transit/keys/k", nil).ok(t).equal(t, "ed25519", "data", "type")
			}

			e.admin.call(http.MethodGet, "transit/keys/k", nil).fails(t, http.StatusNotFound)
			e.root.in(e.ns+"/nope").call(http.MethodGet, "transit/keys/k", nil).
				fails(t, http.StatusNotFound, "namespace not found")

			list := e.admin.call("LIST", "sys/namespaces", nil).ok(t)
			list.equal(t, []string{"team/"}, "data", "keys")
			list.equal(t, e.ns+"/team/", "data", "key_info", "team/", "path")
			e.admin.call(http.MethodGet, "sys/namespaces/team", nil).ok(t).equal(t, id, "data", "id")
			e.admin.call(http.MethodGet, "sys/namespaces/none", nil).fails(t, http.StatusNotFound)
		}},
		{"a namespace with children is not deleted", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "sys/namespaces/team", nil).ok(t)
			e.admin.in(e.ns+"/team").call(http.MethodPost, "sys/namespaces/child", nil).ok(t)
			e.admin.call(http.MethodDelete, "sys/namespaces/team", nil).
				fails(t, http.StatusBadRequest, "unable to delete namespace containing child namespaces")
		}},
		{"a token acts in its namespace and below, never above", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "sys/namespaces/team", nil).ok(t)
			team := e.root.in(e.ns + "/team")
			team.call(http.MethodPost, "sys/mounts/transit", map[string]any{"type": "transit"}).
				status(t, http.StatusNoContent)
			team.call(http.MethodPost, "transit/keys/k", map[string]any{"type": "ed25519"}).ok(t)
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{"type": "ed25519"}).ok(t)

			e.policy("signer", `path "team/transit/sign/k" { capabilities = ["update"] }
path "transit/sign/k" { capabilities = ["update"] }`)
			parent := e.token("signer")
			input := map[string]any{"input": "aGVwYQ=="}
			parent.call(http.MethodPost, "transit/sign/k", input).ok(t)
			parent.call(http.MethodPost, "team/transit/sign/k", input).ok(t)
			parent.in(e.ns+"/team").call(http.MethodPost, "transit/sign/k", input).ok(t)

			team.call(http.MethodPut, "sys/policies/acl/signer",
				map[string]any{"policy": `path "transit/sign/k" { capabilities = ["update"] }`}).
				status(t, http.StatusNoContent)

			created := team.call(http.MethodPost, "auth/token/create",
				map[string]any{"policies": []string{"signer"}, "no_default_policy": true}).ok(t)
			token := created.text(t, "auth", "client_token")

			if !strings.HasSuffix(token, "."+e.admin.call(http.MethodGet, "sys/namespaces/team", nil).
				text(t, "data", "id")) {
				t.Fatalf("a namespace token %q does not carry its namespace's ID", token)
			}

			inner := team.as(token)
			inner.call(http.MethodPost, "transit/sign/k", input).ok(t)
			inner.in(e.ns).call(http.MethodPost, "team/transit/sign/k", input).ok(t)
			inner.in(e.ns).call(http.MethodPost, "transit/sign/k", input).denied(t)
			inner.in("").call(http.MethodGet, "auth/token/lookup-self", nil).denied(t)
		}},

		{"namespace names are checked and never shadow a path", func(t *testing.T, e *env) {
			for _, c := range []struct{ name, message string }{
				{"sys", `"sys/" is a reserved path and cannot be used as a namespace name`},
				{"auth", `"auth/" is a reserved path and cannot be used as a namespace name`},
				{"cubbyhole", `"cubbyhole/" is a reserved path and cannot be used as a namespace name`},
				{"identity", `"identity/" is a reserved path and cannot be used as a namespace name`},
				{"root", `"root/" is a reserved path and cannot be used as a namespace name`},
				{"a b", `"a b" contains space characters that cannot be used in a namespace name`},
				{"transit", `failed to insert namespace entry: cannot mount namespace over existing mount "` + e.ns + `/transit/"`},
			} {
				e.admin.call(http.MethodPost, "sys/namespaces/"+c.name, nil).fails(t, http.StatusBadRequest, c.message)
			}

			e.admin.call(http.MethodPost, "sys/namespaces/team", nil).ok(t)
			e.admin.call(http.MethodPost, "sys/mounts/team", map[string]any{"type": "transit"}).
				fails(t, http.StatusBadRequest, "path in use at "+e.ns+"/team/auth/token/")
			e.admin.call(http.MethodGet, "sys/mounts", nil).ok(t)
		}},
	}
}
