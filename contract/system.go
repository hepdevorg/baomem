package contract

import (
	"net/http"
	"slices"
	"testing"
)

func systemCases() []testCase {
	return []testCase{
		{"health answers unauthenticated at the root only", func(t *testing.T, e *env) {
			anonymous := e.root.as("")
			health := anonymous.call(http.MethodGet, "sys/health", nil).ok(t)
			health.equal(t, true, "initialized")
			health.equal(t, false, "sealed")
			health.equal(t, false, "standby")
			health.equal(t, "2.7.3", "version")
			anonymous.call(http.MethodHead, "sys/health", nil).ok(t)
			anonymous.in(e.ns).call(http.MethodGet, "sys/health", nil).
				fails(t, http.StatusBadRequest, "operation unavailable in namespaces")

			status := anonymous.call(http.MethodGet, "sys/seal-status", nil).ok(t)
			status.equal(t, false, "sealed")
			status.equal(t, "2.7.3", "version")
		}},
		{"unknown routes", func(t *testing.T, e *env) {
			e.admin.call(http.MethodGet, "nowhere/at/all", nil).
				fails(t, http.StatusNotFound, `no handler for route "nowhere/at/all". route entry not found.`)
			e.admin.call(http.MethodPost, "transit/nosuch/thing", map[string]any{}).
				fails(t, http.StatusNotFound, "1 error occurred:\n\t* unsupported path\n\n")
			e.admin.call(http.MethodPost, "transit/export/signing-key/x", map[string]any{}).
				fails(t, http.StatusMethodNotAllowed, "1 error occurred:\n\t* unsupported operation\n\n")
			e.token().call(http.MethodGet, "nowhere/at/all", nil).denied(t)
			e.admin.as("").call(http.MethodGet, "nowhere/at/all", nil).unauthenticated(t)
		}},
		{"a body that is not JSON is refused", func(t *testing.T, e *env) {
			reply := e.admin.call(http.MethodPost, "transit/keys/k", raw("not json"))
			reply.status(t, http.StatusBadRequest)
		}},
		{"secrets engines mount, list and unmount", func(t *testing.T, e *env) {
			mounts := e.admin.call(http.MethodGet, "sys/mounts", nil).ok(t)
			mounts.equal(t, "transit", "data", "transit/", "type")
			mounts.equal(t, "ns_system", "data", "sys/", "type")
			mounts.equal(t, map[string]any{}, "data", "transit/", "options")
			mounts.equal(t, nil, "data", "sys/", "options")

			e.admin.call(http.MethodPost, "sys/mounts/transit", map[string]any{"type": "transit"}).
				fails(t, http.StatusBadRequest, "path is already in use at transit/")
			e.admin.call(http.MethodPost, "sys/mounts/other", map[string]any{"type": "no-such-engine"}).
				fails(t, http.StatusBadRequest, "plugin not found in the catalog: no-such-engine")
			e.admin.call(http.MethodPost, "sys/mounts/other", map[string]any{"type": "cubbyhole"}).
				fails(t, http.StatusBadRequest, `mount type of "cubbyhole" is not mountable`)
			e.admin.call(http.MethodPost, "sys/auth/other", map[string]any{"type": "ldap"}).
				fails(t, http.StatusBadRequest, "plugin not found in the catalog: ldap")
			e.admin.call(http.MethodPost, "sys/mounts/second/transit", map[string]any{"type": "transit"}).
				status(t, http.StatusNoContent)
			e.admin.call(http.MethodPost, "second/transit/keys/k", map[string]any{}).ok(t)
			e.admin.call(http.MethodGet, "transit/keys/k", nil).fails(t, http.StatusNotFound)
			e.admin.call(http.MethodDelete, "sys/mounts/second/transit", nil).status(t, http.StatusNoContent)
			e.admin.call(http.MethodDelete, "sys/mounts/second/transit", nil).status(t, http.StatusNoContent)
			e.admin.call(http.MethodGet, "second/transit/keys/k", nil).
				fails(t, http.StatusNotFound, `no handler for route "second/transit/keys/k". route entry not found.`)

			auths := e.admin.call(http.MethodGet, "sys/auth", nil).ok(t)
			auths.equal(t, "approle", "data", "approle/", "type")
			auths.equal(t, "ns_token", "data", "token/", "type")
			e.admin.call(http.MethodPost, "sys/auth/approle", map[string]any{"type": "approle"}).
				fails(t, http.StatusBadRequest, "path is already in use at approle/")
		}},
		{"enabling an auth method needs sudo", func(t *testing.T, e *env) {
			e.policy("mounter", `
path "sys/auth/*" { capabilities = ["create", "update"] }
path "sys/mounts/*" { capabilities = ["create", "update"] }
`)
			e.policy("sudo-mounter", `path "sys/auth/*" { capabilities = ["create", "update", "sudo"] }`)
			mounter := e.token("mounter")
			mounter.call(http.MethodPost, "sys/auth/second", map[string]any{"type": "approle"}).denied(t)
			mounter.call(http.MethodPost, "sys/mounts/second", map[string]any{"type": "transit"}).
				status(t, http.StatusNoContent)
			e.token("sudo-mounter").call(http.MethodPost, "sys/auth/second", map[string]any{"type": "approle"}).
				status(t, http.StatusNoContent)

			auths := e.admin.call(http.MethodGet, "sys/auth", nil).ok(t)
			keys := make([]string, 0, 3)

			for key := range as[map[string]any](t, auths.value(t, "data")) {
				keys = append(keys, key)
			}

			slices.Sort(keys)

			if !slices.Equal(keys, []string{"approle/", "second/", "token/"}) {
				t.Fatalf("auth methods %v", keys)
			}
		}},

		{"disabling an auth method revokes its tokens", func(t *testing.T, e *env) {
			roleID := e.role("worker", map[string]any{"token_policies": "default"})
			token := e.admin.as(e.login(roleID, e.secretID("worker", nil)).ok(t).text(t, "auth", "client_token"))
			token.call(http.MethodGet, "auth/token/lookup-self", nil).ok(t)
			e.admin.call(http.MethodDelete, "sys/auth/approle", nil).status(t, http.StatusNoContent)
			token.call(http.MethodGet, "auth/token/lookup-self", nil).unauthenticated(t)
		}},
	}
}
