package contract

import (
	"net/http"
	"testing"
	"time"
)

// role creates AppRole name with settings and answers its role ID.
func (e *env) role(name string, settings map[string]any) string {
	e.admin.call(http.MethodPost, "auth/approle/role/"+name, settings).status(e.admin.t, http.StatusNoContent)

	return e.admin.call(http.MethodGet, "auth/approle/role/"+name+"/role-id", nil).ok(e.admin.t).
		text(e.admin.t, "data", "role_id")
}

func (e *env) secretID(name string, body map[string]any) string {
	return e.admin.call(http.MethodPost, "auth/approle/role/"+name+"/secret-id", body).ok(e.admin.t).
		text(e.admin.t, "data", "secret_id")
}

func (e *env) login(roleID, secretID string) reply {
	return e.admin.as("").call(http.MethodPost, "auth/approle/login",
		map[string]any{"role_id": roleID, "secret_id": secretID})
}

func approleCases() []testCase {
	return []testCase{
		{"a role is configured as hepa's configure script does", func(t *testing.T, e *env) {
			e.policy("worker", `path "auth/token/lookup-self" { capabilities = ["read"] }`)
			e.role("Worker", map[string]any{
				"token_policies": "worker", "token_no_default_policy": true, "token_type": "service",
				"token_period": "1h", "token_explicit_max_ttl": "24h", "token_num_uses": 0, "bind_secret_id": true,
				"secret_id_ttl": "720h", "secret_id_num_uses": 200,
				"secret_id_bound_cidrs": "127.0.0.1/32,10.0.0.0/8", "token_bound_cidrs": "127.0.0.1/32",
			})

			role := e.admin.call(http.MethodGet, "auth/approle/role/worker", nil).ok(t)
			role.equal(t, true, "data", "bind_secret_id")
			role.equal(t, []string{"127.0.0.1/32", "10.0.0.0/8"}, "data", "secret_id_bound_cidrs")
			role.equal(t, 200, "data", "secret_id_num_uses")
			role.equal(t, 2592000, "data", "secret_id_ttl")
			role.equal(t, []string{"127.0.0.1"}, "data", "token_bound_cidrs")
			role.equal(t, 86400, "data", "token_explicit_max_ttl")
			role.equal(t, 3600, "data", "token_period")
			role.equal(t, []string{"worker"}, "data", "token_policies")
			role.equal(t, true, "data", "token_no_default_policy")
			role.equal(t, "service", "data", "token_type")

			roles := e.admin.call("LIST", "auth/approle/role", nil).ok(t)
			roles.equal(t, []string{"worker"}, "data", "keys")
			e.admin.call(http.MethodGet, "auth/approle/role/none/role-id", nil).fails(t, http.StatusNotFound)
			e.admin.call(http.MethodGet, "auth/approle/role/none", nil).fails(t, http.StatusNotFound)
		}},
		{"a secret ID logs in until its uses run out", func(t *testing.T, e *env) {
			e.policy("worker", `path "auth/token/lookup-self" { capabilities = ["read"] }`)
			roleID := e.role("worker", map[string]any{
				"token_policies": []string{"worker"}, "token_no_default_policy": true, "token_period": "1h",
				"token_explicit_max_ttl": "24h", "secret_id_num_uses": 2, "secret_id_ttl": "1h",
			})

			issued := e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id", nil).ok(t)
			issued.equal(t, 2, "data", "secret_id_num_uses")
			issued.equal(t, 3600, "data", "secret_id_ttl")

			secretID := issued.text(t, "data", "secret_id")
			login := e.login(roleID, secretID).ok(t)
			login.equal(t, []string{"worker"}, "auth", "policies")
			login.equal(t, 3600, "auth", "lease_duration")
			login.equal(t, map[string]any{"role_name": "worker"}, "auth", "metadata")
			login.equal(t, true, "auth", "orphan")
			login.equal(t, true, "auth", "renewable")

			lookup := e.admin.as(login.text(t, "auth", "client_token")).
				call(http.MethodGet, "auth/token/lookup-self", nil).ok(t)
			lookup.equal(t, "auth/approle/login", "data", "path")
			lookup.equal(t, e.ns+"-auth-approle", "data", "display_name")
			lookup.equal(t, 3600, "data", "period")
			lookup.equal(t, 86400, "data", "explicit_max_ttl")

			again := e.login(roleID, secretID).ok(t)
			again.equal(t, login.text(t, "auth", "entity_id"), "auth", "entity_id")
			e.login(roleID, secretID).fails(t, http.StatusBadRequest, "invalid role or secret ID")
		}},
		{"logins with wrong or missing credentials", func(t *testing.T, e *env) {
			roleID := e.role("worker", map[string]any{"token_policies": "default"})
			secretID := e.secretID("worker", nil)
			e.login(roleID, "nope").fails(t, http.StatusBadRequest, "invalid role or secret ID")
			e.login("nope", secretID).fails(t, http.StatusBadRequest, "invalid role or secret ID")
			e.admin.as("").call(http.MethodPost, "auth/approle/login", map[string]any{"role_id": roleID}).
				fails(t, http.StatusBadRequest, "missing secret_id")
			e.admin.as("").call(http.MethodPost, "auth/approle/login", map[string]any{}).
				fails(t, http.StatusInternalServerError, "missing role_id")

			login := e.login(roleID, secretID).ok(t)
			login.equal(t, []string{"default"}, "auth", "policies")
			login.equal(t, 2764800, "auth", "lease_duration")
		}},
		{"a secret ID expires at the end of its TTL", func(t *testing.T, e *env) {
			roleID := e.role("worker", map[string]any{"token_policies": "default", "secret_id_ttl": "1s"})
			secretID := e.secretID("worker", nil)
			e.advance(2 * time.Second)
			e.login(roleID, secretID).fails(t, http.StatusBadRequest, "invalid role or secret ID")
		}},
		{"CIDR bindings refuse other addresses", func(t *testing.T, e *env) {
			roleID := e.role(
				"bound",
				map[string]any{"token_policies": "default", "secret_id_bound_cidrs": "10.0.0.0/8"},
			)
			e.login(roleID, e.secretID("bound", nil)).fails(t, http.StatusBadRequest,
				`source address "127.0.0.1" unauthorized by CIDR restrictions on the role: %!w(<nil>)`)

			roleID = e.role("free", map[string]any{"token_policies": "default"})
			e.login(roleID, e.secretID("free", map[string]any{"cidr_list": "10.0.0.0/8"})).
				fails(t, http.StatusBadRequest, `source address "127.0.0.1" unauthorized through CIDR restrictions on the secret ID`)

			roleID = e.role("tokens", map[string]any{"token_policies": "default", "token_bound_cidrs": "10.0.0.0/8"})
			login := e.login(roleID, e.secretID("tokens", nil)).ok(t)
			e.admin.as(login.text(t, "auth", "client_token")).
				call(http.MethodGet, "auth/token/lookup-self", nil).unauthenticated(t)
		}},
		{"a secret ID is revoked by its accessor", func(t *testing.T, e *env) {
			roleID := e.role("worker", map[string]any{"token_policies": "default"})
			issued := e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id", nil).ok(t)
			accessor := issued.text(t, "data", "secret_id_accessor")

			lookup := e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id-accessor/lookup",
				map[string]any{"secret_id_accessor": accessor}).ok(t)
			lookup.equal(t, accessor, "data", "secret_id_accessor")

			accessors := e.admin.call("LIST", "auth/approle/role/worker/secret-id", nil).ok(t)
			accessors.equal(t, []string{accessor}, "data", "keys")

			e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id-accessor/destroy",
				map[string]any{"secret_id_accessor": accessor}).status(t, http.StatusNoContent)
			e.login(roleID, issued.text(t, "data", "secret_id")).
				fails(t, http.StatusBadRequest, "invalid role or secret ID")
			e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id-accessor/destroy",
				map[string]any{"secret_id_accessor": accessor}).
				fails(t, http.StatusInternalServerError, "1 error occurred:\n\t* failed to find accessor entry for "+
					"secret_id_accessor: \""+accessor+"\"\n\n")

			missing := e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id-accessor/lookup",
				map[string]any{"secret_id_accessor": accessor}).status(t, http.StatusNotFound)
			missing.equal(t, "failed to find accessor entry for secret_id_accessor: \""+accessor+"\"", "data", "error")
		}},
		{"deleting a role ends its secret IDs", func(t *testing.T, e *env) {
			roleID := e.role("worker", map[string]any{"token_policies": "default"})
			secretID := e.secretID("worker", nil)
			e.admin.call(http.MethodDelete, "auth/approle/role/worker", nil).status(t, http.StatusNoContent)
			e.login(roleID, secretID).fails(t, http.StatusBadRequest, "invalid role or secret ID")
		}},

		{"a secret ID's CIDRs lie within the role's and replace them", func(t *testing.T, e *env) {
			e.role("bound", map[string]any{
				"token_policies": "default", "secret_id_bound_cidrs": "10.0.0.0/8", "token_bound_cidrs": "10.0.0.0/8",
			})

			path := "auth/approle/role/bound/secret-id"
			e.admin.call(http.MethodPost, path, map[string]any{"cidr_list": "127.0.0.1/32"}).
				fails(t, http.StatusInternalServerError, multi(`failed to verify subset relationship between CIDR blocks `+
					`on the role ["10.0.0.0/8"] and CIDR blocks on the secret ID ["127.0.0.1/32"]: %!w(<nil>)`))
			e.admin.call(http.MethodPost, path, map[string]any{"token_bound_cidrs": "127.0.0.1/32"}).
				fails(t, http.StatusInternalServerError, multi(`failed to verify subset relationship between CIDR blocks `+
					`on the role ["10.0.0.0/8"] and CIDR blocks on the secret ID ["127.0.0.1/32"]: %!w(<nil>)`))

			roleID := e.role("wide", map[string]any{"token_policies": "default", "token_bound_cidrs": "127.0.0.0/8"})
			login := e.login(roleID, e.secretID("wide", map[string]any{"token_bound_cidrs": "127.0.0.1/32"})).ok(t)
			e.admin.call(http.MethodPost, "auth/token/lookup",
				map[string]any{"token": login.text(t, "auth", "client_token")}).ok(t).
				equal(t, []string{"127.0.0.1"}, "data", "bound_cidrs")
		}},
		{"a login refused by a counted secret ID's CIDRs leaves its uses", func(t *testing.T, e *env) {
			roleID := e.role("worker", map[string]any{"token_policies": "default"})
			issued := e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id",
				map[string]any{"num_uses": 2, "cidr_list": "10.0.0.0/8"}).ok(t)
			e.login(roleID, issued.text(t, "data", "secret_id")).fails(t, http.StatusBadRequest,
				`source address "127.0.0.1" unauthorized by CIDR restrictions on the secret ID: %!w(<nil>)`)
			e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id-accessor/lookup",
				map[string]any{"secret_id_accessor": issued.text(t, "data", "secret_id_accessor")}).ok(t).
				equal(t, 2, "data", "secret_id_num_uses")
		}},
		{"AppRole refuses invalid settings", func(t *testing.T, e *env) {
			for _, c := range []struct {
				body    map[string]any
				message string
			}{
				{map[string]any{"secret_id_num_uses": -1}, "secret_id_num_uses cannot be negative"},
				{map[string]any{"token_num_uses": -1}, "'token_num_uses' cannot be negative"},
				{
					map[string]any{"token_ttl": "2h", "token_max_ttl": "1h"},
					"'token_ttl' cannot be greater than 'token_max_ttl'",
				},
			} {
				e.admin.call(http.MethodPost, "auth/approle/role/bad", c.body).
					fails(t, http.StatusBadRequest, c.message)
			}

			e.role("worker", map[string]any{"token_policies": "default"})
			e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id", map[string]any{"num_uses": -1}).
				fails(t, http.StatusBadRequest, "num_uses cannot be negative")
			e.role("unbound", map[string]any{
				"token_policies": "default", "bind_secret_id": false, "secret_id_bound_cidrs": "127.0.0.1/32",
			})
			e.admin.call(http.MethodPost, "auth/approle/role/unbound/secret-id", nil).
				fails(t, http.StatusBadRequest, "bind_secret_id is not set on the role")
			e.admin.call(http.MethodPost, "auth/approle/role/none/secret-id", nil).
				fails(t, http.StatusNotFound, `role "none" does not exist`)
		}},
		{"an AppRole token stops renewing once its role is deleted", func(t *testing.T, e *env) {
			roleID := e.role("gone", map[string]any{"token_policies": "default"})
			token := e.admin.as(e.login(roleID, e.secretID("gone", nil)).ok(t).text(t, "auth", "client_token"))
			token.call(http.MethodPost, "auth/token/renew-self", nil).ok(t)
			e.admin.call(http.MethodDelete, "auth/approle/role/gone", nil).status(t, http.StatusNoContent)
			token.call(http.MethodPost, "auth/token/renew-self", nil).
				fails(t, http.StatusInternalServerError, multi(`failed to renew entry: role "gone" does not exist during renewal`))
		}},
	}
}
