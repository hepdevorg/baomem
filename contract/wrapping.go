package contract

import (
	"net/http"
	"testing"
	"time"
)

func wrappingCases() []testCase {
	return []testCase{
		{"a wrapped secret ID unwraps once", func(t *testing.T, e *env) {
			roleID := e.role("worker", map[string]any{"token_policies": "default"})
			wrapped := e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id", nil,
				"X-Vault-Wrap-TTL", "60s").ok(t)
			wrapped.equal(t, nil, "data")
			wrapped.equal(t, 60, "wrap_info", "ttl")
			wrapped.equal(t, "auth/approle/role/worker/secret-id", "wrap_info", "creation_path")

			token := wrapped.text(t, "wrap_info", "token")
			anonymous := e.admin.as("")
			lookup := anonymous.call(http.MethodPost, "sys/wrapping/lookup", map[string]any{"token": token}).ok(t)
			lookup.equal(t, "auth/approle/role/worker/secret-id", "data", "creation_path")
			lookup.equal(t, 60, "data", "creation_ttl")

			unwrapped := e.admin.as(token).call(http.MethodPost, "sys/wrapping/unwrap", nil).ok(t)
			unwrapped.equal(t, wrapped.text(t, "wrap_info", "wrapped_accessor"), "data", "secret_id_accessor")
			e.login(roleID, unwrapped.text(t, "data", "secret_id")).ok(t)

			e.admin.as(token).call(http.MethodPost, "sys/wrapping/unwrap", nil).
				fails(t, http.StatusBadRequest, "wrapping token is not valid or does not exist")
			anonymous.call(http.MethodPost, "sys/wrapping/lookup", map[string]any{"token": token}).
				fails(t, http.StatusBadRequest, "wrapping token is not valid or does not exist")
		}},
		{"a wrapping token unwraps through the body too and expires", func(t *testing.T, e *env) {
			wrapped := e.admin.call(http.MethodPost, "sys/wrapping/wrap", map[string]any{"value": "hepa"},
				"X-Vault-Wrap-TTL", "1").ok(t)
			wrapped.equal(t, "sys/wrapping/wrap", "wrap_info", "creation_path")

			again := e.admin.call(http.MethodPost, "sys/wrapping/wrap", map[string]any{"value": "hepa"},
				"X-Vault-Wrap-TTL", "1h").ok(t)
			e.admin.call(http.MethodPost, "sys/wrapping/unwrap",
				map[string]any{"token": again.text(t, "wrap_info", "token")}).ok(t).
				equal(t, map[string]any{"value": "hepa"}, "data")

			e.advance(2 * time.Second)
			e.admin.call(http.MethodPost, "sys/wrapping/unwrap",
				map[string]any{"token": wrapped.text(t, "wrap_info", "token")}).
				fails(t, http.StatusBadRequest, "wrapping token is not valid or does not exist")
		}},
		{"a wrapping token is good for unwrapping only, and any use spends it", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{}).ok(t)

			wrap := func() client {
				return e.admin.as(e.admin.call(http.MethodPost, "sys/wrapping/wrap", map[string]any{"value": "hepa"},
					"X-Vault-Wrap-TTL", "60").ok(t).text(t, "wrap_info", "token"))
			}

			spent := wrap()
			spent.call(http.MethodGet, "transit/keys/k", nil).denied(t)
			spent.call(http.MethodPost, "sys/wrapping/unwrap", nil).
				fails(t, http.StatusBadRequest, "wrapping token is not valid or does not exist")

			looked := wrap()
			looked.call(http.MethodPost, "sys/wrapping/lookup", map[string]any{"token": looked.token}).ok(t)
			looked.call(http.MethodPost, "sys/wrapping/unwrap", nil).ok(t).equal(t, "hepa", "data", "value")

			e.admin.call(http.MethodPost, "sys/wrapping/wrap", map[string]any{"value": "hepa"}).
				fails(t, http.StatusBadRequest, "endpoint requires response wrapping to be used")
		}},
		{"the wrap TTL header", func(t *testing.T, e *env) {
			e.role("worker", map[string]any{"token_policies": "default"})

			path := "auth/approle/role/worker/secret-id"
			e.admin.call(http.MethodPost, path, nil, "X-Vault-Wrap-TTL", "bogus").
				fails(t, http.StatusBadRequest, `error parsing X-Vault-Wrap-TTL header: time: invalid duration "bogus"`)

			e.admin.call(http.MethodPost, path, nil, "X-Vault-Wrap-TTL", "-5").fails(t, http.StatusBadRequest,
				"error parsing X-Vault-Wrap-TTL header: requested wrap ttl cannot be negative")

			plain := e.admin.call(http.MethodPost, path, nil, "X-Vault-Wrap-TTL", "0").ok(t)
			plain.text(t, "data", "secret_id")
			e.admin.call(http.MethodPost, path, nil, "X-Vault-Wrap-TTL", "300").ok(t).equal(t, 300, "wrap_info", "ttl")
		}},
		{"hepa's operator policy issues secret IDs only wrapped", func(t *testing.T, e *env) {
			e.role("hepa-api", map[string]any{"token_policies": "default"})
			e.policy("hepa-operator", `
path "auth/approle/role/+/role-id" {
  capabilities = ["read"]
}

path "auth/approle/role/+/secret-id" {
  capabilities     = ["update"]
  min_wrapping_ttl = "1s"
  max_wrapping_ttl = "15m"
}

path "auth/approle/role/+/secret-id-accessor/destroy" {
  capabilities = ["update"]
}
`)
			operator := e.token("hepa-operator")
			path := "auth/approle/role/hepa-api/secret-id"

			operator.call(http.MethodGet, "auth/approle/role/hepa-api/role-id", nil).ok(t)
			operator.call(http.MethodGet, "auth/approle/role/hepa-api", nil).denied(t)
			operator.call(http.MethodPost, path, nil).denied(t)
			operator.call(http.MethodPost, path, nil, "X-Vault-Wrap-TTL", "16m").denied(t)

			wrapped := operator.call(http.MethodPost, path, nil, "X-Vault-Wrap-TTL", "15m").ok(t)
			operator.call(http.MethodPost, "auth/approle/role/hepa-api/secret-id-accessor/destroy",
				map[string]any{"secret_id_accessor": wrapped.text(t, "wrap_info", "wrapped_accessor")}).
				status(t, http.StatusNoContent)
			e.admin.as(wrapped.text(t, "wrap_info", "token")).call(http.MethodPost, "sys/wrapping/unwrap", nil).ok(t)
		}},
		{"a wrapped login unwraps to its token", func(t *testing.T, e *env) {
			roleID := e.role("worker", map[string]any{"token_policies": "default"})
			wrapped := e.admin.as("").call(http.MethodPost, "auth/approle/login",
				map[string]any{
					"role_id":   roleID,
					"secret_id": e.secretID("worker", nil),
				}, "X-Vault-Wrap-TTL", "60").
				ok(t)
			wrapped.equal(t, nil, "auth")

			unwrapped := e.admin.as(wrapped.text(t, "wrap_info", "token")).
				call(http.MethodPost, "sys/wrapping/unwrap", nil).ok(t)
			unwrapped.equal(t, wrapped.text(t, "wrap_info", "wrapped_accessor"), "auth", "accessor")
			e.admin.as(unwrapped.text(t, "auth", "client_token")).
				call(http.MethodGet, "auth/token/lookup-self", nil).ok(t)
		}},
	}
}
