//go:build contract

package contract

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hepdevorg/baomem"
)

// probe is one request, after its setup, whose answer baomem must share
// with OpenBao: the same status and the same error messages.
type probe struct {
	name string
	run  func(t *testing.T, e *env) reply
}

// TestDifferential sends every probe to baomem and to a real `bao server
// -dev` and requires identical answers, so a request baomem accepts and
// OpenBao refuses (or the reverse) cannot come back unnoticed. The probes
// are the independent review's, which found such divergences.
func TestDifferential(t *testing.T) {
	openBao := startOpenBao(t, 2)

	for _, p := range probes() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()

			double := baomem.New(t)
			doubleTarget := Target{Address: double.URL, RootToken: double.RootToken, Advance: double.Advance}

			realEnv, doubleEnv := newEnv(t, openBao), newEnv(t, doubleTarget)
			want, got := answer(p.run(t, realEnv), realEnv), answer(p.run(t, doubleEnv), doubleEnv)

			if want.status != got.status || !slices.Equal(want.errors, got.errors) {
				t.Fatalf("OpenBao answered %d %q, baomem %d %q", want.status, want.errors, got.status, got.errors)
			}
		})
	}
}

type outcome struct {
	status int
	errors []string
}

var (
	uuids     = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	tokenIDs  = regexp.MustCompile(`\bs\.[A-Za-z0-9]{24}(\.[A-Za-z0-9]+)?\b`)
	accessors = regexp.MustCompile(`\b[A-Za-z0-9]{24}(\.[A-Za-z0-9]+)?\b`)
)

// answer is a reply's status and error messages, with what differs between
// two servers by construction (the case's namespace, IDs) masked.
func answer(r reply, e *env) outcome {
	o := outcome{status: r.code}

	list, ok := r.body["errors"].([]any)
	if !ok {
		return o
	}

	for _, item := range list {
		message, ok := item.(string)
		if !ok {
			message = "<not a string>"
		}

		message = strings.ReplaceAll(message, e.ns, "<ns>")
		message = uuids.ReplaceAllString(message, "<uuid>")
		message = tokenIDs.ReplaceAllString(message, "<token>")
		o.errors = append(o.errors, accessors.ReplaceAllString(message, "<accessor>"))
	}

	return o
}

func createToken(as client, body map[string]any) reply {
	return as.call(http.MethodPost, "auth/token/create", body)
}

func probes() []probe {
	creator := `path "auth/token/create" { capabilities = ["update"] }
path "child/auth/token/create" { capabilities = ["update"] }
path "auth/token/lookup-accessor" { capabilities = ["update"] }
path "auth/token/revoke-accessor" { capabilities = ["update"] }`

	asCreator := func(e *env) client {
		e.policy("creator", creator)

		return e.token("creator")
	}

	outsideAccessor := func(t *testing.T, e *env) string {
		return e.root.call(http.MethodPost, "auth/token/create", map[string]any{"policies": []string{"default"}}).ok(t).
			text(t, "auth", "accessor")
	}

	minimums := func(t *testing.T, e *env, kind string, config map[string]any) {
		e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{"type": kind}).ok(t)
		e.admin.call(http.MethodPost, "transit/keys/k/rotate", nil).ok(t)
		e.admin.call(http.MethodPost, "transit/keys/k/config", config).ok(t)
	}

	return []probe{
		{"lookup-accessor across namespaces", func(t *testing.T, e *env) reply {
			return asCreator(e).call(http.MethodPost, "auth/token/lookup-accessor",
				map[string]any{"accessor": outsideAccessor(t, e)})
		}},
		{"revoke-accessor across namespaces", func(t *testing.T, e *env) reply {
			return asCreator(e).call(http.MethodPost, "auth/token/revoke-accessor",
				map[string]any{"accessor": outsideAccessor(t, e)})
		}},
		{"orphan without sudo", func(_ *testing.T, e *env) reply {
			return createToken(asCreator(e), map[string]any{"no_parent": true})
		}},
		{"periodic token without sudo", func(_ *testing.T, e *env) reply {
			return createToken(asCreator(e), map[string]any{"period": "1h"})
		}},
		{"custom token ID without sudo", func(_ *testing.T, e *env) reply {
			return createToken(asCreator(e), map[string]any{"id": "custom"})
		}},
		{"custom token ID in a namespace", func(_ *testing.T, e *env) reply {
			return createToken(e.admin, map[string]any{"id": "custom"})
		}},
		{"child of a restricted-use token", func(t *testing.T, e *env) reply {
			e.policy("creator", creator)
			parent := createToken(e.admin, map[string]any{"policies": []string{"creator"}, "num_uses": 3}).ok(t)

			return createToken(e.admin.as(parent.text(t, "auth", "client_token")), map[string]any{})
		}},
		{"token in a child namespace without sudo", func(t *testing.T, e *env) reply {
			e.admin.call(http.MethodPost, "sys/namespaces/child", nil).ok(t)

			return createToken(asCreator(e).in(e.ns+"/child"), map[string]any{})
		}},
		{"root token from a parent namespace", func(t *testing.T, e *env) reply {
			e.admin.call(http.MethodPost, "sys/namespaces/child", nil).ok(t)

			return createToken(e.admin.in(e.ns+"/child"), map[string]any{"policies": []string{"root"}})
		}},
		{"negative token TTL", func(_ *testing.T, e *env) reply {
			return createToken(e.admin, map[string]any{"ttl": "-1"})
		}},
		{"secret ID token CIDRs outside the role's", func(_ *testing.T, e *env) reply {
			e.role("bound", map[string]any{"token_policies": "default", "token_bound_cidrs": "10.0.0.0/8"})

			return e.admin.call(http.MethodPost, "auth/approle/role/bound/secret-id",
				map[string]any{"token_bound_cidrs": "127.0.0.1/32"})
		}},
		{"secret ID CIDRs outside the role's", func(_ *testing.T, e *env) reply {
			e.role("bound", map[string]any{"token_policies": "default", "secret_id_bound_cidrs": "10.0.0.0/8"})

			return e.admin.call(http.MethodPost, "auth/approle/role/bound/secret-id",
				map[string]any{"cidr_list": "127.0.0.1/32"})
		}},
		{"secret ID with negative uses", func(_ *testing.T, e *env) reply {
			e.role("worker", map[string]any{"token_policies": "default"})

			return e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id", map[string]any{"num_uses": -1})
		}},
		{"secret ID of a role that binds none", func(_ *testing.T, e *env) reply {
			e.role("unbound", map[string]any{
				"token_policies": "default", "bind_secret_id": false, "secret_id_bound_cidrs": "127.0.0.1/32",
			})

			return e.admin.call(http.MethodPost, "auth/approle/role/unbound/secret-id", nil)
		}},
		{"role with negative secret ID uses", func(_ *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "auth/approle/role/bad", map[string]any{"secret_id_num_uses": -1})
		}},
		{"role with negative token uses", func(_ *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "auth/approle/role/bad", map[string]any{"token_num_uses": -1})
		}},
		{"role with token_ttl over token_max_ttl", func(_ *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "auth/approle/role/bad",
				map[string]any{"token_ttl": "2h", "token_max_ttl": "1h"})
		}},
		{"renewal after the role is deleted", func(t *testing.T, e *env) reply {
			roleID := e.role("gone", map[string]any{"token_policies": "default"})
			token := e.admin.as(e.login(roleID, e.secretID("gone", nil)).ok(t).text(t, "auth", "client_token"))
			e.admin.call(http.MethodDelete, "auth/approle/role/gone", nil).status(t, http.StatusNoContent)

			return token.call(http.MethodPost, "auth/token/renew-self", nil)
		}},
		{"token of a disabled auth method", func(t *testing.T, e *env) reply {
			roleID := e.role("worker", map[string]any{"token_policies": "default"})
			token := e.admin.as(e.login(roleID, e.secretID("worker", nil)).ok(t).text(t, "auth", "client_token"))
			e.admin.call(http.MethodDelete, "sys/auth/approle", nil).status(t, http.StatusNoContent)

			return token.call(http.MethodGet, "auth/token/lookup-self", nil)
		}},
		{"expired policy rule", func(t *testing.T, e *env) reply {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{}).ok(t)
			e.policy("brief", `path "transit/keys/k" {
  capabilities = ["read"]
  expiration = "`+time.Now().Add(2*time.Second).UTC().Format(time.RFC3339)+`"
}`)
			token := e.token("brief")
			e.advance(4 * time.Second)

			return token.call(http.MethodGet, "transit/keys/k", nil)
		}},
		{"namespace named sys", func(_ *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "sys/namespaces/sys", nil)
		}},
		{"namespace over a mount", func(_ *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "sys/namespaces/transit", nil)
		}},
		{"mount over a namespace", func(t *testing.T, e *env) reply {
			e.admin.call(http.MethodPost, "sys/namespaces/team", nil).ok(t)

			return e.admin.call(http.MethodPost, "sys/mounts/team", map[string]any{"type": "transit"})
		}},
		{"negative wrap TTL", func(_ *testing.T, e *env) reply {
			return e.admin.call(
				http.MethodPost,
				"sys/wrapping/wrap",
				map[string]any{"a": "b"},
				"X-Vault-Wrap-TTL",
				"-5",
			)
		}},
		{"sign below the minimum encryption version", func(t *testing.T, e *env) reply {
			minimums(t, e, "ed25519", map[string]any{"min_encryption_version": 2})

			return e.admin.call(
				http.MethodPost,
				"transit/sign/k",
				map[string]any{"input": encoded("m"), "key_version": 1},
			)
		}},
		{"encrypt below the minimum decryption version", func(t *testing.T, e *env) reply {
			minimums(t, e, "aes256-gcm96", map[string]any{"min_decryption_version": 2})

			return e.admin.call(http.MethodPost, "transit/encrypt/k",
				map[string]any{"plaintext": encoded("m"), "key_version": 1})
		}},
		{"datakey below the minimum decryption version", func(t *testing.T, e *env) reply {
			minimums(t, e, "aes256-gcm96", map[string]any{"min_decryption_version": 2})

			return e.admin.call(http.MethodPost, "transit/datakey/wrapped/k", map[string]any{"key_version": 1})
		}},
		{"negative minimum decryption version", func(t *testing.T, e *env) reply {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{}).ok(t)

			return e.admin.call(http.MethodPost, "transit/keys/k/config", map[string]any{"min_decryption_version": -1})
		}},
		{"ciphertext without the v of its version", func(t *testing.T, e *env) reply {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{}).ok(t)

			return e.admin.call(http.MethodPost, "transit/decrypt/k",
				map[string]any{"ciphertext": "vault:1:" + encoded("long enough but not sealed")})
		}},
		{"unknown marshaling algorithm", func(t *testing.T, e *env) reply {
			e.admin.call(http.MethodPost, "transit/keys/ec", map[string]any{"type": "ecdsa-p256"}).ok(t)

			return e.admin.call(http.MethodPost, "transit/sign/ec",
				map[string]any{"input": encoded("m"), "marshaling_algorithm": "bogus"})
		}},
		{"export by a v-prefixed version", func(t *testing.T, e *env) reply {
			e.admin.call(http.MethodPost, "transit/keys/ec", map[string]any{"type": "ecdsa-p256", "exportable": true}).
				ok(t)

			return e.admin.call(http.MethodGet, "transit/export/signing-key/ec/v1", nil)
		}},
		{"child of a token on its last use", func(t *testing.T, e *env) reply {
			e.policy("creator", creator)
			parent := createToken(e.admin, map[string]any{"policies": []string{"creator"}, "num_uses": 1}).ok(t)

			return createToken(e.admin.as(parent.text(t, "auth", "client_token")), map[string]any{})
		}},
		{"orphan of a token on its last use", func(t *testing.T, e *env) reply {
			e.policy("creator", `path "auth/token/create-orphan" { capabilities = ["update", "sudo"] }`)
			parent := createToken(e.admin, map[string]any{"policies": []string{"creator"}, "num_uses": 1}).ok(t)

			return e.admin.as(parent.text(t, "auth", "client_token")).
				call(http.MethodPost, "auth/token/create-orphan", nil)
		}},
		{"role with a bare secret ID CIDR address", func(_ *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "auth/approle/role/bare",
				map[string]any{"token_policies": "default", "secret_id_bound_cidrs": "10.0.0.5"})
		}},
		{"role with a bare token CIDR address", func(_ *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "auth/approle/role/bare",
				map[string]any{"token_policies": "default", "token_bound_cidrs": "10.0.0.5"})
		}},
		{"secret ID with a bare CIDR address", func(_ *testing.T, e *env) reply {
			e.role("worker", map[string]any{"token_policies": "default"})

			return e.admin.call(
				http.MethodPost,
				"auth/approle/role/worker/secret-id",
				map[string]any{"cidr_list": "127.0.0.1"},
			)
		}},
		{"secret ID with a bare token CIDR address", func(_ *testing.T, e *env) reply {
			e.role("worker", map[string]any{"token_policies": "default"})

			return e.admin.call(http.MethodPost, "auth/approle/role/worker/secret-id",
				map[string]any{"token_bound_cidrs": "127.0.0.1"})
		}},
		{"secret ID token CIDRs outside a role's bare address", func(_ *testing.T, e *env) reply {
			e.role("bound", map[string]any{"token_policies": "default", "token_bound_cidrs": "10.0.0.5"})

			return e.admin.call(http.MethodPost, "auth/approle/role/bound/secret-id",
				map[string]any{"token_bound_cidrs": "127.0.0.1/32"})
		}},
		{"lookup-accessor of an unknown accessor", func(_ *testing.T, e *env) reply {
			return e.root.call(http.MethodPost, "auth/token/lookup-accessor", map[string]any{"accessor": "unknown"})
		}},
		{"lookup-accessor without an accessor", func(_ *testing.T, e *env) reply {
			return e.root.call(http.MethodPost, "auth/token/lookup-accessor", map[string]any{})
		}},
		{"revoke-accessor without an accessor", func(_ *testing.T, e *env) reply {
			return e.root.call(http.MethodPost, "auth/token/revoke-accessor", map[string]any{})
		}},
		{"lookup-accessor of a deleted namespace's token", func(t *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "auth/token/lookup-accessor",
				map[string]any{"accessor": deletedNamespaceAccessor(t, e)})
		}},
		{"revoke-accessor of a deleted namespace's token", func(t *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "auth/token/revoke-accessor",
				map[string]any{"accessor": deletedNamespaceAccessor(t, e)})
		}},
		{"renew-self on the last use", func(t *testing.T, e *env) reply {
			token := createToken(e.admin, map[string]any{"policies": []string{"default"}, "num_uses": 1}).ok(t)

			return e.admin.as(token.text(t, "auth", "client_token")).call(http.MethodPost, "auth/token/renew-self", nil)
		}},
		{"secret ID IPv6 token CIDRs under a role's IPv6 host", func(_ *testing.T, e *env) reply {
			e.role("bound", map[string]any{"token_policies": "default", "token_bound_cidrs": "::1/128"})

			return e.admin.call(http.MethodPost, "auth/approle/role/bound/secret-id",
				map[string]any{"token_bound_cidrs": "::/64"})
		}},
		{"secret ID token CIDRs naming a host of the role's block", func(_ *testing.T, e *env) reply {
			e.role("bound", map[string]any{"token_policies": "default", "token_bound_cidrs": "10.0.0.0/8"})

			return e.admin.call(http.MethodPost, "auth/approle/role/bound/secret-id",
				map[string]any{"token_bound_cidrs": "10.1.2.3/16"})
		}},
		{"secret ID CIDRs under a role's non-canonical block", func(_ *testing.T, e *env) reply {
			e.role("bound", map[string]any{"token_policies": "default", "secret_id_bound_cidrs": "10.0.0.0/0"})

			return e.admin.call(http.MethodPost, "auth/approle/role/bound/secret-id",
				map[string]any{"cidr_list": "10.1.0.0/16"})
		}},
		{"role token CIDRs that are no address", func(_ *testing.T, e *env) reply {
			return e.admin.call(http.MethodPost, "auth/approle/role/bad",
				map[string]any{"token_policies": "default", "token_bound_cidrs": "bogus"})
		}},
		{"unknown route without a token", func(_ *testing.T, e *env) reply {
			return e.admin.as("").call(http.MethodGet, "nowhere", nil)
		}},
	}
}

// deletedNamespaceAccessor is the accessor of a token whose namespace, a
// child of the case's, is then deleted.
func deletedNamespaceAccessor(t *testing.T, e *env) string {
	t.Helper()

	e.admin.call(http.MethodPost, "sys/namespaces/gone", nil).ok(t)
	accessor := createToken(e.admin.in(e.ns+"/gone"), map[string]any{}).ok(t).text(t, "auth", "accessor")
	e.admin.call(http.MethodDelete, "sys/namespaces/gone", nil).ok(t)

	// OpenBao deletes a namespace in the background.
	for e.admin.call(http.MethodGet, "sys/namespaces/gone", nil).code != http.StatusNotFound {
		e.advance(50 * time.Millisecond)
	}

	return accessor
}
