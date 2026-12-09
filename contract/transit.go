package contract

import (
	"encoding/base64"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var ciphertextForm = regexp.MustCompile(`^vault:v[1-9][0-9]*:[A-Za-z0-9+/]+=*$`)

func encoded(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

const derivedRequired = "missing 'context' for key derivation; the key was created using a derived key, which " +
	"means additional, per-request information must be included in order to perform operations with the key"

func transitCases() []testCase {
	return []testCase{
		{"a derived key wraps data keys per context", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "transit/keys/evidence", map[string]any{
				"type": "aes256-gcm96", "derived": true, "exportable": false, "allow_plaintext_backup": false,
			}).ok(t)
			created.equal(t, true, "data", "derived")
			created.equal(t, "hkdf_sha256", "data", "kdf")
			created.equal(t, false, "data", "convergent_encryption")
			created.equal(t, false, "data", "exportable")
			created.equal(t, false, "data", "deletion_allowed")
			created.equal(t, 1, "data", "latest_version")
			created.equal(t, 1, "data", "min_decryption_version")
			created.equal(t, 0, "data", "min_encryption_version")
			created.equal(t, "aes256-gcm96", "data", "type")
			created.equal(t, true, "data", "supports_encryption")
			created.equal(t, false, "data", "supports_signing")
			created.equal(t, false, "data", "imported_key")

			one, two := encoded("workspace-one"), encoded("workspace-two")
			wrapped := e.admin.call(http.MethodPost, "transit/datakey/wrapped/evidence",
				map[string]any{"bits": 256, "context": one}).ok(t)
			wrapped.equal(t, 1, "data", "key_version")

			if wrapped.has("data", "plaintext") {
				t.Fatalf("a wrapped data key answered its plaintext: %s", wrapped)
			}

			ciphertext := wrapped.text(t, "data", "ciphertext")
			if !ciphertextForm.MatchString(ciphertext) || len(ciphertext) != len("vault:v1:")+80 {
				t.Fatalf("ciphertext %q", ciphertext)
			}

			key := e.admin.call(http.MethodPost, "transit/decrypt/evidence",
				map[string]any{"ciphertext": ciphertext, "context": one}).ok(t).text(t, "data", "plaintext")

			if raw, err := base64.StdEncoding.DecodeString(key); err != nil || len(raw) != 32 {
				t.Fatalf("data key %q", key)
			}

			e.admin.call(http.MethodPost, "transit/decrypt/evidence", map[string]any{"ciphertext": ciphertext, "context": two}).
				fails(t, http.StatusBadRequest, "cipher: message authentication failed")
			e.admin.call(http.MethodPost, "transit/decrypt/evidence", map[string]any{"ciphertext": ciphertext}).
				fails(t, http.StatusBadRequest, derivedRequired)
			e.admin.call(http.MethodPost, "transit/datakey/wrapped/evidence", map[string]any{"bits": 256}).
				fails(t, http.StatusBadRequest, derivedRequired)

			plain := e.admin.call(http.MethodPost, "transit/datakey/plaintext/evidence",
				map[string]any{"bits": 512, "context": one}).ok(t)

			if raw, err := base64.StdEncoding.DecodeString(
				plain.text(t, "data", "plaintext"),
			); err != nil ||
				len(raw) != 64 {
				t.Fatalf("512-bit data key %s", plain)
			}

			e.admin.call(http.MethodPost, "transit/decrypt/evidence",
				map[string]any{"ciphertext": plain.text(t, "data", "ciphertext"), "context": one}).ok(t).
				equal(t, plain.text(t, "data", "plaintext"), "data", "plaintext")
			e.admin.call(http.MethodPost, "transit/datakey/wrapped/evidence", map[string]any{"bits": 100, "context": one}).
				fails(t, http.StatusBadRequest, "invalid bit length")
			e.admin.call(http.MethodPost, "transit/datakey/bogus/evidence", map[string]any{"context": one}).
				fails(t, http.StatusBadRequest, "Invalid path, must be 'plaintext' or 'wrapped'")
		}},
		{"encrypt, decrypt and malformed ciphertexts", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "transit/encrypt/k", map[string]any{"plaintext": encoded("hepa")}).
				ok(t)
			ciphertext := created.text(t, "data", "ciphertext")

			key := e.admin.call(http.MethodGet, "transit/keys/k", nil).ok(t)
			key.equal(t, "aes256-gcm96", "data", "type")
			key.equal(t, false, "data", "derived")

			if key.has("data", "kdf") {
				t.Fatalf("a key that is not derived has a KDF: %s", key)
			}

			e.admin.call(http.MethodPost, "transit/decrypt/k", map[string]any{"ciphertext": ciphertext}).ok(t).
				equal(t, encoded("hepa"), "data", "plaintext")

			for _, c := range []struct{ ciphertext, message string }{
				{"garbage", "invalid ciphertext: no prefix"},
				{"vault:v9:" + encoded("x"), "invalid ciphertext: version is too new"},
				{"vault:vx:" + encoded("x"), "invalid ciphertext: version number could not be decoded"},
				{"vault:v1:@@@", "invalid ciphertext: could not decode base64"},
				{"vault:v1:" + encoded("too short"), "invalid ciphertext length"},
				{"vault:v1:" + encoded("long enough but not sealed"), "cipher: message authentication failed"},
				{"vault:v0:" + encoded("long enough but not sealed"), "cipher: message authentication failed"},
			} {
				e.admin.call(http.MethodPost, "transit/decrypt/k", map[string]any{"ciphertext": c.ciphertext}).
					fails(t, http.StatusBadRequest, c.message)
			}

			e.admin.call(http.MethodPost, "transit/encrypt/k", map[string]any{"plaintext": "not base64!"}).
				fails(t, http.StatusBadRequest, "illegal base64 data at input byte 3")
			e.admin.call(http.MethodPost, "transit/decrypt/none", map[string]any{"ciphertext": ciphertext}).
				fails(t, http.StatusBadRequest, "encryption key not found")
			e.admin.call(http.MethodGet, "transit/keys/none", nil).fails(t, http.StatusNotFound)

			derived := e.admin.call(http.MethodPost, "transit/encrypt/upserted",
				map[string]any{"plaintext": encoded("hepa"), "context": encoded("c")}).ok(t)
			derived.equal(t, 1, "data", "key_version")
			e.admin.call(http.MethodGet, "transit/keys/upserted", nil).ok(t).equal(t, true, "data", "derived")
		}},
		{"rotation, minimum versions and rewrap", func(t *testing.T, e *env) {
			ctx := encoded("workspace")

			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{"derived": true}).ok(t)

			old := e.admin.call(http.MethodPost, "transit/encrypt/k", map[string]any{"plaintext": encoded("hepa"), "context": ctx}).
				ok(t).
				text(t, "data", "ciphertext")
			rotated := e.admin.call(http.MethodPost, "transit/keys/k/rotate", nil).ok(t)
			rotated.equal(t, 2, "data", "latest_version")

			versions := as[map[string]any](t, rotated.value(t, "data", "keys"))
			if _, ok := versions["2"]; !ok || len(versions) != 2 {
				t.Fatalf("key versions after rotation: %s", rotated)
			}

			fresh := e.admin.call(http.MethodPost, "transit/encrypt/k", map[string]any{"plaintext": encoded("hepa"), "context": ctx}).
				ok(t)
			fresh.equal(t, 2, "data", "key_version")

			pinned := e.admin.call(http.MethodPost, "transit/encrypt/k",
				map[string]any{"plaintext": encoded("hepa"), "context": ctx, "key_version": 1}).ok(t)
			pinned.equal(t, 1, "data", "key_version")

			rewrapped := e.admin.call(http.MethodPost, "transit/rewrap/k", map[string]any{"ciphertext": old, "context": ctx}).
				ok(t)
			rewrapped.equal(t, 2, "data", "key_version")

			config := "transit/keys/k/config"
			e.admin.call(http.MethodPost, config, map[string]any{"min_decryption_version": 5}).
				fails(t, http.StatusBadRequest, "cannot set min decryption version of 5, latest key version is 2")
			e.admin.call(http.MethodPost, config, map[string]any{"min_encryption_version": 3}).
				fails(t, http.StatusBadRequest, "cannot set min encryption version of 3, latest key version is 2")

			raised := e.admin.call(http.MethodPost, config, map[string]any{"min_decryption_version": 2}).ok(t)
			raised.equal(t, 2, "data", "min_decryption_version")

			versions = as[map[string]any](t, raised.value(t, "data", "keys"))
			if _, ok := versions["1"]; ok || len(versions) != 1 {
				t.Fatalf("retired versions still listed: %s", raised)
			}

			e.admin.call(http.MethodPost, "transit/decrypt/k", map[string]any{"ciphertext": old, "context": ctx}).
				fails(t, http.StatusBadRequest, "ciphertext or signature version is disallowed by policy (too old)")
			e.admin.call(http.MethodPost, "transit/decrypt/k",
				map[string]any{"ciphertext": rewrapped.text(t, "data", "ciphertext"), "context": ctx}).ok(t).
				equal(t, encoded("hepa"), "data", "plaintext")
			e.admin.call(http.MethodPost, config, map[string]any{"min_encryption_version": 1}).
				fails(t, http.StatusBadRequest, "cannot set min encryption/decryption values; min encryption version "+
					"of 1 must be greater than or equal to min decryption version of 2")

			e.admin.call(http.MethodPost, "transit/keys/k/rotate", nil).ok(t)
			e.admin.call(http.MethodPost, config, map[string]any{"min_encryption_version": 3}).ok(t)
			e.admin.call(http.MethodPost, "transit/encrypt/k",
				map[string]any{"plaintext": encoded("hepa"), "context": ctx, "key_version": 2}).
				fails(t, http.StatusBadRequest, "requested version for encryption is less than the minimum encryption key version")
		}},
		{"keys are kept unless deletion is allowed", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/b", map[string]any{}).ok(t)
			e.admin.call(http.MethodPost, "transit/keys/a", map[string]any{}).ok(t)

			keys := e.admin.call("LIST", "transit/keys", nil).ok(t).texts(t, "data", "keys")
			if !slices.Equal(keys, []string{"a", "b"}) {
				t.Fatalf("keys %v", keys)
			}

			e.admin.call(http.MethodDelete, "transit/keys/a", nil).
				fails(t, http.StatusBadRequest, "error deleting policy a: deletion is not allowed for this key")
			e.admin.call(http.MethodPost, "transit/keys/a/config", map[string]any{"deletion_allowed": true}).ok(t).
				equal(t, true, "data", "deletion_allowed")
			e.admin.call(http.MethodDelete, "transit/keys/a", nil).status(t, http.StatusNoContent)
			e.admin.call(http.MethodGet, "transit/keys/a", nil).fails(t, http.StatusNotFound)
			e.admin.call(http.MethodPost, "transit/keys/a/config", map[string]any{"deletion_allowed": false}).
				fails(t, http.StatusBadRequest, "no existing key named a could be found")
		}},
		{"key material is exported only when exportable", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/kept", map[string]any{"exportable": false}).ok(t)
			e.admin.call(http.MethodGet, "transit/export/encryption-key/kept", nil).
				fails(t, http.StatusBadRequest, "private key material is not exportable")

			e.admin.call(http.MethodPost, "transit/keys/kept/config", map[string]any{"exportable": true}).ok(t).
				equal(t, true, "data", "exportable")
			e.admin.call(http.MethodPost, "transit/keys/kept/config", map[string]any{"exportable": false}).ok(t).
				equal(t, true, "data", "exportable")

			exported := e.admin.call(http.MethodGet, "transit/export/encryption-key/kept", nil).ok(t)
			exported.equal(t, "kept", "data", "name")
			exported.equal(t, "aes256-gcm96", "data", "type")

			if raw, err := base64.StdEncoding.DecodeString(exported.text(t, "data", "keys", "1")); err != nil ||
				len(raw) != 32 {
				t.Fatalf("exported key %s", exported)
			}

			e.admin.call(http.MethodGet, "transit/export/signing-key/kept", nil).
				fails(t, http.StatusBadRequest, "signing not supported for the key")
		}},
		{"hepa's usercontent policy unwraps evidence keys and nothing else", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/hepa-evidence", map[string]any{"derived": true}).ok(t)
			e.admin.call(http.MethodPost, "transit/keys/hepa-attestation", map[string]any{"type": "ed25519"}).ok(t)
			e.policy("hepa-usercontent", `
path "transit/decrypt/hepa-evidence" {
  capabilities = ["update"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}
`)

			ctx := encoded("workspace")
			wrapped := e.admin.call(http.MethodPost, "transit/datakey/wrapped/hepa-evidence",
				map[string]any{"bits": 256, "context": ctx}).ok(t).text(t, "data", "ciphertext")
			roleID := e.role("hepa-usercontent", map[string]any{
				"token_policies": "hepa-usercontent", "token_no_default_policy": true, "token_period": "1h",
			})
			usercontent := e.admin.as(e.login(roleID, e.secretID("hepa-usercontent", nil)).ok(t).
				text(t, "auth", "client_token"))
			body := map[string]any{"context": ctx, "ciphertext": wrapped, "plaintext": encoded("hepa"), "bits": 256}

			for _, denied := range []struct{ method, path string }{
				{http.MethodPost, "transit/datakey/wrapped/hepa-evidence"},
				{http.MethodPost, "transit/datakey/plaintext/hepa-evidence"},
				{http.MethodPost, "transit/encrypt/hepa-evidence"},
				{http.MethodPost, "transit/rewrap/hepa-evidence"},
				{http.MethodGet, "transit/keys/hepa-evidence"},
				{http.MethodPost, "transit/keys/hepa-evidence/config"},
				{http.MethodPost, "transit/keys/hepa-evidence/rotate"},
				{http.MethodGet, "transit/export/encryption-key/hepa-evidence"},
				{http.MethodPost, "transit/decrypt/hepa-attestation"},
				{http.MethodPost, "transit/sign/hepa-attestation"},
				{http.MethodGet, "auth/approle/role/hepa-usercontent/role-id"},
			} {
				usercontent.call(denied.method, denied.path, body).denied(t)
			}

			plaintext := usercontent.call(http.MethodPost, "transit/decrypt/hepa-evidence",
				map[string]any{"context": ctx, "ciphertext": wrapped}).ok(t).text(t, "data", "plaintext")

			if raw, err := base64.StdEncoding.DecodeString(plaintext); err != nil || len(raw) != 32 {
				t.Fatalf("data key of %d bytes", len(raw))
			}

			renewed := usercontent.call(http.MethodPost, "auth/token/renew-self", nil).ok(t)
			renewed.equal(t, 3600, "auth", "lease_duration")
			renewed.equal(t, []string{"hepa-usercontent"}, "auth", "token_policies")
		}},

		{"retired versions encrypt nothing", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{}).ok(t)
			old := e.admin.call(http.MethodPost, "transit/encrypt/k", map[string]any{"plaintext": encoded("hepa")}).
				ok(t).
				text(t, "data", "ciphertext")
			e.admin.call(http.MethodPost, "transit/keys/k/rotate", nil).ok(t)
			e.admin.call(http.MethodPost, "transit/keys/k/config", map[string]any{"min_decryption_version": 2}).ok(t)

			for _, c := range []struct {
				path string
				body map[string]any
			}{
				{"transit/encrypt/k", map[string]any{"plaintext": encoded("hepa"), "key_version": 1}},
				{"transit/datakey/plaintext/k", map[string]any{"key_version": 1}},
			} {
				e.admin.call(http.MethodPost, c.path, c.body).fails(t, http.StatusBadRequest, "no such key version")
			}

			e.admin.call(http.MethodPost, "transit/rewrap/k", map[string]any{"ciphertext": old}).
				fails(t, http.StatusBadRequest, "ciphertext or signature version is disallowed by policy (too old)")
			e.admin.call(http.MethodPost, "transit/decrypt/k", map[string]any{"ciphertext": "vault:1:" + encoded("long enough but not sealed")}).
				fails(t, http.StatusBadRequest, "invalid ciphertext: no prefix")
			e.admin.call(http.MethodPost, "transit/keys/k/config", map[string]any{"min_decryption_version": -1}).
				fails(t, http.StatusBadRequest, "min decryption version cannot be negative")
		}},
		{"exported private keys are PEM, by any version form", func(t *testing.T, e *env) {
			for kind, trailing := range map[string]bool{"ecdsa-p256": false, "rsa-2048": true} {
				e.admin.call(http.MethodPost, "transit/keys/"+kind, map[string]any{"type": kind, "exportable": true}).
					ok(t)

				for _, version := range []string{"", "/1", "/latest", "/v1"} {
					exported := e.admin.call(http.MethodGet, "transit/export/signing-key/"+kind+version, nil).ok(t)
					material := exported.text(t, "data", "keys", "1")

					if strings.HasSuffix(material, "\n") != trailing || !strings.HasPrefix(material, "-----BEGIN ") {
						t.Fatalf("exported %s %q", kind, material)
					}
				}
			}
		}},
	}
}
