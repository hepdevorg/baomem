package contract

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"testing"

	"github.com/hepdevorg/baomem/internal/keywrap"
)

// wrapForImport seals material for transit's import endpoint as hepa's
// `hepa keys import-github-app` does: a fresh AES-256 key wraps the material
// (RFC 5649) and the mount's RSA-OAEP wrapping key wraps that key.
func wrapForImport(t testing.TB, e *env, material []byte) string {
	t.Helper()

	text := e.admin.call(http.MethodGet, "transit/wrapping_key", nil).ok(t).text(t, "data", "public_key")

	block, _ := pem.Decode([]byte(text))
	if block == nil {
		t.Fatalf("wrapping key %q is not PEM", text)
	}

	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	public, ok := parsed.(*rsa.PublicKey)
	if !ok || public.N.BitLen() != 4096 {
		t.Fatalf("the wrapping key is not RSA-4096: %T", parsed)
	}

	ephemeral := make([]byte, 32)
	if _, err = rand.Read(ephemeral); err != nil {
		t.Fatal(err)
	}

	sealed, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, public, ephemeral, nil)
	if err != nil {
		t.Fatal(err)
	}

	wrapped, err := keywrap.Wrap(ephemeral, material)
	if err != nil {
		t.Fatal(err)
	}

	return base64.StdEncoding.EncodeToString(append(sealed, wrapped...))
}

func importCases() []testCase {
	return []testCase{
		{"an RSA key imports as hepa imports the GitHub App key", func(t *testing.T, e *env) {
			first := e.admin.call(http.MethodGet, "transit/wrapping_key", nil).ok(t).text(t, "data", "public_key")
			second := e.admin.call(http.MethodGet, "transit/wrapping_key", nil).ok(t).text(t, "data", "public_key")

			if first != second {
				t.Fatal("the wrapping key changed between reads")
			}

			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}

			material, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}

			e.admin.call(http.MethodPost, "transit/keys/app/import", map[string]any{
				"ciphertext": wrapForImport(t, e, material), "hash_function": "SHA256", "type": "rsa-2048",
				"exportable": false, "allow_plaintext_backup": false,
			}).status(t, http.StatusNoContent)
			e.admin.call(http.MethodPost, "transit/keys/app/config", map[string]any{"deletion_allowed": false}).ok(t)

			imported := e.admin.call(http.MethodGet, "transit/keys/app", nil).ok(t)
			imported.equal(t, true, "data", "imported_key")
			imported.equal(t, false, "data", "exportable")
			imported.equal(t, "rsa-2048", "data", "type")

			if !key.PublicKey.Equal(publicKey(t, imported, "1")) {
				t.Fatal("the imported key's public key is not the original's")
			}

			message := []byte("header.claims")
			digest := sha256.Sum256(message)
			signed := e.admin.call(http.MethodPost, "transit/sign/app/sha2-256", map[string]any{
				"input": base64.StdEncoding.EncodeToString(message), "signature_algorithm": "pkcs1v15",
			}).ok(t)

			if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature(t, signed)); err != nil {
				t.Fatalf("the imported key's signature does not verify: %v", err)
			}

			e.admin.call(http.MethodPost, "transit/keys/app/import", map[string]any{
				"ciphertext": wrapForImport(t, e, material), "type": "rsa-2048",
			}).fails(t, http.StatusInternalServerError, "1 error occurred:\n\t* the import path cannot be used with an "+
				"existing key; use import-version to rotate an existing imported key\n\n")
			e.admin.call(http.MethodPost, "transit/keys/app/rotate", nil).
				fails(t, http.StatusInternalServerError,
					"1 error occurred:\n\t* imported key app does not allow rotation within Vault\n\n")
		}},
		{"symmetric and ed25519 keys import", func(t *testing.T, e *env) {
			secret := bytes.Repeat([]byte{7}, 32)
			e.admin.call(http.MethodPost, "transit/keys/aes/import",
				map[string]any{"ciphertext": wrapForImport(t, e, secret), "derived": true}).
				status(t, http.StatusNoContent)

			ctx := encoded("workspace")
			ciphertext := e.admin.call(http.MethodPost, "transit/encrypt/aes",
				map[string]any{"plaintext": encoded("hepa"), "context": ctx}).ok(t).text(t, "data", "ciphertext")
			e.admin.call(http.MethodPost, "transit/decrypt/aes", map[string]any{"ciphertext": ciphertext, "context": ctx}).
				ok(t).
				equal(t, encoded("hepa"), "data", "plaintext")
			e.admin.call(http.MethodGet, "transit/keys/aes", nil).ok(t).equal(t, true, "data", "derived")

			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			material, err := x509.MarshalPKCS8PrivateKey(private)
			if err != nil {
				t.Fatal(err)
			}

			e.admin.call(http.MethodPost, "transit/keys/ed/import", map[string]any{
				"ciphertext": wrapForImport(t, e, material), "type": "ed25519", "allow_rotation": true,
			}).status(t, http.StatusNoContent)

			signed := e.admin.call(http.MethodPost, "transit/sign/ed", map[string]any{"input": encoded("m")}).ok(t)
			if !ed25519.Verify(public, []byte("m"), signature(t, signed)) {
				t.Fatal("the imported ed25519 key's signature does not verify")
			}

			e.admin.call(http.MethodPost, "transit/keys/ed/rotate", nil).ok(t).equal(t, 2, "data", "latest_version")
		}},
		{"an import that does not unwrap is refused", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/k/import",
				map[string]any{"ciphertext": base64.StdEncoding.EncodeToString(make([]byte, 600))}).
				fails(t, http.StatusInternalServerError, "1 error occurred:\n\t* crypto/rsa: decryption error\n\n")
			e.admin.call(http.MethodPost, "transit/keys/k/import", map[string]any{}).
				fails(t, http.StatusInternalServerError,
					"1 error occurred:\n\t* provided type does not support public_key import\n\n")
			e.admin.call(http.MethodPost, "transit/keys/k/import",
				map[string]any{"ciphertext": wrapForImport(t, e, make([]byte, 16))}).
				fails(t, http.StatusInternalServerError,
					"1 error occurred:\n\t* error importing key: invalid key size 16 bytes for key type aes256-gcm96\n\n")
			e.admin.call(http.MethodGet, "transit/keys/k", nil).fails(t, http.StatusNotFound)
		}},
	}
}
