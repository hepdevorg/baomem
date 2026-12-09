package contract

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// signature decodes transit's vault:v<version>:<base64> signature.
func signature(t testing.TB, r reply) []byte {
	t.Helper()

	value := r.text(t, "data", "signature")
	version := strconv.FormatInt(r.number(t, "data", "key_version"), 10)

	encodedSignature, ok := strings.CutPrefix(value, "vault:v"+version+":")
	if !ok {
		t.Fatalf("signature %q is not from version %s", value, version)
	}

	raw, err := base64.StdEncoding.DecodeString(encodedSignature)
	if err != nil {
		t.Fatalf("signature %q: %v", value, err)
	}

	return raw
}

func publicKey(t testing.TB, key reply, version string) crypto.PublicKey {
	t.Helper()

	text := key.text(t, "data", "keys", version, "public_key")
	if key.text(t, "data", "type") == "ed25519" {
		raw, err := base64.StdEncoding.DecodeString(text)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			t.Fatalf("ed25519 public key %q", text)
		}

		return ed25519.PublicKey(raw)
	}

	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("public key %q is not a PEM public key", text)
	}

	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	return public
}

func signingCases() []testCase {
	return []testCase{
		{"ed25519 keys sign with a pinned version", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "transit/keys/events", map[string]any{
				"type": "ed25519", "exportable": false, "allow_plaintext_backup": false,
			}).ok(t)
			created.equal(t, "ed25519", "data", "type")
			created.equal(t, true, "data", "supports_signing")
			created.equal(t, false, "data", "supports_encryption")
			created.equal(t, true, "data", "supports_derivation")
			created.equal(t, "ed25519", "data", "keys", "1", "name")

			message := []byte("envelope")
			input := map[string]any{"input": base64.StdEncoding.EncodeToString(message), "key_version": 1}
			signed := e.admin.call(http.MethodPost, "transit/sign/events", input).ok(t)

			if !ed25519.Verify(as[ed25519.PublicKey](t, publicKey(t, created, "1")), message, signature(t, signed)) {
				t.Fatal("the signature does not verify under the key's public key")
			}

			e.admin.call(http.MethodPost, "transit/sign/events/sha2-256", input).ok(t).
				equal(t, signed.text(t, "data", "signature"), "data", "signature")
			e.admin.call(http.MethodPost, "transit/verify/events",
				map[string]any{"input": input["input"], "signature": signed.text(t, "data", "signature")}).ok(t).
				equal(t, true, "data", "valid")
			e.admin.call(http.MethodPost, "transit/verify/events",
				map[string]any{"input": encoded("other"), "signature": signed.text(t, "data", "signature")}).ok(t).
				equal(t, false, "data", "valid")
			e.admin.call(http.MethodPost, "transit/sign/events", map[string]any{"input": input["input"], "key_version": 2}).
				fails(t, http.StatusInternalServerError,
					"1 error occurred:\n\t* requested version for signing is higher than the latest key version\n\n")

			rotated := e.admin.call(http.MethodPost, "transit/keys/events/rotate", nil).ok(t)
			latest := e.admin.call(http.MethodPost, "transit/sign/events", map[string]any{"input": input["input"]}).
				ok(t)
			latest.equal(t, 2, "data", "key_version")

			if !ed25519.Verify(as[ed25519.PublicKey](t, publicKey(t, rotated, "2")), message, signature(t, latest)) {
				t.Fatal("the version 2 signature does not verify")
			}

			pinned := e.admin.call(http.MethodPost, "transit/sign/events", input).ok(t)
			pinned.equal(t, 1, "data", "key_version")

			if !ed25519.Verify(as[ed25519.PublicKey](t, publicKey(t, created, "1")), message, signature(t, pinned)) {
				t.Fatal("a signature pinned to version 1 does not verify under version 1 after rotation")
			}

			e.admin.call(http.MethodPost, "transit/keys/events/config", map[string]any{"min_decryption_version": 2}).
				ok(t)
			e.admin.call(http.MethodPost, "transit/sign/events", input).
				fails(t, http.StatusInternalServerError, "1 error occurred:\n\t* no such key version\n\n")
			e.admin.call(http.MethodPost, "transit/verify/events",
				map[string]any{"input": input["input"], "signature": signed.text(t, "data", "signature")}).
				fails(t, http.StatusBadRequest, "ciphertext or signature version is disallowed by policy (too old)")
		}},
		{"RSA keys sign PKCS #1 v1.5 and PSS", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "transit/keys/app", map[string]any{"type": "rsa-2048"}).ok(t)
			created.equal(t, false, "data", "supports_derivation")
			created.equal(t, true, "data", "supports_encryption")

			public := as[*rsa.PublicKey](t, publicKey(t, created, "1"))
			message := []byte("header.claims")
			digest := sha256.Sum256(message)
			input := base64.StdEncoding.EncodeToString(message)

			pkcs := e.admin.call(http.MethodPost, "transit/sign/app/sha2-256",
				map[string]any{"input": input, "signature_algorithm": "pkcs1v15"}).ok(t)
			if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature(t, pkcs)); err != nil {
				t.Fatalf("PKCS #1 v1.5 signature: %v", err)
			}

			pss := e.admin.call(http.MethodPost, "transit/sign/app", map[string]any{"input": input}).ok(t)
			if err := rsa.VerifyPSS(public, crypto.SHA256, digest[:], signature(t, pss), nil); err != nil {
				t.Fatalf("PSS signature: %v", err)
			}

			e.admin.call(http.MethodPost, "transit/verify/app/sha2-256", map[string]any{
				"input": input, "signature": pkcs.text(t, "data", "signature"), "signature_algorithm": "pkcs1v15",
			}).ok(t).equal(t, true, "data", "valid")
			e.admin.call(http.MethodPost, "transit/verify/app/sha2-256",
				map[string]any{"input": input, "signature": pkcs.text(t, "data", "signature")}).ok(t).
				equal(t, false, "data", "valid")

			sha512 := e.admin.call(http.MethodPost, "transit/sign/app",
				map[string]any{"input": input, "hash_algorithm": "sha2-512", "signature_algorithm": "pkcs1v15"}).ok(t)
			digest512 := crypto.SHA512.New()
			digest512.Write(message)

			if err := rsa.VerifyPKCS1v15(public, crypto.SHA512, digest512.Sum(nil), signature(t, sha512)); err != nil {
				t.Fatalf("sha2-512 signature: %v", err)
			}

			e.admin.call(http.MethodPost, "transit/sign/app/sha2-999", map[string]any{"input": input}).
				fails(t, http.StatusBadRequest, `invalid hash algorithm "sha2-999"`)
			e.admin.call(http.MethodPost, "transit/sign/app/sha2-256",
				map[string]any{"input": input, "signature_algorithm": "bogus"}).
				fails(t, http.StatusInternalServerError, "1 error occurred:\n\t* unsupported rsa signature algorithm bogus\n\n")
			e.admin.call(http.MethodGet, "transit/export/signing-key/app", nil).
				fails(t, http.StatusBadRequest, "private key material is not exportable")
			e.admin.call(http.MethodGet, "transit/export/public-key/app", nil).ok(t).
				equal(t, created.text(t, "data", "keys", "1", "public_key"), "data", "keys", "1")
		}},
		{"ECDSA keys sign in ASN.1", func(t *testing.T, e *env) {
			created := e.admin.call(http.MethodPost, "transit/keys/ec", map[string]any{"type": "ecdsa-p256"}).ok(t)
			public := as[*ecdsa.PublicKey](t, publicKey(t, created, "1"))
			message := []byte("payload")
			digest := sha256.Sum256(message)
			signed := e.admin.call(http.MethodPost, "transit/sign/ec",
				map[string]any{"input": base64.StdEncoding.EncodeToString(message)}).ok(t)

			if !ecdsa.VerifyASN1(public, digest[:], signature(t, signed)) {
				t.Fatal("the ECDSA signature does not verify")
			}
		}},
		{"keys that cannot sign, and keys that do not exist", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/aes", map[string]any{}).ok(t)
			e.admin.call(http.MethodPost, "transit/sign/aes", map[string]any{"input": encoded("x")}).
				fails(t, http.StatusBadRequest, "key type aes256-gcm96 does not support signing")
			e.admin.call(http.MethodPost, "transit/sign/none", map[string]any{"input": encoded("x")}).
				fails(t, http.StatusBadRequest, "signing key not found")
			e.admin.call(http.MethodPost, "transit/keys/bad", map[string]any{"type": "nope"}).
				fails(t, http.StatusBadRequest, "unknown key type nope")
		}},

		{"signing respects the minimum encryption version", func(t *testing.T, e *env) {
			e.admin.call(http.MethodPost, "transit/keys/k", map[string]any{"type": "ed25519"}).ok(t)
			e.admin.call(http.MethodPost, "transit/keys/k/rotate", nil).ok(t)
			e.admin.call(http.MethodPost, "transit/keys/k/config", map[string]any{"min_encryption_version": 2}).ok(t)
			e.admin.call(http.MethodPost, "transit/sign/k", map[string]any{"input": encoded("m"), "key_version": 1}).
				fails(t, http.StatusInternalServerError,
					multi("requested version for signing is less than the minimum encryption key version"))
			e.admin.call(http.MethodPost, "transit/sign/k", map[string]any{"input": encoded("m")}).ok(t).
				equal(t, 2, "data", "key_version")

			e.admin.call(http.MethodPost, "transit/keys/ec", map[string]any{"type": "ecdsa-p256"}).ok(t)
			e.admin.call(http.MethodPost, "transit/sign/ec", map[string]any{"input": encoded("m"), "marshaling_algorithm": "bogus"}).
				fails(t, http.StatusBadRequest, `invalid marshaling type "bogus"`)
		}},
	}
}
