package baomem

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"
)

// keyType is a transit key type baomem implements.
type keyType string

const (
	aes128   keyType = "aes128-gcm96"
	aes256   keyType = "aes256-gcm96"
	ed25519K keyType = "ed25519"
	ecdsa256 keyType = "ecdsa-p256"
	ecdsa384 keyType = "ecdsa-p384"
	ecdsa521 keyType = "ecdsa-p521"
	rsa2048  keyType = "rsa-2048"
	rsa3072  keyType = "rsa-3072"
	rsa4096  keyType = "rsa-4096"
)

// unimplementedTypes are transit key types OpenBao has and baomem does not.
var unimplementedTypes = []string{
	"chacha20-poly1305", "xchacha20-poly1305", "hmac", "managed_key", "mldsa-44", "mldsa-65", "mldsa-87",
}

func parseKeyType(name string) (keyType, *apiError) {
	switch t := keyType(name); t {
	case aes128, aes256, ed25519K, ecdsa256, ecdsa384, ecdsa521, rsa2048, rsa3072, rsa4096:
		return t, nil
	}

	for _, other := range unimplementedTypes {
		if name == other {
			return "", notImplemented("the transit key type " + name)
		}
	}

	return "", userError("unknown key type %s", name)
}

func (t keyType) symmetric() bool { return t == aes128 || t == aes256 }

func (t keyType) rsa() bool { return t == rsa2048 || t == rsa3072 || t == rsa4096 }

func (t keyType) ecdsa() bool { return t == ecdsa256 || t == ecdsa384 || t == ecdsa521 }

func (t keyType) encrypts() bool { return t.symmetric() || t.rsa() }

func (t keyType) signs() bool { return !t.symmetric() }

func (t keyType) derives() bool { return t.symmetric() || t == ed25519K }

func (t keyType) bits() int {
	switch t {
	case aes128:
		return 128
	case rsa2048:
		return 2048
	case rsa3072:
		return 3072
	case rsa4096:
		return 4096
	default:
		return 256
	}
}

func (t keyType) curve() elliptic.Curve {
	switch t {
	case ecdsa384:
		return elliptic.P384()
	case ecdsa521:
		return elliptic.P521()
	default:
		return elliptic.P256()
	}
}

// keyVersion is one version's key material.
type keyVersion struct {
	created   time.Time
	secret    []byte
	hmacKey   []byte
	ed25519   ed25519.PrivateKey
	rsaKey    *rsa.PrivateKey
	ecdsaKey  *ecdsa.PrivateKey
	publicPEM string
}

func generateVersion(t keyType, now time.Time) (*keyVersion, error) {
	v := &keyVersion{created: now, hmacKey: randomBytes(32)}

	var err error

	switch {
	case t.symmetric():
		v.secret = randomBytes(t.bits() / 8)
	case t == ed25519K:
		_, v.ed25519, err = ed25519.GenerateKey(rand.Reader)
	case t.rsa():
		v.rsaKey, err = rsa.GenerateKey(rand.Reader, t.bits())
	case t.ecdsa():
		v.ecdsaKey, err = ecdsa.GenerateKey(t.curve(), rand.Reader)
	}

	if err != nil {
		return nil, err
	}

	return v, v.encodePublic()
}

// importVersion builds a version from imported material: raw bytes for a
// symmetric key, PKCS #8 for an asymmetric one.
func importVersion(t keyType, material []byte, now time.Time) (*keyVersion, error) {
	v := &keyVersion{created: now, hmacKey: randomBytes(32)}

	if t.symmetric() {
		if len(material) != t.bits()/8 {
			return nil, fmt.Errorf("error importing key: invalid key size %d bytes for key type %s", len(material), t)
		}

		v.secret = material

		return v, nil
	}

	parsed, err := x509.ParsePKCS8PrivateKey(material)
	if err != nil {
		return nil, fmt.Errorf("error parsing asymmetric key: %w", err)
	}

	switch key := parsed.(type) {
	case ed25519.PrivateKey:
		if t != ed25519K {
			return nil, errors.New("provided key does not match expected key type")
		}

		v.ed25519 = key
	case *rsa.PrivateKey:
		if !t.rsa() || key.N.BitLen() != t.bits() {
			return nil, errors.New("provided key does not match expected key type")
		}

		v.rsaKey = key
	case *ecdsa.PrivateKey:
		if !t.ecdsa() || key.Curve != t.curve() {
			return nil, errors.New("provided key does not match expected key type")
		}

		v.ecdsaKey = key
	default:
		return nil, errors.New("provided key does not match expected key type")
	}

	return v, v.encodePublic()
}

func (v *keyVersion) public() crypto.PublicKey {
	switch {
	case v.ed25519 != nil:
		return v.ed25519.Public()
	case v.rsaKey != nil:
		return &v.rsaKey.PublicKey
	case v.ecdsaKey != nil:
		return &v.ecdsaKey.PublicKey
	default:
		return nil
	}
}

func (v *keyVersion) encodePublic() error {
	public := v.public()

	switch key := public.(type) {
	case nil:
		return nil
	case ed25519.PublicKey:
		v.publicPEM = base64.StdEncoding.EncodeToString(key)

		return nil
	default:
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			return err
		}

		v.publicPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

		return nil
	}
}

// transitKey is a named key. Stored keys are never modified: a change
// stores a copy, so readers always see one consistent key.
type transitKey struct {
	name                 string
	kind                 keyType
	derived              bool
	exportable           bool
	allowPlaintextBackup bool
	deletionAllowed      bool
	imported             bool
	allowRotation        bool
	autoRotatePeriod     time.Duration
	minDecryption        int
	minEncryption        int
	latest               int
	versions             map[int]*keyVersion
}

func (k *transitKey) withVersion(v *keyVersion) *transitKey {
	next := *k
	next.versions = maps.Clone(k.versions)
	next.latest++
	next.versions[next.latest] = v

	return &next
}

func (k *transitKey) info() map[string]any {
	data := map[string]any{
		"name": k.name, "type": string(k.kind), "derived": k.derived, "deletion_allowed": k.deletionAllowed,
		"min_available_version": 0, "min_decryption_version": k.minDecryption,
		"min_encryption_version": k.minEncryption, "latest_version": k.latest, "exportable": k.exportable,
		"allow_plaintext_backup": k.allowPlaintextBackup, "supports_encryption": k.kind.encrypts(),
		"supports_decryption": k.kind.encrypts(), "supports_signing": k.kind.signs(),
		"supports_derivation": k.kind.derives(), "auto_rotate_period": seconds(k.autoRotatePeriod),
		"imported_key": k.imported, "soft_deleted": false,
	}

	if k.imported {
		data["imported_key_allow_rotation"] = k.allowRotation
	}

	if k.derived {
		data["kdf"] = "hkdf_sha256"
		data["convergent_encryption"] = false
	}

	keys := map[string]any{}

	for n, v := range k.versions {
		if n < k.minDecryption {
			continue
		}

		if k.kind.symmetric() {
			keys[strconv.Itoa(n)] = v.created.Unix()

			continue
		}

		name := string(k.kind)
		if k.kind.ecdsa() {
			name = k.kind.curve().Params().Name
		}

		keys[strconv.Itoa(n)] = map[string]any{
			"certificate_chain": "", "creation_time": timeText(v.created), "name": name, "public_key": v.publicPEM,
		}
	}

	data["keys"] = keys

	return data
}

// symmetricKey is version v's encryption key, derived for context when the
// key is derived (HKDF-SHA256 with the context as info).
func (k *transitKey) symmetricKey(v *keyVersion, context []byte) ([]byte, *apiError) {
	if !k.derived {
		return v.secret, nil
	}

	if len(context) == 0 {
		return nil, userError("missing 'context' for key derivation; the key was created using a derived key, " +
			"which means additional, per-request information must be included in order to perform operations " +
			"with the key")
	}

	derived, err := hkdf.Key(sha256.New, v.secret, nil, string(context), len(v.secret))
	if err != nil {
		return nil, internalError("%v", err)
	}

	return derived, nil
}

func aead(key []byte) (cipher.AEAD, *apiError) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, internalError("%v", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, internalError("%v", err)
	}

	return gcm, nil
}

const tooOld = "ciphertext or signature version is disallowed by policy (too old)"

// encryptVersion picks the version to encrypt with: requested, else the
// latest.
func (k *transitKey) encryptVersion(requested int) (int, *apiError) {
	switch {
	case requested == 0:
		return k.latest, nil
	case requested > k.latest:
		return 0, userError("requested version for encryption is higher than the latest key version")
	case requested < 0:
		return 0, userError("requested version for encryption is negative")
	case requested < k.minEncryption:
		return 0, userError("requested version for encryption is less than the minimum encryption key version")
	case requested < k.minDecryption:
		return 0, userError("no such key version")
	default:
		return requested, nil
	}
}

func (k *transitKey) encrypt(version int, context, plaintext []byte) (string, *apiError) {
	if !k.kind.encrypts() {
		return "", userError("message encryption not supported for key type %s", k.kind)
	}

	v := k.versions[version]

	var sealed []byte

	if k.kind.rsa() {
		var err error
		if sealed, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, &v.rsaKey.PublicKey, plaintext, nil); err != nil {
			return "", internalError("%v", err)
		}
	} else {
		key, failure := k.symmetricKey(v, context)
		if failure != nil {
			return "", failure
		}

		gcm, failure := aead(key)
		if failure != nil {
			return "", failure
		}

		nonce := randomBytes(gcm.NonceSize())
		sealed = gcm.Seal(nonce, nonce, plaintext, nil)
	}

	return "vault:v" + strconv.Itoa(version) + ":" + base64.StdEncoding.EncodeToString(sealed), nil
}

// parseVersioned splits transit's vault:v<version>:<base64> form, checking
// the version against the key.
func (k *transitKey) parseVersioned(value string) (int, string, *apiError) {
	rest, ok := strings.CutPrefix(value, "vault:v")
	if !ok {
		return 0, "", userError("invalid ciphertext: no prefix")
	}

	digits, encoded, found := strings.Cut(rest, ":")
	if !found {
		return 0, "", userError("invalid ciphertext: wrong number of fields")
	}

	version, err := strconv.Atoi(digits)
	if err != nil {
		return 0, "", userError("invalid ciphertext: version number could not be decoded")
	}

	if version == 0 {
		version = 1
	}

	if version > k.latest {
		return 0, "", userError("invalid ciphertext: version is too new")
	}

	if k.minDecryption > 0 && version < k.minDecryption {
		return 0, "", userError(tooOld)
	}

	return version, encoded, nil
}

func (k *transitKey) decrypt(value string, context []byte) ([]byte, *apiError) {
	if !k.kind.encrypts() {
		return nil, userError("message decryption not supported for key type %s", k.kind)
	}

	version, encoded, failure := k.parseVersioned(value)
	if failure != nil {
		return nil, failure
	}

	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, userError("invalid ciphertext: could not decode base64")
	}

	v := k.versions[version]

	if k.kind.rsa() {
		plain, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, v.rsaKey, sealed, nil)
		if err != nil {
			return nil, userError("%v", err)
		}

		return plain, nil
	}

	key, failure := k.symmetricKey(v, context)
	if failure != nil {
		return nil, failure
	}

	gcm, failure := aead(key)
	if failure != nil {
		return nil, failure
	}

	if len(sealed) < gcm.NonceSize() {
		return nil, userError("invalid ciphertext length")
	}

	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		return nil, userError("%v", err)
	}

	return plain, nil
}
