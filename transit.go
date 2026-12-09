package baomem

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // transit offers SHA-1 signatures and import hashing; OpenBao does too.
	"crypto/sha256"
	_ "crypto/sha3" // registers the SHA-3 hashes transit signs with
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"hash"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/puzpuzpuz/xsync/v4"

	"github.com/hepdevorg/baomem/internal/keywrap"
)

// transitEngine is one transit secrets engine mount.
type transitEngine struct {
	keys *xsync.Map[string, *transitKey]
	// wrapping is the mount's RSA-4096 import wrapping key, generated on
	// first use.
	wrapping atomic.Pointer[rsa.PrivateKey]
}

func newTransit() *transitEngine { return &transitEngine{keys: xsync.NewMap[string, *transitKey]()} }

// wrappingKey answers the mount's import wrapping key, generating it on
// first use. Two first uses at once may both generate one; the first stored
// wins and the other is dropped.
func (e *transitEngine) wrappingKey() (*rsa.PrivateKey, error) {
	if key := e.wrapping.Load(); key != nil {
		return key, nil
	}

	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, err
	}

	if e.wrapping.CompareAndSwap(nil, key) {
		return key, nil
	}

	return e.wrapping.Load(), nil
}

func unsupported(*request) (*reply, *apiError) { return nil, errUnsupportedPath }

func (e *transitEngine) route(r *request) *route {
	parts := strings.Split(r.rest, "/")
	if rt := transitGap(r, parts); rt != nil {
		return rt
	}

	name := ""

	if len(parts) > 1 {
		name = parts[1]
	}

	keyed := func(handle func(*request, string) (*reply, *apiError)) *route {
		return &route{handle: func(r *request) (*reply, *apiError) { return handle(r, name) }}
	}

	switch {
	case r.rest == "keys" || r.rest == "keys/":
		return &route{handle: e.listKeys}
	case r.rest == "wrapping_key":
		return &route{handle: e.publicWrappingKey}
	case parts[0] == "keys" && len(parts) == 2:
		return keyed(e.key)
	case parts[0] == "keys" && len(parts) == 3:
		switch parts[2] {
		case "config":
			return keyed(e.configure)
		case "rotate":
			return keyed(e.rotate)
		case "import":
			return keyed(e.importKey)
		}
	case parts[0] == "encrypt" && len(parts) == 2:
		rt := keyed(e.encrypt)
		rt.exists = func(*request) bool {
			_, ok := e.keys.Load(name)

			return ok
		}

		return rt
	case parts[0] == "decrypt" && len(parts) == 2:
		return keyed(e.decrypt)
	case parts[0] == "rewrap" && len(parts) == 2:
		return keyed(e.rewrap)
	case parts[0] == "datakey" && len(parts) == 3:
		kind := parts[1]

		return &route{handle: func(r *request) (*reply, *apiError) { return e.datakey(r, kind, parts[2]) }}
	case (parts[0] == "sign" || parts[0] == "verify") && (len(parts) == 2 || len(parts) == 3):
		algorithm := ""
		if len(parts) == 3 {
			algorithm = parts[2]
		}

		handle := e.sign
		if parts[0] == "verify" {
			handle = e.verify
		}

		return &route{handle: func(r *request) (*reply, *apiError) { return handle(r, name, algorithm) }}
	case parts[0] == "export" && (len(parts) == 3 || len(parts) == 4):
		version := ""
		if len(parts) == 4 {
			version = parts[3]
		}

		return &route{handle: func(r *request) (*reply, *apiError) { return e.export(r, parts[1], parts[2], version) }}
	}

	return &route{handle: unsupported}
}

func updateOnly(r *request) *apiError {
	if r.op != opUpdate && r.op != opCreate {
		return errUnsupportedOperation
	}

	return nil
}

func (e *transitEngine) listKeys(r *request) (*reply, *apiError) {
	if r.op != opList {
		return nil, errUnsupportedOperation
	}

	var keys []string

	e.keys.Range(func(name string, _ *transitKey) bool {
		keys = append(keys, name)

		return true
	})

	if len(keys) == 0 {
		return nil, errNotFound
	}

	slices.Sort(keys)

	return &reply{data: map[string]any{"keys": keys}}, nil
}

func (e *transitEngine) publicWrappingKey(r *request) (*reply, *apiError) {
	if r.op != opRead {
		return nil, errUnsupportedOperation
	}

	key, err := e.wrappingKey()
	if err != nil {
		return nil, internalError("%v", err)
	}

	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, internalError("%v", err)
	}

	return &reply{data: map[string]any{
		"public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}}, nil
}

func (e *transitEngine) key(r *request, name string) (*reply, *apiError) {
	switch r.op {
	case opRead:
		k, ok := e.keys.Load(name)
		if !ok {
			return nil, errNotFound
		}

		return &reply{data: k.info()}, nil
	case opDelete:
		k, ok := e.keys.Load(name)
		if !ok {
			return &reply{}, nil
		}

		if !k.deletionAllowed {
			return nil, userError("error deleting policy %s: deletion is not allowed for this key", name)
		}

		e.keys.Delete(name)

		return &reply{}, nil
	case opUpdate, opCreate:
		k, failure := e.create(r, name, false)
		if failure != nil {
			return nil, failure
		}

		return &reply{data: k.info()}, nil
	default:
		return nil, errUnsupportedOperation
	}
}

// create answers key name, generating it from the request's parameters if
// it does not exist yet. upsert is encrypt's implicit creation, which
// derives the key when a context is given.
func (e *transitEngine) create(r *request, name string, upsert bool) (*transitKey, *apiError) {
	if k, ok := e.keys.Load(name); ok {
		return k, nil
	}

	kindName, failure := r.data.text("type")
	if failure != nil {
		return nil, failure
	}

	if kindName == "" {
		kindName = string(aes256)
	}

	kind, failure := parseKeyType(kindName)
	if failure != nil {
		return nil, failure
	}

	k := &transitKey{name: name, kind: kind, minDecryption: 1, versions: map[int]*keyVersion{}}

	convergent, failure := r.data.boolean("convergent_encryption", false)
	if failure != nil {
		return nil, failure
	}

	if convergent {
		return nil, notImplemented("convergent encryption")
	}

	if k.derived, failure = r.data.boolean("derived", false); failure != nil {
		return nil, failure
	}

	if upsert {
		context, failure := r.data.text("context")
		if failure != nil {
			return nil, failure
		}

		k.derived = k.derived || context != ""
	}

	if k.derived && kind == ed25519K {
		return nil, notImplemented("derived ed25519 keys")
	}

	if k.derived && !kind.derives() {
		return nil, userError("key derivation and convergent encryption not supported for keys of type %s", kind)
	}

	if k.exportable, failure = r.data.boolean("exportable", false); failure != nil {
		return nil, failure
	}

	if k.allowPlaintextBackup, failure = r.data.boolean("allow_plaintext_backup", false); failure != nil {
		return nil, failure
	}

	if k.autoRotatePeriod, failure = r.data.duration("auto_rotate_period"); failure != nil {
		return nil, failure
	}

	if k.autoRotatePeriod != 0 && k.autoRotatePeriod < time.Hour {
		return nil, userError("auto rotate period must be 0 to disable or at least an hour")
	}

	v, err := generateVersion(kind, r.now)
	if err != nil {
		return nil, internalError("%v", err)
	}

	stored, _ := e.keys.LoadOrStore(name, k.withVersion(v))

	return stored, nil
}

// update replaces key name with what change makes of it.
func (e *transitEngine) update(
	name string,
	change func(*transitKey) (*transitKey, *apiError),
) (*transitKey, *apiError) {
	var failure *apiError

	updated, _ := e.keys.Compute(name, func(current *transitKey, loaded bool) (*transitKey, xsync.ComputeOp) {
		if !loaded {
			failure = userError("no existing key named %s could be found", name)

			return nil, xsync.CancelOp
		}

		next, err := change(current)
		if err != nil {
			failure = err

			return current, xsync.CancelOp
		}

		return next, xsync.UpdateOp
	})

	return updated, failure
}

func (e *transitEngine) configure(r *request, name string) (*reply, *apiError) {
	if failure := updateOnly(r); failure != nil {
		return nil, failure
	}

	k, failure := e.update(name, func(current *transitKey) (*transitKey, *apiError) {
		next := *current

		if r.data.has("min_decryption_version") {
			v, failure := r.data.integer("min_decryption_version", 0)
			if failure != nil {
				return nil, failure
			}

			if v < 0 {
				return nil, userError("min decryption version cannot be negative")
			}

			if v > next.latest {
				return nil, userError(
					"cannot set min decryption version of %d, latest key version is %d",
					v,
					next.latest,
				)
			}

			if v > 0 {
				next.minDecryption = v
			}
		}

		if r.data.has("min_encryption_version") {
			v, failure := r.data.integer("min_encryption_version", 0)
			if failure != nil {
				return nil, failure
			}

			if v < 0 {
				return nil, userError("min encryption version cannot be negative")
			}

			if v > next.latest {
				return nil, userError(
					"cannot set min encryption version of %d, latest key version is %d",
					v,
					next.latest,
				)
			}

			next.minEncryption = max(v, 0)
		}

		if next.minEncryption > 0 && next.minEncryption < next.minDecryption {
			return nil, userError("cannot set min encryption/decryption values; min encryption version of %d must be "+
				"greater than or equal to min decryption version of %d", next.minEncryption, next.minDecryption)
		}

		for key, target := range map[string]*bool{
			"deletion_allowed": &next.deletionAllowed, "exportable": &next.exportable,
			"allow_plaintext_backup": &next.allowPlaintextBackup,
		} {
			if !r.data.has(key) {
				continue
			}

			v, failure := r.data.boolean(key, false)
			if failure != nil {
				return nil, failure
			}

			// Exportability and plaintext backup are one-way: a false never
			// turns them off again.
			if key == "deletion_allowed" || v {
				*target = v
			}
		}

		if r.data.has("auto_rotate_period") {
			period, failure := r.data.duration("auto_rotate_period")
			if failure != nil {
				return nil, failure
			}

			if period != 0 && period < time.Hour {
				return nil, userError("auto rotate period must be 0 to disable or at least an hour")
			}

			next.autoRotatePeriod = period
		}

		return &next, nil
	})
	if failure != nil {
		return nil, failure
	}

	return &reply{data: k.info()}, nil
}

func (e *transitEngine) rotate(r *request, name string) (*reply, *apiError) {
	if failure := updateOnly(r); failure != nil {
		return nil, failure
	}

	k, failure := e.update(name, func(current *transitKey) (*transitKey, *apiError) {
		if current.imported && !current.allowRotation {
			return nil, internalError("imported key %s does not allow rotation within Vault", name)
		}

		v, err := generateVersion(current.kind, r.now)
		if err != nil {
			return nil, internalError("%v", err)
		}

		return current.withVersion(v), nil
	})
	if failure != nil {
		return nil, failure
	}

	return &reply{data: k.info()}, nil
}

func importHash(name string) (func() hash.Hash, *apiError) {
	switch strings.ToUpper(name) {
	case "SHA1":
		return sha1.New, nil
	case "SHA224":
		return sha256.New224, nil
	case "", "SHA256":
		return sha256.New, nil
	case "SHA384":
		return sha512.New384, nil
	case "SHA512":
		return sha512.New, nil
	default:
		return nil, userError("unknown hash function: %s", name)
	}
}

func (e *transitEngine) importKey(r *request, name string) (*reply, *apiError) {
	if failure := updateOnly(r); failure != nil {
		return nil, failure
	}

	if r.data.has("convergent_encryption") {
		return nil, internalError("import cannot be used on keys with convergent encryption enabled")
	}

	kindName, failure := r.data.text("type")
	if failure != nil {
		return nil, failure
	}

	if kindName == "" {
		kindName = string(aes256)
	}

	kind, failure := parseKeyType(strings.ToLower(kindName))
	if failure != nil {
		if failure.status == 400 {
			return nil, userError("unknown key type: %s", kindName)
		}

		return nil, failure
	}

	k := &transitKey{name: name, kind: kind, imported: true, minDecryption: 1, versions: map[int]*keyVersion{}}

	for key, target := range map[string]*bool{
		"derived": &k.derived, "exportable": &k.exportable, "allow_plaintext_backup": &k.allowPlaintextBackup,
		"allow_rotation": &k.allowRotation,
	} {
		if *target, failure = r.data.boolean(key, false); failure != nil {
			return nil, failure
		}
	}

	if k.autoRotatePeriod, failure = r.data.duration("auto_rotate_period"); failure != nil {
		return nil, failure
	}

	if k.autoRotatePeriod > 0 && !k.allowRotation {
		return nil, internalError("allow_rotation must be set to true if auto-rotation is enabled")
	}

	if _, ok := e.keys.Load(name); ok {
		return nil, internalError("the import path cannot be used with an existing key; use import-version to " +
			"rotate an existing imported key")
	}

	material, failure := e.unwrapImport(r.data, kind)
	if failure != nil {
		return nil, failure
	}

	v, err := importVersion(kind, material, r.now)
	if err != nil {
		return nil, internalError("%v", err)
	}

	if _, loaded := e.keys.LoadOrStore(name, k.withVersion(v)); loaded {
		return nil, internalError("the import path cannot be used with an existing key; use import-version to " +
			"rotate an existing imported key")
	}

	return &reply{}, nil
}

// unwrapImport opens an import's ciphertext: RSA-OAEP under the wrapping
// key, then AES key wrap with padding.
func (e *transitEngine) unwrapImport(data fields, kind keyType) ([]byte, *apiError) {
	encoded, failure := data.text("ciphertext")
	if failure != nil {
		return nil, failure
	}

	if encoded == "" {
		if kind.symmetric() {
			return nil, internalError("provided type does not support public_key import")
		}

		return nil, notImplemented("public key import")
	}

	hashName, failure := data.text("hash_function")
	if failure != nil {
		return nil, failure
	}

	newHash, failure := importHash(hashName)
	if failure != nil {
		return nil, failure
	}

	ciphertext, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, internalError("%v", err)
	}

	const sealedKeyBytes = 512
	if len(ciphertext) <= sealedKeyBytes {
		return nil, internalError("provided ciphertext is too short")
	}

	key, err := e.wrappingKey()
	if err != nil {
		return nil, internalError("%v", err)
	}

	ephemeral, err := rsa.DecryptOAEP(newHash(), rand.Reader, key, ciphertext[:sealedKeyBytes], []byte{})
	if err != nil {
		return nil, internalError("%v", err)
	}

	defer clear(ephemeral)

	if len(ephemeral) != 32 {
		return nil, internalError("expected ephemeral AES key to be 256-bit")
	}

	material, err := keywrap.Unwrap(ephemeral, ciphertext[sealedKeyBytes:])
	if err != nil {
		return nil, internalError("%v", err)
	}

	return material, nil
}

// base64Field decodes a base64 parameter as transit does.
func base64Field(data fields, key string) ([]byte, *apiError) {
	encoded, failure := data.text(key)
	if failure != nil || encoded == "" {
		return nil, failure
	}

	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, userError("%v", err)
	}

	return decoded, nil
}

func (e *transitEngine) encrypt(r *request, name string) (*reply, *apiError) {
	if failure := updateOnly(r); failure != nil {
		return nil, failure
	}

	if r.data.has("batch_input") {
		return nil, notImplemented("batch_input")
	}

	plaintext, failure := base64Field(r.data, "plaintext")
	if failure != nil {
		return nil, failure
	}

	context, failure := base64Field(r.data, "context")
	if failure != nil {
		return nil, failure
	}

	k, failure := e.create(r, name, true)
	if failure != nil {
		return nil, failure
	}

	return encryptReply(r, k, context, plaintext, nil)
}

func encryptReply(r *request, k *transitKey, context, plaintext []byte, extra map[string]any) (*reply, *apiError) {
	requested, failure := r.data.integer("key_version", 0)
	if failure != nil {
		return nil, failure
	}

	version, failure := k.encryptVersion(requested)
	if failure != nil {
		return nil, failure
	}

	ciphertext, failure := k.encrypt(version, context, plaintext)
	if failure != nil {
		return nil, failure
	}

	data := map[string]any{"ciphertext": ciphertext, "key_version": version}
	for key, value := range extra {
		data[key] = value
	}

	return &reply{data: data}, nil
}

func (e *transitEngine) decryptField(r *request, name string) (*transitKey, []byte, []byte, *apiError) {
	if failure := updateOnly(r); failure != nil {
		return nil, nil, nil, failure
	}

	if r.data.has("batch_input") {
		return nil, nil, nil, notImplemented("batch_input")
	}

	k, ok := e.keys.Load(name)
	if !ok {
		return nil, nil, nil, userError("encryption key not found")
	}

	context, failure := base64Field(r.data, "context")
	if failure != nil {
		return nil, nil, nil, failure
	}

	ciphertext, failure := r.data.text("ciphertext")
	if failure != nil {
		return nil, nil, nil, failure
	}

	plaintext, failure := k.decrypt(ciphertext, context)

	return k, context, plaintext, failure
}

func (e *transitEngine) decrypt(r *request, name string) (*reply, *apiError) {
	_, _, plaintext, failure := e.decryptField(r, name)
	if failure != nil {
		return nil, failure
	}

	return &reply{data: map[string]any{"plaintext": base64.StdEncoding.EncodeToString(plaintext)}}, nil
}

func (e *transitEngine) rewrap(r *request, name string) (*reply, *apiError) {
	k, context, plaintext, failure := e.decryptField(r, name)
	if failure != nil {
		return nil, failure
	}

	return encryptReply(r, k, context, plaintext, nil)
}

func (e *transitEngine) datakey(r *request, kind, name string) (*reply, *apiError) {
	if failure := updateOnly(r); failure != nil {
		return nil, failure
	}

	if kind != "plaintext" && kind != "wrapped" {
		return nil, userError("Invalid path, must be 'plaintext' or 'wrapped'")
	}

	k, ok := e.keys.Load(name)
	if !ok {
		return nil, userError("encryption key not found")
	}

	context, failure := base64Field(r.data, "context")
	if failure != nil {
		return nil, failure
	}

	bits, failure := r.data.integer("bits", 256)
	if failure != nil {
		return nil, failure
	}

	if bits != 128 && bits != 256 && bits != 512 {
		return nil, userError("invalid bit length")
	}

	key := randomBytes(bits / 8)

	var extra map[string]any
	if kind == "plaintext" {
		extra = map[string]any{"plaintext": base64.StdEncoding.EncodeToString(key)}
	}

	return encryptReply(r, k, context, key, extra)
}

var hashes = map[string]crypto.Hash{
	"sha1": crypto.SHA1, "sha2-224": crypto.SHA224, "sha2-256": crypto.SHA256, "sha2-384": crypto.SHA384,
	"sha2-512": crypto.SHA512, "sha3-224": crypto.SHA3_224, "sha3-256": crypto.SHA3_256,
	"sha3-384": crypto.SHA3_384, "sha3-512": crypto.SHA3_512,
}

// signing is a sign or verify request's common parameters.
type signing struct {
	key       *transitKey
	input     []byte
	hash      crypto.Hash
	prehashed bool
	algorithm string
	jws       bool
}

func (e *transitEngine) signingRequest(r *request, name, pathHash string) (*signing, *apiError) {
	if failure := updateOnly(r); failure != nil {
		return nil, failure
	}

	if r.data.has("batch_input") {
		return nil, notImplemented("batch_input")
	}

	k, ok := e.keys.Load(name)
	if !ok {
		return nil, userError("signing key not found")
	}

	if !k.kind.signs() {
		return nil, userError("key type %s does not support signing", k.kind)
	}

	s := &signing{key: k}

	hashName := pathHash
	if hashName == "" {
		var failure *apiError
		if hashName, failure = r.data.text("hash_algorithm"); failure != nil {
			return nil, failure
		}
	}

	if hashName == "" {
		hashName = "sha2-256"
	}

	if hashName != "none" {
		h, ok := hashes[hashName]
		if !ok {
			return nil, userError("invalid hash algorithm %q", hashName)
		}

		s.hash = h
	}

	var failure *apiError
	if s.input, failure = base64Field(r.data, "input"); failure != nil {
		return nil, failure
	}

	if s.prehashed, failure = r.data.boolean("prehashed", false); failure != nil {
		return nil, failure
	}

	if s.algorithm, failure = r.data.text("signature_algorithm"); failure != nil {
		return nil, failure
	}

	marshaling, failure := r.data.text("marshaling_algorithm")
	if failure != nil {
		return nil, failure
	}

	switch strings.ToLower(marshaling) {
	case "", "asn1":
	case "jws":
		s.jws = true
	default:
		return nil, userError("invalid marshaling type %q", marshaling)
	}

	return s, nil
}

// digest is what the key signs: the input itself for Ed25519, else its hash.
func (s *signing) digest() []byte {
	if s.key.kind == ed25519K || s.prehashed || s.hash == 0 {
		return s.input
	}

	h := s.hash.New()
	h.Write(s.input)

	return h.Sum(nil)
}

func (s *signing) pss() *rsa.PSSOptions {
	return &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: s.hash}
}

func (e *transitEngine) sign(r *request, name, pathHash string) (*reply, *apiError) {
	s, failure := e.signingRequest(r, name, pathHash)
	if failure != nil {
		return nil, failure
	}

	version, failure := r.data.integer("key_version", 0)
	if failure != nil {
		return nil, failure
	}

	switch {
	case version == 0:
		version = s.key.latest
	case version > s.key.latest:
		return nil, internalError("requested version for signing is higher than the latest key version")
	case s.key.minEncryption > 0 && version < s.key.minEncryption:
		return nil, internalError("requested version for signing is less than the minimum encryption key version")
	case version < s.key.minDecryption:
		return nil, internalError("no such key version")
	}

	v := s.key.versions[version]

	var (
		signature []byte
		err       error
	)

	switch {
	case v.ed25519 != nil:
		signature = ed25519.Sign(v.ed25519, s.input)
	case v.rsaKey != nil:
		switch s.algorithm {
		case "", "pss":
			signature, err = rsa.SignPSS(rand.Reader, v.rsaKey, s.hash, s.digest(), s.pss())
		case "pkcs1v15":
			signature, err = rsa.SignPKCS1v15(rand.Reader, v.rsaKey, s.hash, s.digest())
		default:
			return nil, internalError("unsupported rsa signature algorithm %s", s.algorithm)
		}
	case v.ecdsaKey != nil:
		signature, err = signECDSA(v.ecdsaKey, s.digest(), s.jws)
	}

	if err != nil {
		return nil, internalError("%v", err)
	}

	return &reply{data: map[string]any{
		"signature":   "vault:v" + strconv.Itoa(version) + ":" + base64.StdEncoding.EncodeToString(signature),
		"key_version": version,
	}}, nil
}

func signECDSA(key *ecdsa.PrivateKey, digest []byte, jws bool) ([]byte, error) {
	if !jws {
		return ecdsa.SignASN1(rand.Reader, key, digest)
	}

	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		return nil, err
	}

	size := (key.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	r.FillBytes(out[:size])
	s.FillBytes(out[size:])

	return out, nil
}

func (e *transitEngine) verify(r *request, name, pathHash string) (*reply, *apiError) {
	s, failure := e.signingRequest(r, name, pathHash)
	if failure != nil {
		return nil, failure
	}

	value, failure := r.data.text("signature")
	if failure != nil {
		return nil, failure
	}

	version, encoded, failure := s.key.parseVersioned(value)
	if failure != nil {
		return nil, failure
	}

	signature, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, userError("invalid base64 signature value")
	}

	v := s.key.versions[version]
	valid := false

	switch {
	case v.ed25519 != nil:
		valid = ed25519.Verify(ed25519.PublicKey(v.ed25519[ed25519.SeedSize:]), s.input, signature)
	case v.rsaKey != nil:
		switch s.algorithm {
		case "", "pss":
			valid = rsa.VerifyPSS(&v.rsaKey.PublicKey, s.hash, s.digest(), signature, s.pss()) == nil
		case "pkcs1v15":
			valid = rsa.VerifyPKCS1v15(&v.rsaKey.PublicKey, s.hash, s.digest(), signature) == nil
		default:
			return nil, internalError("unsupported rsa signature algorithm %s", s.algorithm)
		}
	case v.ecdsaKey != nil:
		valid = verifyECDSA(&v.ecdsaKey.PublicKey, s.digest(), signature, s.jws)
	}

	return &reply{data: map[string]any{"valid": valid}}, nil
}

func verifyECDSA(key *ecdsa.PublicKey, digest, signature []byte, jws bool) bool {
	if !jws {
		return ecdsa.VerifyASN1(key, digest, signature)
	}

	size := (key.Curve.Params().BitSize + 7) / 8
	if len(signature) != 2*size {
		return false
	}

	r, s := new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:])

	return ecdsa.Verify(key, digest, r, s)
}

func (e *transitEngine) export(r *request, kind, name, versionText string) (*reply, *apiError) {
	if r.op != opRead {
		return nil, errUnsupportedOperation
	}

	switch kind {
	case "encryption-key", "signing-key", "hmac-key", "public-key":
	default:
		return nil, userError("invalid export type: %s", kind)
	}

	k, ok := e.keys.Load(name)
	if !ok {
		return nil, errNotFound
	}

	if kind != "public-key" && !k.exportable {
		return nil, userError("private key material is not exportable")
	}

	switch {
	case kind == "encryption-key" && !k.kind.encrypts():
		return nil, userError("encryption not supported for the key")
	case kind == "signing-key" && !k.kind.signs():
		return nil, userError("signing not supported for the key")
	case kind == "public-key" && k.kind.symmetric():
		return nil, internalError("unsupported key type %q for export type %q", k.kind, kind)
	}

	versions := map[int]*keyVersion{}

	switch versionText {
	case "":
		for n, v := range k.versions {
			if n >= k.minDecryption {
				versions[n] = v
			}
		}
	case "latest":
		versions[k.latest] = k.versions[k.latest]
	default:
		n, err := strconv.Atoi(strings.TrimPrefix(versionText, "v"))
		v, ok := k.versions[n]

		if err != nil || !ok || n < k.minDecryption {
			return nil, userError("version does not exist or cannot be found")
		}

		versions[n] = v
	}

	keys := map[string]any{}

	for n, v := range versions {
		material, failure := exported(kind, v)
		if failure != nil {
			return nil, failure
		}

		keys[strconv.Itoa(n)] = material
	}

	return &reply{data: map[string]any{"name": name, "type": string(k.kind), "keys": keys}}, nil
}

func exported(kind string, v *keyVersion) (string, *apiError) {
	encode := func(blockType string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}))
	}

	switch {
	case kind == "hmac-key":
		return base64.StdEncoding.EncodeToString(v.hmacKey), nil
	case kind == "public-key":
		return v.publicPEM, nil
	case v.secret != nil:
		return base64.StdEncoding.EncodeToString(v.secret), nil
	case v.ed25519 != nil:
		return base64.StdEncoding.EncodeToString(v.ed25519), nil
	case v.rsaKey != nil:
		return encode("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(v.rsaKey)), nil
	default:
		der, err := x509.MarshalECPrivateKey(v.ecdsaKey)
		if err != nil {
			return "", internalError("%v", err)
		}

		return strings.TrimSpace(encode("EC PRIVATE KEY", der)), nil
	}
}
