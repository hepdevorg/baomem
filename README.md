# baomem

An in-process test double of [OpenBao](https://openbao.org) 2.7.3 for Go tests. `baomem.New(t)`
starts an HTTP server on a loopback port that answers the OpenBao API, with OpenBao's status codes
and error messages, for what most services use OpenBao for: transit keys, AppRole logins with
response-wrapped secret IDs, tokens, ACL policies and namespaces. It needs no Docker, no network and
no `bao` binary, starts in milliseconds and keeps everything in memory.

```go
import "github.com/hepdevorg/baomem"

func TestEvidenceKeys(t *testing.T) {
	bao := baomem.New(t) // stopped when the test ends

	// bao.URL is the address (BAO_ADDR) and bao.RootToken the root token, as
	// `bao server -dev -dev-root-token-id=...` gives them. Configure it over
	// the API as an operator would: mounts, policies, AppRoles, keys.
	client := yourOpenBaoClient(bao.URL, bao.RootToken)
	// ...

	// Expire tokens, secret IDs and wrapping tokens without waiting.
	bao.Advance(2 * time.Hour)
}
```

`baomem.Start()` starts one outside a test; `Close` stops it. `WithRootToken` sets the root
token's ID.

## Fidelity

The [`contract`](contract) package is the behavior baomem promises: 46 cases, each a sequence of
API calls with the exact statuses, error messages and response fields OpenBao 2.7.3 answers. The
same suite runs against baomem in `make test` and against a real `bao server -dev` 2.7.3 in
`make contract`, and both must pass. Every case was written against the real server first.

Anything outside the contract follows OpenBao's documentation and source, but is not proven: a
client that depends on such behavior should add a contract case (see [AGENTS.md](AGENTS.md)).

The contract runs against any OpenBao-compatible server:

```go
contract.Run(t, func(t testing.TB) contract.Target {
	return contract.Target{Address: addr, RootToken: root, Advance: wait}
})
```

## What it implements

- **Namespaces**: create, read, list and delete, nested; resolution from `X-Vault-Namespace` and
  from leading path segments; namespace-scoped tokens (IDs ending in `.<namespace ID>`), policies
  and mounts.
- **Tokens**: `auth/token/create` and `create-orphan`, `lookup`, `lookup-self`, `lookup-accessor`,
  `renew`, `renew-self`, `revoke`, `revoke-self`, `revoke-accessor`; TTL, explicit max TTL,
  period, use counts (a denied request spends a use, as in OpenBao), child policies within the
  parent's, revocation of children, the default policy.
- **ACL policies**: parsed with the HCL fork OpenBao uses, so malformed policies fail with the same
  messages; exact, glob and `+` paths ranked by OpenBao's priority rules; `deny`; merging across
  policies; `allowed_parameters`, `denied_parameters` and `required_parameters` with OpenBao's
  value matching (a JSON number never equals an HCL number); `min_wrapping_ttl` and
  `max_wrapping_ttl`; `sudo` on `sys/auth/*` and `sys/audit`; create versus update by existence
  (transit `encrypt`, AppRole roles).
- **AppRole**: roles with their `token_*` and `secret_id_*` settings, `role-id`, `secret-id` (use
  counts, TTL, `cidr_list`, metadata), lookup and destroy by secret ID or accessor, login with
  CIDR checks.
- **Response wrapping**: `X-Vault-Wrap-TTL` on any response; `sys/wrapping/wrap`, `unwrap` (header
  or body token) and `lookup`; single use, expiry, and a wrapping token spent by any use.
- **Transit**: key types `aes128-gcm96`, `aes256-gcm96`, `ed25519`, `ecdsa-p256`, `ecdsa-p384`,
  `ecdsa-p521`, `rsa-2048`, `rsa-3072`, `rsa-4096`; derived symmetric keys (HKDF-SHA256 over the
  context); `encrypt` (creating the key if missing), `decrypt`, `rewrap`, `datakey/plaintext` and
  `datakey/wrapped`; `sign` and `verify` with the hash in the path or `hash_algorithm`, PSS or
  PKCS #1 v1.5, ASN.1 or JWS ECDSA, pinned `key_version`; `rotate`; `config`
  (`min_decryption_version`, `min_encryption_version`, `deletion_allowed`, one-way `exportable`
  and `allow_plaintext_backup`); delete; list; `export` of exportable keys and of public keys;
  bring-your-own-key `wrapping_key` and `import` (RSA-OAEP, then AES key wrap with padding).
- **System**: `sys/health`, `sys/seal-status`, `sys/mounts` and `sys/auth` (enable, disable,
  list), `sys/policies/acl`, `sys/namespaces`, `sys/audit`.

## What it does not implement

Requests for these answer `501` with `baomem: ... is not implemented` where OpenBao would serve
them, or the OpenBao error for an unknown path:

- Secrets engines other than transit (KV, PKI, SSH, TOTP, database and the rest), including the
  `secret/` KV mount `bao server -dev` adds, and the cubbyhole and identity APIs.
- Auth methods other than tokens and AppRole; batch tokens; token roles.
- In transit: ChaCha20 and XChaCha20, HMAC keys and the `hmac`, `random` and `hash` endpoints,
  ML-DSA, managed keys, convergent encryption, derived Ed25519 keys, `batch_input`,
  `import_version`, public-key import, backup and restore, trim, and auto-rotation (the period is
  stored, never acted on). OpenBao keeps one import wrapping key per mount; baomem shares one
  RSA-4096 key per process, generated on first use.
- In policies: identity templating (templated paths never match, as for a token without an
  entity), control groups, MFA and pagination limits (parsed, not enforced), the old `sys/policy`
  API and password policies.
- Audit devices (`sys/audit` lists none), `sys/capabilities*`, `sys/leases/*`, `sys/tools/*`,
  sealing, HA, replication, Raft, plugins, quotas and TLS: baomem serves plain HTTP on
  127.0.0.1.
- Deleting a namespace is immediate; OpenBao answers the same `in-progress` status and finishes
  asynchronously.
- Parameter type errors carry OpenBao-like, not identical, messages, and unrecognized parameters
  produce no warnings.

Ciphertexts, signatures and tokens are never portable between baomem and OpenBao: each holds its
own keys.

## Development

| Command | What it runs | Needs |
|---|---|---|
| `make fast` | format check, strict lint, the contract against baomem and unit tests (about 3 s warm) | Go |
| `make race` | the tests under the race detector | Go |
| `make contract` | the contract against a real `bao server -dev` 2.7.3 | the pinned release, which `make bao` fetches once and checks against its SHA-256 |
| `make gate` | `fast`, `race` and `contract`: the merge evidence | |

CI (`.github/workflows/ci.yml`, GitHub-hosted Linux and macOS runners) runs `make gate` on every
pull request and every push to `main`.

The contract tier starts the `bao` binary as a child process on a loopback port with a clean
environment; it uses no Docker. Scratch files go under `~/.cache/baomem/tmp` unless `TMPDIR` is
set.

## License

MIT, except [`defaultpolicy.hcl`](defaultpolicy.hcl): OpenBao's default policy, which baomem
serves as every namespace's default policy, under the Mozilla Public License 2.0 as in OpenBao.
