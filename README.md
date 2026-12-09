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

### Capabilities of OpenBao 2.7.3 and baomem's support

The list of capabilities comes from OpenBao 2.7.3 itself: its builtin plugins (`bao plugin list
auth|secret|database` on a `bao server -dev` 2.7.3) and the paths its API serves
(`sys/internal/specs/openapi`, with transit and AppRole mounted), grouped as the
[API docs](https://openbao.org/api-docs/) group them.

- **Supported**: implemented, and every behavior the row names is checked by the contract case
  cited, which passes against both the real server and baomem.
- **Partial**: implemented in part, or implemented without a contract case; the notes say which.
- **Not implemented → 501**: baomem answers `501` with `baomem: <path> is not implemented` (or,
  for an engine or method, when enabling it), never an imitation of OpenBao's answer;
  `TestUnimplementedAnswers501` checks one request per row.

Contract cases are named by their file in [`contract/`](contract) and their title.

| Area | Capability | baomem | Notes |
|---|---|---|---|
| Server | Health (`sys/health`, GET and HEAD, refused in namespaces) | Supported | `system.go`: "health answers unauthenticated at the root only" |
| Server | Seal status (`sys/seal-status`) | Supported | Same case. Always initialized and unsealed, storage `inmem` |
| Server | Init, seal, unseal, rekey, generate root, rotate keyring/root/recovery, step-down, leader, HA status | Not implemented → 501 | baomem is never sealed and has no cluster |
| Server | Raft and storage, replication, remount, raw storage | Not implemented → 501 | State is memory only |
| Server | Version history, host info, in-flight requests, key status | Not implemented → 501 | |
| Server | Metrics, pprof, monitor, loggers | Not implemented → 501 | |
| Server | CORS, UI headers, auditing request headers, config reload and state | Not implemented → 501 | `sys/config/*` |
| Server | Rate-limit quotas, locked users | Not implemented → 501 | |
| Server | Plugin catalog and reload | Not implemented → 501 | |
| Server | OpenAPI spec, UI internals, usage counters, router inspection | Not implemented → 501 | `sys/internal/*` |
| Server | Tools: hash, random | Not implemented → 501 | `sys/tools/*` |
| Server | Workflows, external keys, control groups, MFA validation, decode-token | Not implemented → 501 | |
| Server | TLS listener | Not implemented | Plain HTTP on 127.0.0.1 only |
| Server | Request errors: unknown mount (404), unknown path in a mount (404), wrong method (405), body that is not JSON (400) | Supported | `system.go`: "unknown routes", "a body that is not JSON is refused" (status only) |
| Mounts | Enable, list and disable secrets engines (`sys/mounts`) | Supported | `system.go`: "secrets engines mount, list and unmount": transit only, nested paths, path conflicts, unknown and unmountable types |
| Mounts | Enable, list and disable auth methods (`sys/auth`, sudo) | Supported | `system.go`: "enabling an auth method needs sudo", "secrets engines mount, list and unmount": AppRole only |
| Mounts | Tune (`sys/mounts/:path/tune`, `sys/auth/:path/tune`), mount options and lease TTLs | Not implemented → 501 | Mount config always reads as zero TTLs |
| Audit | List audit devices (`sys/audit`, sudo) | Partial | Lists none; no contract case |
| Audit | Enable and disable devices, `sys/audit-hash` | Not implemented → 501 | OpenBao itself only enables devices from its configuration |
| Namespaces | Create (idempotent), read, list, nested, `custom_metadata` | Supported | `namespaces.go`: "namespaces nest and resolve from the header and the path" |
| Namespaces | Resolution from `X-Vault-Namespace` (with or without slashes) and leading path segments; unknown namespace 404 | Supported | Same case |
| Namespaces | Namespace-scoped tokens (`.<id>` suffix), policies and mounts; a token acts in its namespace and below only | Supported | `namespaces.go`: "a token acts in its namespace and below, never above" |
| Namespaces | Delete | Partial | Refusal with children: `namespaces.go`: "a namespace with children is not deleted". Deletion itself is immediate (OpenBao answers `in-progress` and finishes asynchronously); no contract case |
| Namespaces | API lock and unlock, namespace seal, unseal, seal status, delete-sealed | Not implemented → 501 | |
| Policies | ACL policies: write, read, list, delete; `root` and `default` protected | Supported | `policies.go`: "policies are written, read, listed and deleted" |
| Policies | HCL parsing and its error messages | Supported | `policies.go`: "malformed policies are refused" (same HCL fork as OpenBao) |
| Policies | JSON policy syntax | Partial | Parsed as OpenBao parses it; no contract case |
| Policies | Exact, glob (`*`) and segment (`+`) paths ranked by OpenBao's priority rules | Supported | `policies.go`: "the most specific path rule decides" |
| Policies | `deny`, and merging of several policies | Supported | `policies.go`: "deny in one policy beats a grant in another", "the most specific path rule decides" |
| Policies | `create` versus `update` by existence (transit `encrypt`, AppRole roles; transit keys and policies are updates) | Supported | `policies.go`: "create and update are told apart by existence" |
| Policies | `allowed_parameters`, `denied_parameters` (values, globs, `*`, case-insensitive names) | Supported | `policies.go`: "allowed and denied parameters" |
| Policies | `required_parameters`, `expiration` | Partial | Implemented as OpenBao does; no contract case |
| Policies | `min_wrapping_ttl`, `max_wrapping_ttl` | Supported | `wrapping.go`: "hepa's operator policy issues secret IDs only wrapped" |
| Policies | `sudo` | Supported | `system.go`: "enabling an auth method needs sudo". baomem requires it on `sys/auth/*` and `sys/audit` only, the sudo paths it serves |
| Policies | The default policy | Supported | `policies.go`: "the default policy lets a token look itself up and unwrap" |
| Policies | Identity templating (`{{identity...}}`) | Not implemented | Templated paths never match, as for a token without an entity |
| Policies | Control groups, MFA methods, pagination limits, list/scan response filters | Not implemented | Accepted in policy text, never enforced |
| Policies | `patch` and `scan` operations | Not implemented | No endpoint baomem serves takes them; HTTP `PATCH` answers 405 |
| Policies | Detailed policy listing, password policies, the old `sys/policy` API, `sys/capabilities*` | Not implemented → 501 | |
| Tokens | Create with policies, TTL, `meta`, `display_name`, `num_uses` | Supported | `tokens.go`: "a created token looks itself up and renews" |
| Tokens | Child policies must be a subset of the parent's; revoking a token revokes its children | Supported | `tokens.go`: "a token revokes itself and its children" |
| Tokens | Orphans (`create-orphan`, `no_parent`), `renewable=false` | Partial | No contract case |
| Tokens | `lookup-self`, `lookup`, `lookup-accessor` | Supported | `tokens.go`: "a created token looks itself up and renews", "the root token looks up other tokens by token and accessor" |
| Tokens | `renew-self` with `increment` | Supported | `tokens.go`: "a created token looks itself up and renews" |
| Tokens | `renew` of another token | Partial | No contract case |
| Tokens | `revoke-self`, `revoke-accessor` | Supported | `tokens.go`: "a token revokes itself and its children", "the root token looks up other tokens by token and accessor" |
| Tokens | `revoke` of another token | Partial | No contract case |
| Tokens | TTL expiry | Supported | `tokens.go`: "a token expires at the end of its TTL" |
| Tokens | Periodic tokens, explicit max TTL, capping warning | Supported | `tokens.go`: "a periodic token renews up to its explicit max TTL" |
| Tokens | Use counts, a denied request spending a use | Supported | `tokens.go`: "a token with uses is revoked by its last use, a denied use included" |
| Tokens | Bound CIDRs (from AppRole `token_bound_cidrs`) | Supported | `approle.go`: "CIDR bindings refuse other addresses" |
| Tokens | Missing, unknown or expired token: 403 `permission denied` | Supported | `system.go`: "unknown routes"; `tokens.go`: "a token expires at the end of its TTL" |
| Tokens | `Authorization: Bearer` instead of `X-Vault-Token` | Partial | No contract case |
| Tokens | Batch tokens | Not implemented → 501 | `type=batch` on create, `token_type=batch` on a role |
| Tokens | Token roles, `create/:role`, accessor listing, `renew-accessor`, `revoke-orphan`, tidy | Not implemented → 501 | |
| AppRole | Roles: write (comma lists or arrays, durations), read, list, delete | Supported | `approle.go`: "a role is configured as hepa's configure script does", "deleting a role ends its secret IDs" |
| AppRole | `role-id` read | Supported | `approle.go`: "a role is configured as hepa's configure script does" |
| AppRole | Custom `role_id`, `bind_secret_id=false`, `local_secret_ids` | Partial | No contract case; `local_secret_ids` is stored only |
| AppRole | Secret IDs: `num_uses`, `ttl` and the role's defaults | Supported | `approle.go`: "a secret ID logs in until its uses run out", "a secret ID expires at the end of its TTL" |
| AppRole | Secret IDs: `cidr_list` | Supported | `approle.go`: "CIDR bindings refuse other addresses" |
| AppRole | Secret IDs: `metadata`, `token_bound_cidrs` | Partial | No contract case |
| AppRole | Secret ID list, accessor lookup and destroy | Supported | `approle.go`: "a secret ID is revoked by its accessor" |
| AppRole | Secret ID lookup and destroy by secret ID | Partial | No contract case |
| AppRole | Login: token shape, policies, period, explicit max TTL, stable entity ID, display name, error answers | Supported | `approle.go`: "a secret ID logs in until its uses run out", "logins with wrong or missing credentials" |
| AppRole | `secret_id_bound_cidrs`, `token_bound_cidrs` | Supported | `approle.go`: "CIDR bindings refuse other addresses" |
| AppRole | Per-field role endpoints (`role/:name/policies`, `.../period`, ...), `custom-secret-id`, `tidy/secret-id` | Not implemented → 501 | Write the role itself instead |
| Response wrapping | `X-Vault-Wrap-TTL` on any response, wrapped secret IDs and logins, `wrapped_accessor` | Supported | `wrapping.go`: "a wrapped secret ID unwraps once", "a wrapped login unwraps to its token" |
| Response wrapping | Header parsing: durations, seconds, `0`, errors | Supported | `wrapping.go`: "the wrap TTL header" |
| Response wrapping | `unwrap` with the header token or a body token; single use; expiry | Supported | `wrapping.go`: "a wrapped secret ID unwraps once", "a wrapping token unwraps through the body too and expires" |
| Response wrapping | `lookup` (unauthenticated), `wrap` | Supported | Same cases |
| Response wrapping | A wrapping token serves only unwrapping, and any use spends it | Supported | `wrapping.go`: "a wrapping token is good for unwrapping only, and any use spends it" |
| Response wrapping | `rewrap` | Not implemented → 501 | |
| Transit | Keys: create, read, list | Supported | `transit.go`: "a derived key wraps data keys per context", "keys are kept unless deletion is allowed" |
| Transit | Delete only with `deletion_allowed` | Supported | `transit.go`: "keys are kept unless deletion is allowed" |
| Transit | Key type `aes256-gcm96` | Supported | `transit.go`: "a derived key wraps data keys per context", "encrypt, decrypt and malformed ciphertexts" |
| Transit | Key type `aes128-gcm96` | Partial | No contract case |
| Transit | Key type `ed25519` | Supported | `signing.go`: "ed25519 keys sign with a pinned version" |
| Transit | Key type `ecdsa-p256` | Supported | `signing.go`: "ECDSA keys sign in ASN.1" |
| Transit | Key types `ecdsa-p384`, `ecdsa-p521` | Partial | No contract case |
| Transit | Key type `rsa-2048` | Supported | `signing.go`: "RSA keys sign PKCS #1 v1.5 and PSS" |
| Transit | Key types `rsa-3072`, `rsa-4096` | Partial | No contract case |
| Transit | Key types `chacha20-poly1305`, `xchacha20-poly1305`, `hmac`, `managed_key`, `mldsa-44`, `mldsa-65`, `mldsa-87` | Not implemented → 501 | |
| Transit | Derived keys (HKDF-SHA256 over the context) | Supported | `transit.go`: "a derived key wraps data keys per context" |
| Transit | Convergent encryption, derived Ed25519 keys | Not implemented → 501 | |
| Transit | `encrypt` (creating the key when missing), `decrypt`, ciphertext errors | Supported | `transit.go`: "encrypt, decrypt and malformed ciphertexts" |
| Transit | RSA encryption and decryption (OAEP) | Partial | No contract case |
| Transit | `datakey/plaintext`, `datakey/wrapped`, `bits` | Supported | `transit.go`: "a derived key wraps data keys per context" |
| Transit | `rewrap` | Supported | `transit.go`: "rotation, minimum versions and rewrap" |
| Transit | `rotate`, pinned `key_version` on encrypt | Supported | `transit.go`: "rotation, minimum versions and rewrap" |
| Transit | `min_decryption_version`, `min_encryption_version` | Supported | `transit.go`: "rotation, minimum versions and rewrap"; `signing.go`: "ed25519 keys sign with a pinned version" |
| Transit | `config`: `deletion_allowed`, one-way `exportable` | Supported | `transit.go`: "keys are kept unless deletion is allowed", "key material is exported only when exportable" |
| Transit | `config`: `allow_plaintext_backup` | Partial | Stored one-way; there is no backup endpoint |
| Transit | `auto_rotate_period` | Partial | Validated and stored, never acted on |
| Transit | `sign` and `verify`: Ed25519, pinned `key_version` | Supported | `signing.go`: "ed25519 keys sign with a pinned version" |
| Transit | `sign` and `verify`: RSA PSS and PKCS #1 v1.5, hash in the path or `hash_algorithm`, unknown hashes and algorithms | Supported | `signing.go`: "RSA keys sign PKCS #1 v1.5 and PSS" |
| Transit | `sign`: ECDSA ASN.1 | Supported | `signing.go`: "ECDSA keys sign in ASN.1" |
| Transit | `sign` and `verify`: ECDSA JWS marshaling, `prehashed`, SHA-3 hashes | Partial | No contract case |
| Transit | Keys that cannot sign, keys that do not exist | Supported | `signing.go`: "keys that cannot sign, and keys that do not exist" |
| Transit | `export`: `encryption-key`, `public-key`, refusals of keys that are not exportable or do not support the type | Supported | `transit.go`: "key material is exported only when exportable"; `signing.go`: "RSA keys sign PKCS #1 v1.5 and PSS" |
| Transit | `export`: `signing-key` of an exportable key, `hmac-key`, a single version | Partial | No contract case |
| Transit | `wrapping_key` | Supported | `import.go`: "an RSA key imports as hepa imports the GitHub App key". baomem shares one RSA-4096 key per process; OpenBao keeps one per mount |
| Transit | BYOK `import` of RSA, Ed25519 and AES keys, `allow_rotation`, refusals | Supported | `import.go`: all three cases |
| Transit | Public-key import, `import_version` | Not implemented → 501 | |
| Transit | `batch_input` on encrypt, decrypt, rewrap, sign, verify | Not implemented → 501 | |
| Transit | `hmac`, `hash`, `random` | Not implemented → 501 | |
| Transit | `backup`, `restore`, `trim`, `cache-config`, `config/keys`, `derive-key`, `byok-export`, CSR and certificates, soft delete and restore | Not implemented → 501 | |
| Auth methods | Token | Supported | See Tokens |
| Auth methods | AppRole | Supported | See AppRole |
| Auth methods | `userpass`, `cert`, `jwt`, `oidc`, `kubernetes` | Not implemented → 501 | On enabling |
| Secrets engines | Transit | Supported | See Transit |
| Secrets engines | `kv` (v1 and v2, including the `secret/` mount `bao server -dev` adds), `pki`, `ssh`, `totp`, `kubernetes`, `rabbitmq` | Not implemented → 501 | On enabling |
| Secrets engines | `database` with its plugins (`cassandra`, `influxdb`, `mysql`, `mysql-aurora`, `mysql-legacy`, `mysql-rds`, `postgresql`, `redis`, `valkey`) | Not implemented → 501 | On enabling |
| Secrets engines | Cubbyhole | Not implemented → 501 | Every `cubbyhole/*` path |
| Identity | Entities, aliases, groups, group aliases, lookups, OIDC provider, identity tokens, login MFA | Not implemented → 501 | Every `identity/*` path. AppRole tokens still carry a stable `entity_id` per role |

Two consequences apply everywhere: ciphertexts, signatures and tokens never carry over between
baomem and OpenBao (each holds its own keys), and parameter type errors carry OpenBao-like, not
identical, messages, with no warnings for unrecognized parameters.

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
