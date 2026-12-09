# baomem

An in-process OpenBao 2.7.3 test double for Go, held to the real server by a shared contract suite.

[![CI status of the main branch](https://img.shields.io/github/actions/workflow/status/hepdevorg/baomem/ci.yml?branch=main&label=CI)](https://github.com/hepdevorg/baomem/actions/workflows/ci.yml)
[![Go package reference on pkg.go.dev](https://pkg.go.dev/badge/github.com/hepdevorg/baomem.svg)](https://pkg.go.dev/github.com/hepdevorg/baomem)
[![Latest release](https://img.shields.io/github/v/release/hepdevorg/baomem)](https://github.com/hepdevorg/baomem/releases/latest)
[![Go version from go.mod](https://img.shields.io/github/go-mod/go-version/hepdevorg/baomem)](https://github.com/hepdevorg/baomem/blob/main/go.mod)
[![License: MIT](https://img.shields.io/github/license/hepdevorg/baomem)](https://github.com/hepdevorg/baomem/blob/main/LICENSE)
[![OpenBao 2.7.3 contract suite: passing in CI](https://img.shields.io/badge/OpenBao_2.7.3_contract-passing-brightgreen)](#contract-suite)

## Why

Tests of a service that keeps its keys in OpenBao either start a container, which is slow and needs
Docker, or mock the client, which proves nothing about OpenBao. baomem answers the OpenBao HTTP API
from memory inside the test process, and a contract suite that also runs against a real
`bao server -dev` keeps its answers honest.

## Install

```sh
go get github.com/hepdevorg/baomem@latest
```

## Quick start

```go
func TestQuickStart(t *testing.T) {
	bao := baomem.New(t) // stopped when the test ends

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, bao.URL+"/v1/sys/mounts/transit",
		strings.NewReader(`{"type":"transit"}`))
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("X-Vault-Token", bao.RootToken)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}

	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}

	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("enable transit: %d", response.StatusCode)
	}
}
```

`bao.URL` is the address (`BAO_ADDR`) and `bao.RootToken` the root token, as
`bao server -dev -dev-root-token-id=...` gives them: point the OpenBao client under test at them and
configure the double through the API as an operator configures OpenBao. `bao.Advance(d)` moves its
clock; `baomem.Start()` and `Close` run one outside a test. The
[`baomem-testing`](skills/baomem-testing/SKILL.md) skill walks through policies, AppRole and transit.

## Features at a glance

- Namespaces, tokens, ACL policies (parsed with OpenBao's own HCL fork), AppRole and response
  wrapping, with OpenBao's status codes and error messages.
- Transit: AES-GCM, Ed25519, ECDSA and RSA keys; derived keys; data keys; sign and verify;
  rotation and minimum versions; export; bring-your-own-key import.
- A fresh, isolated server per test that starts in milliseconds; no Docker, no network, no `bao`
  binary.
- A movable clock, so TTLs expire without waiting.
- `501 Not Implemented` for every OpenBao path it does not serve, never an imitation.

## Fidelity

baomem promises what the [contract suite](#contract-suite) checks, and each case was written against
the real server first. The table below maps every OpenBao 2.7.3 capability to that promise.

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
- **Not implemented** (no 501): a setting accepted and ignored, or a transport baomem lacks; the
  notes say which.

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
| Mounts | Enable, list and disable auth methods (`sys/auth`, sudo); disabling one revokes its tokens | Supported | `system.go`: "enabling an auth method needs sudo", "secrets engines mount, list and unmount", "disabling an auth method revokes its tokens": AppRole only |
| Mounts | Tune (`sys/mounts/:path/tune`, `sys/auth/:path/tune`), mount options and lease TTLs | Not implemented → 501 | Mount config always reads as zero TTLs |
| Audit | List audit devices (`sys/audit`, sudo) | Partial | Lists none; no contract case |
| Audit | Enable and disable devices, `sys/audit-hash` | Not implemented → 501 | OpenBao itself only enables devices from its configuration |
| Namespaces | Create (idempotent), read, list, nested, `custom_metadata`; name rules (reserved names, spaces, wildcards); never over a mount, and no mount over one | Supported | `namespaces.go`: "namespaces nest and resolve from the header and the path", "namespace names are checked and never shadow a path" |
| Namespaces | Resolution from `X-Vault-Namespace` (with or without slashes) and leading path segments; unknown namespace 404 | Supported | Same case |
| Namespaces | Namespace-scoped tokens (`.<id>` suffix), policies, mounts and accessors; a token acts in its namespace and below only | Supported | `namespaces.go`: "a token acts in its namespace and below, never above"; `tokens.go`: "accessors are confined to their namespace"; `differential_test.go`: "lookup-accessor of a deleted namespace's token" |
| Namespaces | Delete | Partial | Refusal with children: `namespaces.go`: "a namespace with children is not deleted". Deletion itself is immediate (OpenBao answers `in-progress` and finishes asynchronously) and revokes the namespace's tokens: `differential_test.go`: "lookup-accessor of a deleted namespace's token" |
| Namespaces | API lock and unlock, namespace seal, unseal, seal status, delete-sealed | Not implemented → 501 | |
| Policies | ACL policies: write, read, list, delete; `root` and `default` protected | Supported | `policies.go`: "policies are written, read, listed and deleted" |
| Policies | HCL parsing and its error messages | Supported | `policies.go`: "malformed policies are refused" (same HCL fork as OpenBao) |
| Policies | JSON policy syntax | Partial | Parsed as OpenBao parses it; no contract case |
| Policies | Exact, glob (`*`) and segment (`+`) paths ranked by OpenBao's priority rules | Supported | `policies.go`: "the most specific path rule decides" |
| Policies | `deny`, and merging of several policies | Supported | `policies.go`: "deny in one policy beats a grant in another", "the most specific path rule decides" |
| Policies | `create` versus `update` by existence (transit `encrypt`, AppRole roles; transit keys and policies are updates) | Supported | `policies.go`: "create and update are told apart by existence" |
| Policies | `allowed_parameters`, `denied_parameters` (values, globs, `*`, case-insensitive names) | Supported | `policies.go`: "allowed and denied parameters" |
| Policies | `expiration`, evaluated at each request | Supported | `policies.go`: "a path rule stops at its expiration" |
| Policies | `required_parameters` | Partial | Implemented as OpenBao does; no contract case |
| Policies | `min_wrapping_ttl`, `max_wrapping_ttl` | Supported | `wrapping.go`: "hepa's operator policy issues secret IDs only wrapped" |
| Policies | `sudo` | Supported | `system.go`: "enabling an auth method needs sudo". baomem requires it on `sys/auth/*` and `sys/audit` only, the sudo paths it serves |
| Policies | The default policy | Supported | `policies.go`: "the default policy lets a token look itself up and unwrap" |
| Policies | Identity templating (`{{identity...}}`) | Not implemented | baomem never matches a templated path. OpenBao matches it against the token's entity, which AppRole tokens have, so such a rule can grant access in OpenBao that baomem refuses |
| Policies | Control groups, MFA methods, pagination limits, list/scan response filters | Not implemented | Accepted in policy text, never enforced |
| Policies | `patch` and `scan` operations | Not implemented | No endpoint baomem serves takes them; HTTP `PATCH` answers 405 |
| Policies | Detailed policy listing, password policies, the old `sys/policy` API, `sys/capabilities*` | Not implemented → 501 | |
| Tokens | Create with policies, TTL, `meta`, `display_name`, `num_uses` | Supported | `tokens.go`: "a created token looks itself up and renews" |
| Tokens | Child policies: a subset of the parent's unless the creator has sudo; `default` only as the parent has it; children inherit the parent's entity and bound CIDRs; revoking a token revokes its children | Supported | `tokens.go`: "a token revokes itself and its children", "a child token inherits its parent's bound CIDRs, entity and default policy", "only root or sudo creates orphans, periodic tokens, custom IDs and tokens in child namespaces" |
| Tokens | Root or sudo only: orphans (`no_parent`), periodic tokens, custom IDs (root namespace only), tokens in a child namespace; no child of a restricted-use token; no root token from a parent namespace; negative lifetimes refused | Supported | `tokens.go`: "only root or sudo creates orphans, periodic tokens, custom IDs and tokens in child namespaces", "negative token lifetimes and uses are refused" |
| Tokens | `create-orphan`, `renewable=false` | Partial | No contract case |
| Tokens | `lookup-self`, `lookup`, `lookup-accessor` | Supported | `tokens.go`: "a created token looks itself up and renews", "the root token looks up other tokens by token and accessor" |
| Tokens | `renew-self` with `increment` | Supported | `tokens.go`: "a created token looks itself up and renews" |
| Tokens | `renew` of another token | Partial | No contract case |
| Tokens | `revoke-self`, `revoke-accessor` | Supported | `tokens.go`: "a token revokes itself and its children", "the root token looks up other tokens by token and accessor", "accessors are confined to their namespace" |
| Tokens | `revoke` of another token | Partial | No contract case |
| Tokens | TTL expiry | Supported | `tokens.go`: "a token expires at the end of its TTL" |
| Tokens | Periodic tokens, explicit max TTL, capping warning | Supported | `tokens.go`: "a periodic token renews up to its explicit max TTL" |
| Tokens | Use counts, a denied request spending a use; a token on its last use creates no tokens and does not renew | Supported | `tokens.go`: "a token with uses is revoked by its last use, a denied use included"; `differential_test.go`: "child of a token on its last use", "orphan of a token on its last use", "renew-self on the last use" |
| Tokens | Bound CIDRs: from the AppRole role, replaced by the secret ID's, inherited by children | Supported | `approle.go`: "CIDR bindings refuse other addresses", "a secret ID's CIDRs lie within the role's and replace them"; `tokens.go`: "a child token inherits its parent's bound CIDRs, entity and default policy" |
| Tokens | Missing, unknown or expired token: 403 `permission denied` | Supported | `system.go`: "unknown routes"; `tokens.go`: "a token expires at the end of its TTL" |
| Tokens | `Authorization: Bearer` instead of `X-Vault-Token` | Partial | No contract case |
| Tokens | Batch tokens | Not implemented → 501 | `type=batch` on create, `token_type=batch` on a role |
| Tokens | Token roles, `create/:role`, accessor listing, `renew-accessor`, `revoke-orphan`, tidy | Not implemented → 501 | |
| AppRole | Roles: write (comma lists or arrays, durations), read, list, delete | Supported | `approle.go`: "a role is configured as hepa's configure script does", "deleting a role ends its secret IDs" |
| AppRole | `role-id` read | Supported | `approle.go`: "a role is configured as hepa's configure script does" |
| AppRole | Custom `role_id`, `bind_secret_id=false`, `local_secret_ids` | Partial | No contract case; `local_secret_ids` is stored only |
| AppRole | Secret IDs: `num_uses`, `ttl` and the role's defaults | Supported | `approle.go`: "a secret ID logs in until its uses run out", "a secret ID expires at the end of its TTL" |
| AppRole | Secret IDs: `cidr_list` and `token_bound_cidrs` within the role's, CIDR blocks with a prefix length only, refusals by use count | Supported | `approle.go`: "CIDR bindings refuse other addresses", "a secret ID's CIDRs lie within the role's and replace them", "a login refused by a counted secret ID's CIDRs leaves its uses" |
| AppRole | Setting validation (negative counts and uses, `token_ttl` over `token_max_ttl`, secret IDs of roles that bind none, unknown roles); renewal ends with the role | Supported | `approle.go`: "AppRole refuses invalid settings", "an AppRole token stops renewing once its role is deleted" |
| AppRole | Secret IDs: `metadata` | Partial | No contract case |
| AppRole | Secret ID list, accessor lookup and destroy | Supported | `approle.go`: "a secret ID is revoked by its accessor" |
| AppRole | Secret ID lookup and destroy by secret ID | Partial | No contract case |
| AppRole | Login: token shape, policies, period, explicit max TTL, stable entity ID, display name, error answers | Supported | `approle.go`: "a secret ID logs in until its uses run out", "logins with wrong or missing credentials" |
| AppRole | `secret_id_bound_cidrs`, `token_bound_cidrs` | Supported | `approle.go`: "CIDR bindings refuse other addresses" |
| AppRole | Per-field role endpoints (`role/:name/policies`, `.../period`, ...), `custom-secret-id`, `tidy/secret-id` | Not implemented → 501 | Write the role itself instead |
| Response wrapping | `X-Vault-Wrap-TTL` on any response, wrapped secret IDs and logins, `wrapped_accessor` | Supported | `wrapping.go`: "a wrapped secret ID unwraps once", "a wrapped login unwraps to its token" |
| Response wrapping | Header parsing: durations, seconds, `0`, negative values, errors | Supported | `wrapping.go`: "the wrap TTL header" |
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
| Transit | `min_decryption_version`, `min_encryption_version`: decryption, signing and encryption below them refused, negative values refused | Supported | `transit.go`: "rotation, minimum versions and rewrap", "retired versions encrypt nothing"; `signing.go`: "ed25519 keys sign with a pinned version", "signing respects the minimum encryption version" |
| Transit | `config`: `deletion_allowed`, one-way `exportable` | Supported | `transit.go`: "keys are kept unless deletion is allowed", "key material is exported only when exportable" |
| Transit | `config`: `allow_plaintext_backup` | Partial | Stored one-way; there is no backup endpoint |
| Transit | `auto_rotate_period` | Partial | Validated and stored, never acted on |
| Transit | `sign` and `verify`: Ed25519, pinned `key_version` | Supported | `signing.go`: "ed25519 keys sign with a pinned version" |
| Transit | `sign` and `verify`: RSA PSS and PKCS #1 v1.5, hash in the path or `hash_algorithm`, unknown hashes and algorithms | Supported | `signing.go`: "RSA keys sign PKCS #1 v1.5 and PSS" |
| Transit | `sign`: ECDSA ASN.1 | Supported | `signing.go`: "ECDSA keys sign in ASN.1" |
| Transit | `sign` and `verify`: ECDSA JWS marshaling, `prehashed`, SHA-3 hashes | Partial | No contract case |
| Transit | Keys that cannot sign, keys that do not exist | Supported | `signing.go`: "keys that cannot sign, and keys that do not exist" |
| Transit | `export`: `encryption-key`, `public-key`, refusals of keys that are not exportable or do not support the type | Supported | `transit.go`: "key material is exported only when exportable"; `signing.go`: "RSA keys sign PKCS #1 v1.5 and PSS" |
| Transit | `export`: `signing-key` of exportable ECDSA and RSA keys, by `latest`, number or `v`-number | Supported | `transit.go`: "exported private keys are PEM, by any version form" |
| Transit | `export`: `hmac-key` | Partial | No contract case |
| Transit | `wrapping_key` (one per mount) | Supported | `import.go`: "an RSA key imports as hepa imports the GitHub App key" |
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

## Contract suite

[`contract/`](contract) holds a case per promised behavior, each a sequence of API calls with the
exact statuses, error messages and response fields OpenBao 2.7.3 answers. `make test` runs them
against baomem; `make contract` fetches the pinned OpenBao release, checks its SHA-256, and runs them
against a `bao server -dev` child process on a loopback port. CI runs both on every pull request.

`make contract` also runs `TestDifferential`: probes sent to both baomem and the real server, whose
statuses and error messages must match, so a request baomem accepts and OpenBao refuses (or the
reverse) cannot slip back in. Add a probe whenever such a divergence is found.

The suite runs against any OpenBao-compatible server; baomem's own run is:

```go
	contract.Run(t, func(t testing.TB) contract.Target {
		s := baomem.New(t)

		return contract.Target{Address: s.URL, RootToken: s.RootToken, Advance: s.Advance}
	})
```

## Limitations

- Everything marked Not implemented in the [capabilities table](#capabilities-of-openbao-273-and-baomems-support)
  answers `501` with `baomem: <path> is not implemented`.
- Plain HTTP on 127.0.0.1 only, and state in memory only.
- Ciphertexts, signatures and tokens never carry over between baomem and OpenBao: each holds its
  own keys.
- Parameter type errors carry OpenBao-like, not identical, messages, and unrecognized parameters
  produce no warnings.

## Development

| Command | Runs |
|---|---|
| `make fast` | format check, strict lint, tests (about 3 s warm): before every push |
| `make race` | the tests under the race detector |
| `make contract` | the contract against the pinned `bao server -dev` 2.7.3 |
| `make gate` | `fast`, `race` and `contract`: the merge evidence, with CI |

CI ([`ci.yml`](.github/workflows/ci.yml)) runs `make gate` on Linux and macOS for every pull request
and every push to `main`.

## Contributing

A new capability starts as a contract case run against the real server, then the double, then its
row in the capabilities table: the [`baomem-contract`](skills/baomem-contract/SKILL.md) skill has
the steps, and [AGENTS.md](AGENTS.md) the repository's rules. Coding agents also have
[`baomem-testing`](skills/baomem-testing/SKILL.md) and
[`baomem-migrate-from-container`](skills/baomem-migrate-from-container/SKILL.md).

## License

MIT, except [`defaultpolicy.hcl`](defaultpolicy.hcl): OpenBao's default policy, which every
namespace starts with, under the Mozilla Public License 2.0 as in OpenBao.
